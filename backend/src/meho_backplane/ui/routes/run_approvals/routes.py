# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/ui/run-approvals`` -- the run approvals of the tenant: list, show, approve, revoke.

A run approval lets one automation run call a list of operations without a
wait for each call (:mod:`meho_backplane.operations.run_approvals`). These
pages call the service of the REST routes
(:mod:`meho_backplane.api.v1.run_approvals`) and keep their checks:

* a ``read_only`` session gets ``403 operator_required`` (the floor of every
  console page), also with the ``approver`` capability that REST accepts;
* then the approvals read check of REST runs too
  (:func:`~meho_backplane.auth.rbac.require_approvals_access`);
* approve and revoke need a person, not a machine login;
* approve lets the listed calls run without a wait, so it also needs a
  fresh sign-in (:func:`~meho_backplane.ui.routes.approvals.sign_in.console_run_auth`).
  Without one, the card shows a link to sign in again and nothing is
  stored. Revoke makes calls wait again and needs no new sign-in.
* with ``APPROVAL_PRESENCE_TOUCH=required``, a list that holds a
  ``dangerous`` entry is approved only with a passkey touch (#6220): the
  Approve button shows the touch card (:mod:`.touch`).

A refused approve or revoke answers 200 with the card and the reason, so
htmx shows it; the audit row of the request says ``refused``. The console
middleware checks the CSRF token of every POST.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.audit import commit_with_request_audit_row
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.principal_block import PrincipalBlockUnavailableError
from meho_backplane.auth.rbac import require_approvals_access
from meho_backplane.operations.run_approval_schemas import RunApprovalRead, RunApprovalStatus
from meho_backplane.operations.run_approvals import (
    RunApprovalError,
    RunApprovalNotFoundError,
    RunApprovalService,
)
from meho_backplane.ui.auth.human import ensure_ui_human
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.approvals.render import set_csrf_cookie
from meho_backplane.ui.routes.approvals.sign_in import console_run_auth, fresh_sign_in_url
from meho_backplane.ui.routes.approvals.step_limit import StepRefusal, mark_refused
from meho_backplane.ui.routes.connectors.operator import lift_operator_from_session
from meho_backplane.ui.templating import get_templates

__all__ = ["build_run_approvals_router"]

_require_operator_dep = Depends(require_ui_operator)

#: Page size for ``GET /ui/run-approvals``; probes ``limit + 1`` for pagination.
_PAGE_SIZE: Final[int] = 200

#: The op ids of the REST routes, so the audit rows read the same.
_OP_IDS: Final[dict[str, str]] = {
    "list": "run_approval.list",
    "show": "run_approval.show",
    "approve": "run_approval.approve",
    "revoke": "run_approval.revoke",
}


def _bind(op: str, op_class: str, run_approval_id: uuid.UUID | None = None) -> None:
    structlog.contextvars.bind_contextvars(
        audit_op_id=_OP_IDS[op],
        audit_op_class=op_class,
        row_is_audit_query=False,
        audit_run_approval_id=str(run_approval_id) if run_approval_id else None,
    )


async def _reader(session_ctx: UISessionContext) -> Operator:
    """The person of the session, after the approvals read check of the REST routes."""
    operator = await lift_operator_from_session(session_ctx)
    return require_approvals_access(operator)


def _render(
    request: Request, session_ctx: UISessionContext, template: str, context: dict[str, Any]
) -> HTMLResponse:
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    response = get_templates().TemplateResponse(
        request,
        template,
        {
            "active_surface": "run-approvals",
            "csrf_token": csrf_token,
            **dict.fromkeys(("done", "error", "sign_in_url", "touch")),
            **context,
        },
    )
    set_csrf_cookie(response, csrf_token)
    return response


async def _get(operator: Operator, run_approval_id: uuid.UUID) -> RunApprovalRead:
    try:
        return await RunApprovalService().get(operator.tenant_id, run_approval_id)
    except RunApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="run_approval_not_found") from exc


def _refused(error: str) -> str:
    structlog.contextvars.bind_contextvars(audit_outcome="refused")
    return error


async def _list_page(
    request: Request,
    status: RunApprovalStatus | None = Query(default=None),
    offset: int = Query(default=0, ge=0),
    session_ctx: UISessionContext = _require_operator_dep,
) -> HTMLResponse:
    """The run approvals of the tenant, newest first; ``status`` filters."""
    operator = await _reader(session_ctx)
    _bind("list", "read")
    fetched = await RunApprovalService().list_(
        operator.tenant_id, status=status, limit=_PAGE_SIZE + 1, offset=offset
    )
    has_more = len(fetched) > _PAGE_SIZE
    rows = fetched[:_PAGE_SIZE]
    prev_offset = max(0, offset - _PAGE_SIZE) if offset > 0 else None
    next_offset = offset + _PAGE_SIZE if has_more else None
    return _render(
        request,
        session_ctx,
        "run_approvals/index.html",
        {
            "rows": rows,
            "status": status,
            "offset": offset,
            "has_more": has_more,
            "prev_offset": prev_offset,
            "next_offset": next_offset,
        },
    )


async def _detail_page(
    request: Request,
    run_approval_id: uuid.UUID,
    session_ctx: UISessionContext = _require_operator_dep,
    challenge: uuid.UUID | None = Query(default=None),
    approved: bool = Query(default=False),
) -> HTMLResponse:
    """One run approval with its operation list; 404 across tenants.

    ``?challenge=<id>`` is the touch link of the command line (#6220): the
    card shows the touch of that challenge to the person who made it.
    ``?approved=1`` is where a console touch lands after the approve.
    """
    from meho_backplane.ui.routes.run_approvals.touch import link_card

    operator = await _reader(session_ctx)
    _bind("show", "read", run_approval_id)
    read = await _get(operator, run_approval_id)
    context: dict[str, Any] = {"ra": read}
    if challenge is not None and read.status == "pending":
        context["touch"] = await link_card(operator, run_approval_id, challenge)
    if approved and read.status == "approved":
        context["done"] = "approved"
    return _render(request, session_ctx, "run_approvals/detail.html", context)


async def _approve(
    request: Request,
    run_approval_id: uuid.UUID,
    session_ctx: UISessionContext = _require_operator_dep,
) -> HTMLResponse:
    """Approve the whole list once; needs a person and a fresh sign-in.

    A list that needs a passkey touch is not approved here: the card shows
    the touch (:mod:`.touch`).
    """
    from meho_backplane.ui.routes.run_approvals.touch import (
        TouchStartRefusedError,
        touch_card,
        touch_required_now,
    )

    operator = await _reader(session_ctx)
    ensure_ui_human(operator)
    _bind("approve", "write", run_approval_id)
    context: dict[str, Any] = {}
    auth = await console_run_auth(operator)
    approved_read: RunApprovalRead | None = None
    refusal: StepRefusal | None = None
    if auth is None:
        context["sign_in_url"] = fresh_sign_in_url(f"/ui/run-approvals/{run_approval_id}")
        context["error"] = _refused("Approving a run needs a fresh sign-in. Sign in again.")
    elif touch_required_now():
        # APPROVAL_PRESENCE_TOUCH=required (#6220): a list with a dangerous
        # entry shows the touch card; any other list is approved below.
        try:
            context["touch"] = await touch_card(operator, run_approval_id)
        except RunApprovalNotFoundError as exc:
            raise HTTPException(status_code=404, detail="run_approval_not_found") from exc
        except RunApprovalError as exc:
            context["error"] = _refused(exc.message)
        except TouchStartRefusedError as exc:
            refusal = exc.refusal
            context["error"] = refusal.text
    if auth is not None and context.get("touch") is None and context.get("error") is None:

        async def _commit(session: AsyncSession) -> None:
            # Bind approval_auth only when the approve actually commits so a refused
            # console attempt never poisons the one-use sign-in check.
            structlog.contextvars.bind_contextvars(
                audit_approval_auth=auth.audit_payload(operator.sub)
            )
            await commit_with_request_audit_row(session, request.scope, uuid.uuid4())

        try:
            approved_read = await RunApprovalService().approve(
                operator,
                run_approval_id,
                sign_in_key=auth.sign_in_key(operator.sub),
                commit=_commit,
            )
            context["done"] = "approved"
        except RunApprovalNotFoundError as exc:
            raise HTTPException(status_code=404, detail="run_approval_not_found") from exc
        except RunApprovalError as exc:
            context["error"] = _refused(exc.message)
        except PrincipalBlockUnavailableError:
            context["error"] = _refused("MEHO cannot read the list of blocked people. Try again.")
    context["ra"] = (
        approved_read if approved_read is not None else await _get(operator, run_approval_id)
    )
    response = _render(request, session_ctx, "run_approvals/_card.html", context)
    return response if refusal is None else mark_refused(response, refusal)


async def _revoke(
    request: Request,
    run_approval_id: uuid.UUID,
    reason: str = Form(default="", max_length=2048),
    session_ctx: UISessionContext = _require_operator_dep,
) -> HTMLResponse:
    """Revoke (or turn down) the run approval; the next listed call waits again."""
    operator = await _reader(session_ctx)
    ensure_ui_human(operator)
    _bind("revoke", "write", run_approval_id)
    clean_reason = reason.strip() or None
    structlog.contextvars.bind_contextvars(audit_reason=clean_reason)
    context: dict[str, Any] = {}
    try:
        await RunApprovalService().revoke(operator, run_approval_id, clean_reason)
        context["done"] = "revoked"
    except RunApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="run_approval_not_found") from exc
    except RunApprovalError as exc:
        context["error"] = _refused(exc.message)
    context["ra"] = await _get(operator, run_approval_id)
    return _render(request, session_ctx, "run_approvals/_card.html", context)


def build_run_approvals_router() -> APIRouter:
    """Construct the run approvals router (a factory, like its siblings)."""
    router = APIRouter(tags=["ui-run-approvals"])
    routes: list[tuple[str, Any, str]] = [
        ("/ui/run-approvals", _list_page, "GET"),
        ("/ui/run-approvals/{run_approval_id}", _detail_page, "GET"),
        ("/ui/run-approvals/{run_approval_id}/approve", _approve, "POST"),
        ("/ui/run-approvals/{run_approval_id}/revoke", _revoke, "POST"),
    ]
    for path, endpoint, method in routes:
        router.add_api_route(
            path,
            endpoint,
            methods=[method],
            response_class=HTMLResponse,
            # HTML for the browser; it stays out of the API file and the Go client.
            include_in_schema=False,
        )
    from meho_backplane.ui.routes.run_approvals.touch import build_run_touch_router

    router.include_router(build_run_touch_router())
    return router
