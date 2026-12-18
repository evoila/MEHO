# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The value page of the web console: ``/ui/secret-values/{request_id}``.

The one page that shows the value of an approved request with
``reveal_secret``, for any operation.

* ``GET /ui/secret-values/{request_id}`` shows the request: operation,
  connector, target and status. For an approved request it shows a "Show
  value" button when the person's second sign-in is fresh
  (:mod:`meho_backplane.ui.routes.secret_values.sign_in`), else a link to
  sign in again that comes back to this page. It never shows a value.
* ``POST /ui/secret-values/{request_id}`` checks the sign-in again, then
  runs the approved request once for the person who asked
  (:func:`~meho_backplane.operations.approved_reveal.fetch_approved_reveal`)
  and shows the value. It is a POST because it uses up the one-time
  permission; the CSRF middleware checks it. The fetch keeps its rules:
  only the person who asked, same tenant, once, within
  ``APPROVAL_REVEAL_FETCH_WINDOW_SECONDS`` after the approval.

A request of another tenant, of another person, or without
``reveal_secret`` is a ``404``. Each POST writes exactly one
``secret_value.web_console`` audit row, in one place, after the outcome is
known (:mod:`meho_backplane.ui.routes.secret_values.audit`). The value goes
into the answer only when the second sign-in is still fresh after the
fetch. MEHO also checks it before the fetch, so a sign-in that is already
too old uses up no value. The answer that holds the value says
``Cache-Control: no-store`` and ``Pragma: no-cache``
(:mod:`meho_backplane.no_store`). MEHO stores no copy of the value, and
this module never logs one.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Final

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.no_store import answer_scope, set_no_store
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    ResultAccessForbiddenError,
    get_request,
)
from meho_backplane.operations.approved_reveal import (
    RevealFetchRefusedError,
    fetch_approved_reveal,
    is_secret_reveal,
)
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.csrf import mint_csrf_token, set_csrf_cookie
from meho_backplane.ui.roles import lift_ui_operator
from meho_backplane.ui.routes.secret_values.audit import (
    SIGN_IN_TOO_OLD,
    run_reason,
    shown_field_names,
    write_secret_value_row,
)
from meho_backplane.ui.routes.secret_values.sign_in import (
    has_fresh_secret_sign_in,
    secret_sign_in_link,
)
from meho_backplane.ui.templating import get_templates

__all__ = ["build_secret_values_router", "secret_value_page_path"]

log = structlog.get_logger(__name__)

_PAGE_PATH: Final[str] = "/ui/secret-values/{request_id}"
_VAULT_READ: Final[str] = "vault.kv.read"
_DEFAULT_MOUNT: Final[str] = "secret"
_NO_HIDDEN_VALUE: Final[str] = "This request has no hidden value, so MEHO shows nothing."

_require_operator = Depends(require_ui_operator)


def secret_value_page_path(request_id: uuid.UUID | str) -> str:
    """The address of the value page of *request_id*."""
    return _PAGE_PATH.format(request_id=request_id)


def build_secret_values_router() -> APIRouter:
    """Construct the ``/ui/secret-values/*`` :class:`APIRouter`."""
    router = APIRouter(tags=["ui-secret-values"])

    @router.get(_PAGE_PATH, response_class=HTMLResponse)
    async def secret_value_page(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_operator,
    ) -> HTMLResponse:
        """Show the request and the next step. Never a value."""
        operator = await lift_ui_operator(session)
        row = await _own_reveal_request(operator, request_id)
        context = await _context(operator, session, row)
        return _page(request, session, "secret_values/page.html", context)

    @router.post(_PAGE_PATH, response_class=HTMLResponse)
    async def secret_value_show(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_operator,
    ) -> HTMLResponse:
        """Check the sign-in, run the approved request once, and show the value."""
        operator = await lift_ui_operator(session)
        return await _show(request, session, operator, request_id)

    return router


def _not_found() -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="approval_request_not_found")


async def _load(operator: Operator, request_id: uuid.UUID) -> ApprovalRequest:
    """The request *request_id* in the operator's tenant, else ``404``."""
    try:
        async with get_sessionmaker()() as db:
            return await get_request(db, tenant_id=operator.tenant_id, request_id=request_id)
    except ApprovalNotFoundError as exc:
        raise _not_found() from exc


async def _own_reveal_request(operator: Operator, request_id: uuid.UUID) -> ApprovalRequest:
    """The operator's own request with ``reveal_secret``, else ``404``."""
    row = await _load(operator, request_id)
    if row.principal_sub != operator.sub or not is_secret_reveal(row):
        raise _not_found()
    return row


async def _context(
    operator: Operator, session: UISessionContext, row: ApprovalRequest
) -> dict[str, Any]:
    """The page context of *row* before anything is shown."""
    fresh = await has_fresh_secret_sign_in(operator, session.session_id)
    return {
        "request": {
            "id": str(row.id),
            "op_id": row.op_id,
            "connector_id": row.connector_id,
            "status": row.status,
            "target_id": str(row.target_id) if row.target_id else None,
        },
        "page_path": secret_value_page_path(row.id),
        "sign_in_url": None if fresh else secret_sign_in_link(secret_value_page_path(row.id)),
        "envelope": None,
        "refusal": None,
        "mount": "",
        "path": "",
        "active_surface": "approvals",
        "page_title": "Secret value",
    }


async def _show(
    request: Request, session: UISessionContext, operator: Operator, request_id: uuid.UUID
) -> HTMLResponse:
    """The POST: one try to show the value. Its one audit row is written here, last.

    The answer holds the value only when the written row says ``released``.
    """
    attempt = _Try()

    def _late() -> HTMLResponse:
        # No value: the sign-in got too old, and the approval is used.
        context = {**attempt.context, "envelope": None, "during_read": True, "approval_used": True}
        context["sign_in_url"] = secret_sign_in_link(secret_value_page_path(request_id))
        return _page(request, session, "secret_values/_value.html", context)

    try:
        response = await _try_show(request, session, operator, request_id, attempt)
    finally:
        row = attempt.row
        written = await write_secret_value_row(
            operator,
            reason=attempt.reason,
            session_id=session.session_id,
            op_id=row.op_id if row else None,
            connector_id=row.connector_id if row else None,
            target_id=row.target_id if row else None,
            approval_request_id=request_id,
            late_answer=_late,
        )
    return response if written == attempt.reason else _late()


@dataclass
class _Try:
    """What one POST did, for its audit row. A try that stops on an error keeps ``error``."""

    reason: str | None = "error"
    row: ApprovalRequest | None = None
    fields: list[str] | None = None
    context: dict[str, Any] = field(default_factory=dict)


async def _try_show(
    request: Request,
    session: UISessionContext,
    operator: Operator,
    request_id: uuid.UUID,
    attempt: _Try,
) -> HTMLResponse:
    try:
        row = await _load(operator, request_id)
    except HTTPException:
        # The lookup answered: no such request in this tenant. A request of
        # another tenant gets the same 404 and the same reason.
        attempt.reason = "not_found"
        raise
    if not is_secret_reveal(row):
        attempt.reason = "not_found"
        raise _not_found()
    attempt.row = row
    if row.principal_sub != operator.sub:
        attempt.reason = "not_request_owner"
        raise _not_found()
    context = attempt.context = await _context(operator, session, row)
    # The first sign-in check: a sign-in that is too old uses up no value.
    if context["sign_in_url"] is not None:
        attempt.reason = SIGN_IN_TOO_OLD
        return _page(request, session, "secret_values/_value.html", context)
    try:
        with answer_scope() as mark:
            result = await fetch_approved_reveal(operator, request_id, console_value_page=True)
    except (ApprovalNotFoundError, ResultAccessForbiddenError) as exc:
        attempt.reason = "not_found"
        raise _not_found() from exc
    except RevealFetchRefusedError as exc:
        attempt.reason = exc.code
        context["refusal"] = exc.message
        return _page(request, session, "secret_values/_value.html", context)
    envelope: dict[str, Any] = result.model_dump(mode="json")
    attempt.fields = shown_field_names(row.op_id, envelope.get("result"))
    attempt.reason = run_reason(result.status, attempt.fields)
    if attempt.reason == "no_value":
        # No hidden field: the page shows no field of the result at all.
        context["refusal"] = _NO_HIDDEN_VALUE
        return set_no_store(_page(request, session, "secret_values/_value.html", context))
    log.info(
        "ui_secret_value_shown" if attempt.reason is None else "ui_secret_value_not_shown",
        approval_request_id=str(row.id),
        op_id=row.op_id,
        status=envelope.get("status"),
        tenant_id=str(operator.tenant_id),
    )
    params = row.params or {}
    context.update(
        envelope=envelope,
        mount=str(params.get("mount") or _DEFAULT_MOUNT) if row.op_id == _VAULT_READ else "",
        path=str(params.get("path") or "") if row.op_id == _VAULT_READ else "",
    )
    response = _page(request, session, "secret_values/_value.html", context)
    return set_no_store(response) if mark.holds_secret else response


def _page(
    request: Request, session: UISessionContext, template: str, context: dict[str, Any]
) -> HTMLResponse:
    """Render *template*; set the CSRF cookie the "Show value" POST needs."""
    token = mint_csrf_token(str(session.session_id))
    context["csrf_token"] = token
    response = get_templates().TemplateResponse(request, template, context)
    set_csrf_cookie(response, token)
    return response
