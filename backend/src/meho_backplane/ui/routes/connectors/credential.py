# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The credential card on a target's page: show it, and store a credential.

``GET /ui/connectors/{name}/credential`` returns the card. The target page
loads it when it opens. ``POST /ui/connectors/{name}/credential`` stores the
credential the person typed.

While a submitted write waits for approval, the card asks again every few
seconds with ``?approval=<id>&seen=<state>`` (see
:mod:`~meho_backplane.ui.routes.connectors.credential_follow`). While the
state is still the one the card shows, the answer is 204 and the page keeps
the card as it is. When the state changed, the answer is the whole card: the
new stored version after the write ran, or one sentence when it failed or the
request ended without a run.

The card shows the path the credential is stored at (the target's own
``secret_ref``), whether a credential is stored there with its version and
time (never a value), and a form built from the ``credential_ways`` the
connector declares. A connector that declares nothing gets no form: the card
sends the person to the command line. On an install that keeps credentials
in Google Secret Manager the card has no form and names the secret to create.

The submit runs ``vault.kv.put`` in process with only the fields of the chosen
way, through the same helper as the Vault page. So the write waits for a
person's approval, as it does today. The value is typed in the console and
goes only to ``vault.kv.put``: it is never logged, never put in an error text
and never sent back to the page.

Who may use it: the ``operator`` role, the same floor as the Vault page and
the target page itself. A person below it gets 403 on the card and on the POST.
See ``docs/codebase/ui.md``, section "Credential card on the target page".
"""

from __future__ import annotations

from typing import Any, Final

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared.vault_creds import secret_field_map_of
from meho_backplane.connectors.target_form import CredentialWay
from meho_backplane.db.engine import get_raw_session
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.targets.resolver import resolve_target
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.approvals.render import parked_request_chain, set_csrf_cookie
from meho_backplane.ui.routes.connectors.credential_follow import CardFollow, follow_approval
from meho_backplane.ui.routes.connectors.credential_plan import (
    CredentialPlan,
    StoredStatus,
    plan_credential_card,
    read_credential_form,
    read_stored_status,
)
from meho_backplane.ui.routes.connectors.forms import target_page_path
from meho_backplane.ui.routes.connectors.operator import lift_operator_from_session
from meho_backplane.ui.routes.vault.routes import _vault_connector_id
from meho_backplane.ui.routes.vault.scope_refusal import record_scope_refusal
from meho_backplane.ui.routes.vault.writes import (
    _dispatch_write,
    _outside_tenant_scope,
    _scope_error_envelope,
)
from meho_backplane.ui.templating import get_templates

__all__ = ["build_credential_router"]

_log = structlog.get_logger(__name__)

_OP_PUT: Final[str] = "vault.kv.put"
_MAX_NAME_LENGTH: Final[int] = 200
#: How often a waiting card asks again.
_POLL_SECONDS: Final[int] = 5
_GUIDE_URL: Final[str] = (
    "https://evoila.github.io/meho/guides/targets-and-secrets/#store-the-credential-through-meho"
)
#: The section "Google Secret Manager (`credentialBackend: gsm`)" of the same guide.
_GSM_GUIDE_URL: Final[str] = (
    "https://evoila.github.io/meho/guides/targets-and-secrets/"
    "#google-secret-manager-credentialbackend-gsm"
)

_require_operator_dep = Depends(require_ui_operator)
_get_raw_session_dep = Depends(get_raw_session)


async def _load_target(db_session: AsyncSession, tenant_id: Any, name: str) -> TargetORM:
    """Resolve the target in the session's tenant; a long name is a 404 at once."""
    if not name or len(name) > _MAX_NAME_LENGTH:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=f"target {name!r} not found")
    return await resolve_target(db_session, tenant_id, name)


async def _render_card(
    request: Request,
    session_ctx: UISessionContext,
    target: TargetORM,
    operator: Operator,
    *,
    result: dict[str, Any] | None = None,
    errors: dict[str, str] | None = None,
    chosen_way: str | None = None,
    follow: CardFollow | None = None,
    plan: CredentialPlan | None = None,
    status_code: int = status.HTTP_200_OK,
) -> HTMLResponse:
    """Render the card. It never gets a submitted value: the form comes back blank."""
    if plan is None:
        plan = await plan_credential_card(operator, target)
    card_url = f"{target_page_path(target.name)}/credential"
    result, follow = _result_and_follow(result, follow)
    stored = StoredStatus(state="none")
    if plan.store == "vault":
        connector_id = await _vault_connector_id(operator)
        stored = await read_stored_status(operator, connector_id, plan.mount, plan.path)
    csrf_token = mint_csrf_token(str(session_ctx.session_id))
    context: dict[str, Any] = {
        "target_name": target.name,
        "card_url": card_url,
        "plan": plan,
        "stored": stored,
        "is_tenant_admin": operator.effective_tenant_role == TenantRole.TENANT_ADMIN,
        "result": result,
        "errors": errors or {},
        "chosen_way": chosen_way or (plan.ways[0].key if plan.ways else ""),
        "guide_url": _GUIDE_URL,
        "gsm_guide_url": _GSM_GUIDE_URL,
        "csrf_token": csrf_token,
        "chain": await parked_request_chain(operator.tenant_id, result),
        "follow": follow,
        "check_url": f"{card_url}?approval={follow.approval_id}" if follow else card_url,
        "poll_url": (
            f"{card_url}?approval={follow.approval_id}&seen={follow.state}" if follow else None
        ),
        "poll_seconds": _POLL_SECONDS,
    }
    response = get_templates().TemplateResponse(
        request, "connectors/_credential_card.html", context, status_code=status_code
    )
    set_csrf_cookie(response, csrf_token)
    return response


def _result_and_follow(
    result: dict[str, Any] | None, follow: CardFollow | None
) -> tuple[dict[str, Any] | None, CardFollow | None]:
    """Line up the submit answer and the followed approval request.

    A submit that waits for approval starts the following. A followed request
    that still waits shows the same "Waiting for approval" part as the submit
    answer; one whose write ran shows "Credential stored".
    """
    if follow is None and result is not None and result.get("status") == "awaiting_approval":
        approval_id = (result.get("extras") or {}).get("approval_request_id")
        if approval_id:
            follow = CardFollow(approval_id=str(approval_id), state="waiting")
    if result is None and follow is not None:
        if follow.state == "waiting":
            result = {
                "status": "awaiting_approval",
                "extras": {"approval_request_id": follow.approval_id},
            }
        elif follow.state == "stored":
            result = {"status": "ok"}
    return result, follow


def _stored_data(
    target: TargetORM, way: CredentialWay, submitted: dict[str, str]
) -> tuple[dict[str, str], dict[str, str]]:
    """Put each submitted field under its stored name; refuse two fields on one name.

    Each field goes under the name the target's field map points to, the name
    the loader reads it from at the next sign-in. When two fields of the way,
    filled or blank, get the same stored name, the loader would read one value
    for both, so the answer is an error that names the fields and the stored
    name, never a value.
    """
    field_map = secret_field_map_of(target)
    by_stored: dict[str, list[str]] = {}
    for item in way.fields:
        by_stored.setdefault(field_map.get(item.name, item.name), []).append(item.name)
    clashes = {stored: names for stored, names in by_stored.items() if len(names) > 1}
    if clashes:
        stored, names = next(iter(clashes.items()))
        return {}, {
            "_form": (
                f"The fields {', '.join(sorted(names))} go to one stored name, {stored}, so "
                "one value would overwrite the other. Fix the field map of the target, then "
                "try again."
            )
        }
    return {field_map.get(name, name): value for name, value in submitted.items()}, {}


async def _store_credential(
    request: Request,
    session_ctx: UISessionContext,
    db_session: AsyncSession,
    name: str,
) -> HTMLResponse:
    """Read the form, run ``vault.kv.put`` and render the card with the answer."""
    operator = await lift_operator_from_session(session_ctx)
    target = await _load_target(db_session, session_ctx.tenant_id, name)
    plan = await plan_credential_card(operator, target)
    if plan.state != "form":
        return await _render_card(
            request, session_ctx, target, operator, status_code=status.HTTP_409_CONFLICT
        )
    form = read_credential_form(await request.form(), plan.ways)
    if form.way is None or form.errors:
        return await _render_card(
            request,
            session_ctx,
            target,
            operator,
            errors=form.errors,
            chosen_way=form.way.key if form.way else None,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    data, clash = _stored_data(target, form.way, form.data)
    if clash:
        return await _render_card(
            request,
            session_ctx,
            target,
            operator,
            errors=clash,
            chosen_way=form.way.key,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    connector_id = await _vault_connector_id(operator)
    if connector_id is None:
        result: dict[str, Any] = {"status": "no_vault_connector"}
    elif _outside_tenant_scope(operator, plan.mount, plan.path):
        # The write check of vault.kv.put, before the write waits for
        # approval: a path outside the tenant folder makes no request. The
        # refusal gets its own denied audit row, as on the Vault page.
        result = _scope_error_envelope(_OP_PUT)
        audit_id = await record_scope_refusal(operator, connector_id, _OP_PUT, result["extras"])
        if audit_id is not None:
            result["audit_id"] = str(audit_id)
    else:
        params = {"mount": plan.mount, "path": plan.path, "data": data}
        result = await _dispatch_write(operator, connector_id, _OP_PUT, "", params)
    _log.info(
        "ui_target_credential_store",
        tenant_id=str(session_ctx.tenant_id),
        operator_sub=session_ctx.operator_sub,
        target=target.name,
        way=form.way.key,
        status=result.get("status"),
    )
    return await _render_card(
        request, session_ctx, target, operator, result=result, chosen_way=form.way.key
    )


def build_credential_router() -> APIRouter:
    """Construct the router of the credential card (GET the card, POST the credential)."""
    router = APIRouter(tags=["ui-connectors"])

    async def _card_handler(
        request: Request,
        name: str,
        approval: str | None = None,
        seen: str | None = None,
        session_ctx: UISessionContext = _require_operator_dep,
        db_session: AsyncSession = _get_raw_session_dep,
    ) -> Response:
        """``GET /ui/connectors/{name}/credential``.

        With ``approval``, the card follows that approval request. With
        ``seen`` too, an unchanged state that still waits answers 204.
        """
        operator = await lift_operator_from_session(session_ctx)
        target = await _load_target(db_session, session_ctx.tenant_id, name)
        plan = await plan_credential_card(operator, target)
        follow = (
            await follow_approval(operator, approval, mount=plan.mount, path=plan.path)
            if approval
            else None
        )
        if follow is not None and follow.polling and seen == follow.state:
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        return await _render_card(request, session_ctx, target, operator, follow=follow, plan=plan)

    async def _store_handler(
        request: Request,
        name: str,
        session_ctx: UISessionContext = _require_operator_dep,
        db_session: AsyncSession = _get_raw_session_dep,
    ) -> HTMLResponse:
        """``POST /ui/connectors/{name}/credential``."""
        return await _store_credential(request, session_ctx, db_session, name)

    router.add_api_route(
        "/ui/connectors/{name}/credential",
        _card_handler,
        methods=["GET"],
        name="ui_connectors_credential_card",
        response_class=HTMLResponse,
    )
    router.add_api_route(
        "/ui/connectors/{name}/credential",
        _store_handler,
        methods=["POST"],
        name="ui_connectors_credential_store",
        response_class=HTMLResponse,
    )
    return router
