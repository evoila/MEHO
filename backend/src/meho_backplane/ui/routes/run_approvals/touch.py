# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The passkey touch of a run approval in the web console (#6220).

With ``APPROVAL_PRESENCE_TOUCH=required``, a run approval list that holds a
``dangerous`` entry is approved only with a passkey touch made for that
list (:meth:`~meho_backplane.operations.run_approvals.RunApprovalService.approve`).
The steps are the ones of the touch of one request
(:mod:`meho_backplane.ui.routes.approvals.touch`):

* Approve on the run approval card (:func:`touch_card`) counts a touch
  start for the person (the limit of #6218), makes the touch challenge of
  the list and shows the card again with the 6-character match code and
  the "Touch to approve" button. Over the limit, or when MEHO cannot count,
  no challenge is made (:exc:`TouchStartRefusedError`). A list that needs
  no touch is approved at once, with the fresh sign-in, as before.
* ``GET /ui/run-approvals/{id}?challenge=<id>`` is the link that
  ``meho approvals runs approve`` prints
  (``POST /api/v1/service-principals/run-approvals/{id}/touch-link``). It
  shows the same card, to the person who made the link only, while the
  challenge can still be used (:func:`link_card`).
* ``POST /ui/run-approvals/{id}/touch/start`` counts the start for the
  person (the limit of #6218) and sends the browser to Keycloak with
  ``acr_values=meho-touch`` and ``nonce`` = the binding hash.
* Keycloak sends the browser back to ``/ui/auth/callback``, which checks
  the touch and saves nothing
  (:func:`~meho_backplane.ui.routes.approvals.touch_return.handle_touch_callback`).
* ``GET /ui/run-approvals/{id}/touch/finish`` approves, only for the
  console session that started the touch, and only with a good touch: the
  approve uses the challenge in its own transaction and reads the entry
  list again, so a list that changed after the touch is refused.

Only ``required`` runs this touch for a run approval. With ``off`` or
``observe`` the Approve button works as before.
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Annotated, Any

import httpx
import structlog
from fastapi import APIRouter, Form, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.audit import commit_with_request_audit_row
from meho_backplane.auth.approval_sign_in import TOUCH_LEVEL_ACR, ApprovalAuth
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.principal_block import PrincipalBlockUnavailableError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge
from meho_backplane.operations.run_approval_touch import (
    open_run_touch,
    run_touch_binding,
    run_touch_page,
)
from meho_backplane.operations.run_approvals import (
    RunApprovalError,
    RunApprovalNotFoundError,
    RunApprovalService,
    RunTouchProof,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.flow import OAuthFlowConfigurationError, prepare_authorization_request
from meho_backplane.ui.auth.human import ensure_ui_human
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.auth.routes import (
    AUTHORIZATION_STATE_EXPIRED_DETAIL,
    clear_login_binding_cookie,
    compute_redirect_uri,
)
from meho_backplane.ui.auth.touch_token import TOUCH_OK
from meho_backplane.ui.auth.verifier_store import TouchFlow
from meho_backplane.ui.routes.approvals import touch as _touch
from meho_backplane.ui.routes.approvals import touch_return as _touch_return
from meho_backplane.ui.routes.approvals.sign_in import web_approval_auth
from meho_backplane.ui.routes.approvals.step_limit import StepRefusal, refuse_touch_start
from meho_backplane.ui.routes.run_approvals import routes as _routes

__all__ = [
    "TouchStartRefusedError",
    "build_run_touch_router",
    "link_card",
    "touch_card",
    "touch_required_now",
]

log = structlog.get_logger(__name__)

#: What kind of session started the touch (the challenge row's ``session_kind``).
_SESSION_KIND = "console"


def touch_required_now() -> bool:
    """Whether a run approval list can need a passkey touch (``required`` only)."""
    return get_settings().approval_presence_touch == "required"


class TouchStartRefusedError(Exception):
    """The touch limit refused the start of a touch; no challenge was made."""

    def __init__(self, refusal: StepRefusal) -> None:
        super().__init__(refusal.text)
        self.refusal = refusal


def _touch_context(challenge: ApprovalPresenceChallenge) -> dict[str, Any]:
    """What the card shows for the touch of *challenge*."""
    return {
        "match_code": challenge.match_code,
        "challenge_id": str(challenge.id),
        "valid_seconds": get_settings().approval_presence_touch_valid_seconds,
        "account_url": _touch._account_url(),
    }


async def touch_card(operator: Operator, run_approval_id: uuid.UUID) -> dict[str, Any] | None:
    """The touch part of the card when the list needs a touch; ``None`` when it needs none.

    The service runs the checks of the approve first, so it raises the
    refusals of :meth:`RunApprovalService.approve` (not found, not pending,
    may not approve). Then it counts a touch start for the person before it
    makes the challenge: over the limit, or when MEHO cannot count, it
    raises :exc:`TouchStartRefusedError` and makes no challenge row.
    """

    async def _count_start() -> None:
        refusal = await refuse_touch_start(operator)
        if refusal is not None:
            raise TouchStartRefusedError(refusal)

    challenge = await RunApprovalService().start_touch(
        operator,
        run_approval_id,
        channel="web",
        session_kind=_SESSION_KIND,
        before_start=_count_start,
    )
    return None if challenge is None else _touch_context(challenge)


async def link_card(
    operator: Operator, run_approval_id: uuid.UUID, challenge_id: uuid.UUID
) -> dict[str, Any] | None:
    """The touch part of the card for a link of the command line, or ``None``.

    ``None`` when the switch is not ``required``, or the challenge is not
    this person's, names another list, was used or has ended. Opening the
    link starts nothing.
    """
    if not touch_required_now():
        return None
    async with get_sessionmaker()() as db_session:
        challenge = await open_run_touch(
            db_session, challenge_id, operator=operator, run_approval_id=run_approval_id
        )
    return None if challenge is None else _touch_context(challenge)


async def _answer(
    request: Request,
    session_ctx: UISessionContext,
    operator: Operator,
    run_approval_id: uuid.UUID,
    *,
    error: str,
    page: bool = False,
) -> HTMLResponse:
    """The card (or with *page* the whole page) of the run approval, with *error*.

    The audit row of the request says ``refused``.
    """
    template = "run_approvals/detail.html" if page else "run_approvals/_card.html"
    context = {
        "ra": await _routes._get(operator, run_approval_id),
        "error": _routes._refused(error),
    }
    return _routes._render(request, session_ctx, template, context)


async def _start(
    request: Request,
    session_ctx: UISessionContext,
    run_approval_id: uuid.UUID,
    challenge_id: uuid.UUID,
) -> Response:
    """Send the browser to Keycloak for the touch of *challenge_id*, or show why not."""
    operator = await _routes._reader(session_ctx)
    ensure_ui_human(operator)
    async with get_sessionmaker()() as db_session:
        challenge = await open_run_touch(
            db_session, challenge_id, operator=operator, run_approval_id=run_approval_id
        )
    if challenge is None or not touch_required_now():
        return await _answer(
            request,
            session_ctx,
            operator,
            run_approval_id,
            error="That took too long. Click Approve again.",
        )
    try:
        prepared = await prepare_authorization_request(
            redirect_uri=compute_redirect_uri(),
            return_to=run_touch_page(run_approval_id),
            acr_values=TOUCH_LEVEL_ACR,
            nonce=challenge.binding_hash,
            session_id=session_ctx.session_id,
            touch=TouchFlow(
                challenge_id=challenge.id,
                request_id=run_approval_id,
                tenant_id=session_ctx.tenant_id,
                run_approval=True,
            ),
        )
    except (OAuthFlowConfigurationError, httpx.HTTPError, ValueError) as exc:
        log.warning(
            "ui_run_approval_touch_start_failed",
            error_class=type(exc).__name__,
            challenge_id=str(challenge.id),
        )
        return await _answer(
            request,
            session_ctx,
            operator,
            run_approval_id,
            error="MEHO could not reach Keycloak for the passkey touch. Try again in a moment.",
        )
    refusal = await refuse_touch_start(operator)
    if refusal is not None:
        return await _answer(request, session_ctx, operator, run_approval_id, error=refusal.text)
    await prepared.register()
    log.info(
        "ui_run_approval_touch_redirect",
        challenge_id=str(challenge.id),
        run_approval_id=str(run_approval_id),
    )
    return _touch._to_keycloak(request, prepared.url, prepared.state, prepared.browser_binding)


async def _finish(
    request: Request,
    session_ctx: UISessionContext,
    run_approval_id: uuid.UUID,
    state: str,
) -> Response:
    """Approve the list with the checked touch of *state*, for the session that started it.

    A flow of another page, or of a request, is a ``400``; another console
    session is a ``403``. Without a good touch nothing is approved: the
    card says why. With one, the approve records the touch as its proof
    (method ``passkey_touch``, the presence and the binding) and uses the
    challenge in its own transaction.
    """
    _pending, touch, session_id = await _touch_return._flow_of(request, state, checked=True)
    if not touch.run_approval or touch.request_id != run_approval_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=AUTHORIZATION_STATE_EXPIRED_DETAIL,
        )
    if session_ctx.session_id != session_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=_touch_return._OTHER_SESSION_DETAIL
        )
    operator = await _routes._reader(session_ctx)
    ensure_ui_human(operator)
    _routes._bind("approve", "write", run_approval_id)
    response: Response
    if touch.result != TOUCH_OK or touch.presence is None:
        log.info("ui_run_approval_touch_done", touch_result=touch.result, approved=False)
        response = await _answer(
            request,
            session_ctx,
            operator,
            run_approval_id,
            error=(
                "The passkey touch did not succeed, so MEHO did not approve. "
                "Click Approve to try again."
            ),
            page=True,
        )
        clear_login_binding_cookie(response, state, path=_touch_return.BINDING_COOKIE_PATH)
        return response
    presence = touch.presence
    base_auth: ApprovalAuth = web_approval_auth(operator)

    async def _commit(db_session: AsyncSession) -> None:
        challenge = await db_session.get(ApprovalPresenceChallenge, touch.challenge_id)
        if challenge is None or challenge.used_at is None:
            # The approve used the challenge in this transaction; without
            # that, nothing commits.
            raise RuntimeError("the run approval touch challenge was not used by the approve")
        auth = replace(
            base_auth,
            method="passkey_touch",
            presence=presence,
            binding=run_touch_binding(challenge),
        )
        structlog.contextvars.bind_contextvars(audit_approval_auth=auth.audit_payload(operator.sub))
        await commit_with_request_audit_row(db_session, request.scope, uuid.uuid4())

    error: str | None = None
    try:
        await RunApprovalService().approve(
            operator,
            run_approval_id,
            sign_in_key=base_auth.sign_in_key(operator.sub),
            commit=_commit,
            touch=RunTouchProof(challenge_id=touch.challenge_id, nonce=touch.nonce),
        )
    except RunApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail="run_approval_not_found") from exc
    except RunApprovalError as exc:
        error = exc.message
    except PrincipalBlockUnavailableError:
        error = "MEHO cannot read the list of blocked people. Try again."
    log.info(
        "ui_run_approval_touch_done",
        run_approval_id=str(run_approval_id),
        challenge_id=str(touch.challenge_id),
        approved=error is None,
    )
    if error is None:
        response = RedirectResponse(
            url=f"{run_touch_page(run_approval_id)}?approved=1", status_code=status.HTTP_302_FOUND
        )
    else:
        response = await _answer(
            request, session_ctx, operator, run_approval_id, error=error, page=True
        )
    clear_login_binding_cookie(response, state, path=_touch_return.BINDING_COOKIE_PATH)
    return response


def build_run_touch_router() -> APIRouter:
    """The start and finish steps of the passkey touch of a run approval."""
    router = APIRouter(tags=["ui-run-approvals"])

    @router.post(
        "/ui/run-approvals/{run_approval_id}/touch/start",
        include_in_schema=False,
    )
    async def run_approval_touch_start(
        request: Request,
        run_approval_id: uuid.UUID,
        challenge_id: Annotated[uuid.UUID, Form()],
        session_ctx: UISessionContext = _touch._require_operator,
    ) -> Response:
        """Send the browser to Keycloak for the passkey touch of the list."""
        return await _start(request, session_ctx, run_approval_id, challenge_id)

    @router.get(
        "/ui/run-approvals/{run_approval_id}/touch/finish",
        include_in_schema=False,
    )
    async def run_approval_touch_finish(
        request: Request,
        run_approval_id: uuid.UUID,
        session_ctx: UISessionContext = _touch._require_operator,
        state: Annotated[str, Query(max_length=200)] = "",
    ) -> Response:
        """Approve the list with the checked passkey touch."""
        return await _finish(request, session_ctx, run_approval_id, state)

    return router
