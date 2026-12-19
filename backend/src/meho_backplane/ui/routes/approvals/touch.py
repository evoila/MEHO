# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The passkey touch of a console approve (#6215).

With ``APPROVAL_PRESENCE_TOUCH=observe``, a console approve of a
``dangerous`` or ``destructive`` request runs a passkey touch next to the
sign-in check of today. The sign-in check still decides. The touch is only
recorded: a failed touch never blocks the approval, and the audit row of
the approval says why it failed.

The steps:

* ``POST /ui/approvals/{id}/touch`` from the approval window (session and
  CSRF checked, like every console POST) makes the touch challenge of the
  request (:func:`~meho_backplane.operations.approval_presence.start_touch`)
  and shows the touch card: the request, the 6-character match code and
  the "Touch to approve" button. The reason the person typed comes in the
  form body, and the card carries it on in a hidden form field.
* ``GET /ui/approvals/{id}/touch`` shows the result page
  (:mod:`.touch_result`). It makes no challenge and takes nothing else
  from the address. With ``?challenge=<id>``, the link the command line
  got from ``POST /api/v1/approvals/{id}/touch-link`` (#6217), it shows
  the touch card of that challenge as a page, to the person who made the
  link only, while the challenge can still be used.
* ``POST /ui/approvals/{id}/touch/start`` (session and CSRF checked, like
  every console POST) sends the browser to Keycloak with the console
  client: ``acr_values=meho-touch`` and ``nonce`` = the binding hash of
  the challenge. It does not send ``max_age=0``: that asks for the
  password again, not for the passkey. A start that fails is kept in the
  database (:mod:`.touch_attempts`), so an approve without a passkey after
  it says so on its audit row, also after a restart of MEHO.
  Each start that is about to send the browser to Keycloak is counted
  for the person (:mod:`.step_limit`). Over the limit, or when the count
  cannot be made, no touch starts and the touch card comes back with one
  sentence, the same match code and the reason the person typed. A start
  that sends no prompt uses up no touch. The pending sign-in of a touch
  is stored only after the count allows the touch, so a refused start
  takes no place in the store of pending sign-ins. A refused start is
  kept like a start that could not reach Keycloak, with a reason of its
  own: the person is over the limit, or MEHO could not count the start.
* Keycloak sends the browser back to ``/ui/auth/callback``, the one return
  address the console client has. That request checks the touch and saves
  nothing. ``GET /ui/approvals/{id}/touch/finish`` then saves the
  decision, for the console session that started the touch
  (:mod:`.touch_return` has both steps and says why there are two).

A person with a MEHO passkey (added on ``/ui/account``) gets the touch
right on the card instead, with no trip to Keycloak
(:mod:`.passkey_touch`).

With ``APPROVAL_PRESENCE_TOUCH=required`` (#6216) the touch decides: the
card offers no approve without a passkey, and the approve service refuses
every approve of such a request that carries no good touch for it.

The reason of the approve is a text a person typed. Every step takes it
from the form body or from the flow kept on the server, never from the
address of a request.

All routes need the ``operator`` role
(:func:`~meho_backplane.ui.auth.middleware.require_ui_operator`). A
``read_only`` session gets ``403`` before anything is read or made.

With ``APPROVAL_PRESENCE_TOUCH=off`` no touch starts: the card step and
the start give the normal approval window, also for a card that was open
before the switch went off.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Annotated, Final

import httpx
import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse

from meho_backplane.auth.approval_sign_in import TOUCH_LEVEL_ACR
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.webauthn_service import PasskeyError, list_passkeys
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge, ApprovalRequest
from meho_backplane.operations.approval_presence import open_touch, start_touch, touch_applies
from meho_backplane.operations.approval_queue import (
    MAX_REASON_LENGTH,
    ApprovalNotFoundError,
    ApprovalRequestAlreadyDecidedError,
    approval_risk_level,
    load_approve_policy,
)
from meho_backplane.operations.approval_rights import approve_right
from meho_backplane.operations.approved_reveal import runs_when_called_again, waits_for_requester
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.flow import OAuthFlowConfigurationError, prepare_authorization_request
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.auth.routes import compute_redirect_uri, set_login_binding_cookie
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.verifier_store import TouchFlow
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.account_passkeys import passkeys_ready
from meho_backplane.ui.routes.approvals import routes as _routes
from meho_backplane.ui.routes.approvals.render import asked_by_name, set_csrf_cookie
from meho_backplane.ui.routes.approvals.sign_in import approve_sign_in_state
from meho_backplane.ui.routes.approvals.step_limit import (
    StepRefusal,
    mark_refused,
    refuse_touch_start,
    refused_step_page,
)
from meho_backplane.ui.routes.approvals.touch_attempts import (
    NOT_STARTED_NOT_CONFIGURED,
    NOT_STARTED_NOT_COUNTED,
    NOT_STARTED_RATE_LIMITED,
    NOT_STARTED_UNAVAILABLE,
    forget_failed_start,
    note_failed_start,
)
from meho_backplane.ui.routes.approvals.touch_result import render_touch_page, touch_page
from meho_backplane.ui.routes.approvals.touch_return import BINDING_COOKIE_PATH, finish_touch
from meho_backplane.ui.templating import get_templates

__all__ = ["build_touch_router"]

log = structlog.get_logger(__name__)

#: The role check of every touch route: ``read_only`` gets ``403``.
_require_operator = Depends(require_ui_operator)

#: What kind of session started a touch in the console (the challenge row's ``session_kind``).
_SESSION_KIND: Final[str] = "console"

#: What the card says when the touch could not start, by the reason kept for the audit row.
_NOT_STARTED_NOTICE: Final[dict[str, str]] = {
    NOT_STARTED_UNAVAILABLE: "MEHO could not reach Keycloak for the passkey touch.",
    NOT_STARTED_NOT_CONFIGURED: "MEHO is not set up for the passkey touch.",
}


def _touch_required() -> bool:
    """Whether only a good touch approves (``APPROVAL_PRESENCE_TOUCH=required``, #6216)."""
    return get_settings().approval_presence_touch == "required"


def _not_started_notice(not_started: str) -> str:
    """The sentence of a touch that could not start, and what the person can do now."""
    if _touch_required():
        return f"{_NOT_STARTED_NOTICE[not_started]} Try again in a moment."
    return f"{_NOT_STARTED_NOTICE[not_started]} You can approve without it below."


def _state_ref(state: str) -> str:
    """The log holds a hash of the flow id: the first 12 hex characters of its SHA-256."""
    return hashlib.sha256(state.encode("utf-8")).hexdigest()[:12]


def _account_url() -> str:
    """The person's own account page in Keycloak, where a passkey is added."""
    return f"{str(get_settings().keycloak_issuer_url).rstrip('/')}/account/"


async def _make_challenge(
    operator: Operator, request_id: uuid.UUID
) -> ApprovalPresenceChallenge | None:
    """Make the touch challenge of *request_id*; ``None`` when the request is no longer pending."""
    async with get_sessionmaker()() as db_session:
        try:
            challenge = await start_touch(
                db_session,
                operator=operator,
                request_ids=[request_id],
                channel="web",
                session_kind=_SESSION_KIND,
            )
        except ApprovalRequestAlreadyDecidedError:
            return None
        except ApprovalNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="approval_request_not_found"
            ) from exc
        await db_session.commit()
        return challenge


async def _render_card(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    *,
    reason: str,
    notice: str | None = None,
) -> HTMLResponse:
    """Make a touch challenge and render the touch card into the approval window.

    The card is for a person who can approve the request now. Everyone
    else gets the normal approval window, which says why not: the switch
    is off, the request is not ``dangerous`` or ``destructive``, it was
    decided in the meantime, the person may not approve it, or the sign-in
    is too old.
    """
    operator = await _routes._resolve_operator(session)
    (
        approval,
        reviewer_context,
        _delegation,
        _chain,
        _blocked,
    ) = await _routes._get_request_with_context_or_404(session, request_id)
    if not touch_applies(approval):
        return await _routes._render_detail_modal(request, session, request_id)
    right = approve_right(operator, approval, policy=await load_approve_policy(operator.tenant_id))
    needs_sign_in, _sign_in_url = approve_sign_in_state(operator, approval, _routes._APPROVALS_PATH)
    if not right.may_approve or needs_sign_in:
        return await _routes._render_detail_modal(request, session, request_id)
    challenge = await _make_challenge(operator, request_id)
    if challenge is None:
        return await _routes._render_detail_modal(request, session, request_id)
    return await _card(
        request,
        session,
        approval,
        challenge,
        target_name=reviewer_context.target_name,
        part_of=reviewer_context.parent_composite_op_id,
        reason=reason,
        notice=notice,
    )


async def _link_card(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    challenge_id: uuid.UUID,
) -> HTMLResponse | None:
    """The touch card of a link from the command line (#6217), as a page.

    ``POST /api/v1/approvals/{id}/touch-link`` made the challenge, so the
    page shows the match code the command line shows. Opening the page
    starts nothing: the touch starts when the person clicks "Touch to
    approve". The person types the reason on the card. ``None`` (the
    result page is shown) when the switch is off, the request no longer
    needs a touch, or the challenge is not this person's, names another
    request, was used or has ended.
    """
    if get_settings().approval_presence_touch == "off":
        return None
    operator = await _routes._resolve_operator(session)
    async with get_sessionmaker()() as db_session:
        challenge = await open_touch(
            db_session, challenge_id, operator=operator, request_id=request_id
        )
    if challenge is None:
        return None
    (
        approval,
        reviewer_context,
        _delegation,
        _chain,
        _blocked,
    ) = await _routes._get_request_with_context_or_404(session, request_id)
    if not touch_applies(approval):
        return None
    return await _card(
        request,
        session,
        approval,
        challenge,
        target_name=reviewer_context.target_name,
        part_of=reviewer_context.parent_composite_op_id,
        reason="",
        as_page=True,
    )


async def _has_passkey(session: UISessionContext) -> bool:
    """Whether the person has a MEHO passkey in this tenant.

    Raises :class:`PasskeyError` when MEHO cannot tell: a failed lookup is
    never read as "no passkey".
    """
    async with get_sessionmaker()() as db_session:
        rows = await list_passkeys(
            db_session, tenant_id=session.tenant_id, user_sub=session.operator_sub
        )
    return bool(rows)


async def _card(
    request: Request,
    session: UISessionContext,
    approval: ApprovalRequest,
    challenge: ApprovalPresenceChallenge,
    *,
    target_name: str | None,
    part_of: str | None,
    reason: str,
    notice: str | None = None,
    refused: StepRefusal | None = None,
    as_page: bool = False,
) -> HTMLResponse:
    """The touch card of *challenge*, with the reason the person typed in both forms.

    *refused* is the refusal of a start that was not allowed: the card
    shows its sentence. *as_page* renders the card as a whole page, open,
    with a field for the reason: the page of a link from the command line.
    *part_of* is the composite operation the request is one step of.

    A person with a MEHO passkey touches it right on the card
    (:mod:`.passkey_touch`); the way through Keycloak shows only when the
    browser cannot ask for a passkey. Everyone else gets the way through
    Keycloak and a link to the account page, where they add a passkey.

    When MEHO cannot tell whether the person has a passkey, the card comes
    back with status 503 and one sentence, and offers no way to approve:
    neither the touch here, nor the sign-in page, nor the approve without
    a passkey. Nothing switches to another way without the person seeing it.
    """
    ready = passkeys_ready()
    inline_touch = False
    lookup_failed: StepRefusal | None = None
    if ready:
        try:
            inline_touch = await _has_passkey(session)
        except PasskeyError as exc:
            lookup_failed = StepRefusal(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, text=exc.message
            )
    csrf_token = mint_csrf_token(str(session.session_id))
    context: dict[str, object] = {
        "approval": approval,
        "asked_by": asked_by_name(approval),
        "part_of": part_of,
        "passkeys_ready": ready,
        "inline_touch": inline_touch,
        "no_way_to_approve": lookup_failed is not None,
        "risk_level": approval_risk_level(approval),
        "target_name": target_name,
        "match_code": challenge.match_code,
        "challenge_id": str(challenge.id),
        "valid_seconds": get_settings().approval_presence_touch_valid_seconds,
        "reason": reason,
        "notice": notice,
        "refused": lookup_failed or refused,
        # Approving such a request runs nothing: the one who asked runs it once.
        "waits_for_requester": waits_for_requester(approval),
        # Of those, a call whose answer has a field only the caller gets:
        # the one who asked sends the call again with the approval id.
        "calls_again": runs_when_called_again(approval),
        "account_url": _account_url(),
        # With ``required`` the card offers no approve without the passkey.
        "touch_required": _touch_required(),
        "csrf_token": csrf_token,
        "as_page": as_page,
        "active_surface": "approvals",
    }
    template = "approvals/touch_link.html" if as_page else "approvals/_touch.html"
    response = get_templates().TemplateResponse(request, template, context)
    set_csrf_cookie(response, csrf_token)
    if lookup_failed is not None:
        return mark_refused(response, lookup_failed)
    return response


def _to_keycloak(request: Request, url: str, state: str, browser_binding: str) -> Response:
    """The answer that sends the browser to Keycloak at *url* for the touch."""
    response: Response
    if _routes._is_htmx(request):
        # htmx would swap a plain redirect into the page; this header makes
        # it load the Keycloak page as a full page.
        response = Response(
            status_code=status.HTTP_204_NO_CONTENT,
            headers={"HX-Redirect": url, "cache-control": "no-store"},
        )
    else:
        response = RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)
    set_login_binding_cookie(response, state, browser_binding, path=BINDING_COOKIE_PATH)
    return response


async def _start(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    *,
    challenge_id: uuid.UUID,
    reason: str,
) -> Response:
    """Send the browser to Keycloak for the touch of *challenge_id*.

    With the switch off, no touch starts: the answer is the normal
    approval window, also for a card that was open before the switch went
    off. A challenge that can no longer be used (it ended while the person
    read the card, or it is not this person's) gets a new card with a new
    match code. When MEHO cannot build the request to Keycloak, the card
    comes back with one sentence: the person can still approve without the
    touch, as before. The failed start is kept in the database, so the
    audit row of that approve says that a touch was tried and why it did
    not start. Neither of the two sends a prompt, so neither is counted.
    A start that is ready to go to Keycloak is counted for the person. Over
    the limit, or when MEHO cannot count, the person gets the touch card
    back with one sentence, and no touch starts (:func:`_refused_start`).
    The pending sign-in is stored only after the count allows the touch.
    """
    if get_settings().approval_presence_touch == "off":
        return await _routes._render_detail_modal(request, session, request_id)
    operator = await _routes._resolve_operator(session)
    async with get_sessionmaker()() as db_session:
        challenge = await open_touch(
            db_session, challenge_id, operator=operator, request_id=request_id
        )
    if challenge is None:
        return await _render_card(
            request,
            session,
            request_id,
            reason=reason,
            notice="That took too long. Here is a new match code.",
        )
    try:
        prepared = await prepare_authorization_request(
            redirect_uri=compute_redirect_uri(),
            return_to=touch_page(request_id),
            acr_values=TOUCH_LEVEL_ACR,
            nonce=challenge.binding_hash,
            session_id=session.session_id,
            touch=TouchFlow(
                challenge_id=challenge.id,
                request_id=request_id,
                tenant_id=session.tenant_id,
                reason=reason,
            ),
        )
    except (OAuthFlowConfigurationError, httpx.HTTPError, ValueError) as exc:
        # ``ValueError``: the discovery answer of Keycloak is not JSON.
        not_started = (
            NOT_STARTED_NOT_CONFIGURED
            if isinstance(exc, OAuthFlowConfigurationError)
            else NOT_STARTED_UNAVAILABLE
        )
        log.warning(
            "ui_approval_touch_start_failed",
            error_class=type(exc).__name__,
            touch_result=not_started,
            challenge_id=str(challenge.id),
        )
        await note_failed_start(
            session.session_id,
            request_id,
            tenant_id=session.tenant_id,
            challenge_id=challenge.id,
            reason=not_started,
        )
        return await _render_card(
            request, session, request_id, reason=reason, notice=_not_started_notice(not_started)
        )
    # The prompt is ready to go out: count this start for the person. Over
    # the limit, or when MEHO cannot count, the browser is not sent to
    # Keycloak (#6218), and the pending sign-in is not stored.
    refusal = await refuse_touch_start(operator)
    if refusal is not None:
        return await _refused_start(request, session, request_id, challenge, refusal, reason=reason)
    await prepared.register()
    await forget_failed_start(session.session_id, request_id, tenant_id=session.tenant_id)
    log.info(
        "ui_approval_touch_redirect",
        state_ref=_state_ref(prepared.state),
        challenge_id=str(challenge.id),
        approval_request_id=str(request_id),
        session_ref=session_ref(session.session_id),
    )
    return _to_keycloak(request, prepared.url, prepared.state, prepared.browser_binding)


async def _refused_start(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    challenge: ApprovalPresenceChallenge,
    refusal: StepRefusal,
    *,
    reason: str,
) -> Response:
    """The answer of a touch start that was not allowed.

    The touch card comes back as it was: the same match code, and the
    reason the person typed in both of its forms. A plain form post gets a
    full page with the sentence.

    The refused start is kept like a start that could not reach Keycloak,
    with its own reason: the person is over the limit, or MEHO could not
    count the start. So an approve without a passkey after it says on its
    audit row that a touch was tried, and why it did not start.
    """
    not_started = NOT_STARTED_NOT_COUNTED if refusal.not_counted else NOT_STARTED_RATE_LIMITED
    log.warning(
        "ui_approval_touch_start_failed",
        touch_result=not_started,
        challenge_id=str(challenge.id),
    )
    await note_failed_start(
        session.session_id,
        request_id,
        tenant_id=session.tenant_id,
        challenge_id=challenge.id,
        reason=not_started,
    )
    if not _routes._is_htmx(request):
        return refused_step_page(request, refusal, reason=reason)
    (
        approval,
        reviewer_context,
        _delegation,
        _chain,
        _blocked,
    ) = await _routes._get_request_with_context_or_404(session, request_id)
    card = await _card(
        request,
        session,
        approval,
        challenge,
        target_name=reviewer_context.target_name,
        part_of=reviewer_context.parent_composite_op_id,
        reason=reason,
        refused=refusal,
    )
    if card.status_code >= status.HTTP_400_BAD_REQUEST:
        # The card itself failed closed (MEHO cannot tell about passkeys).
        return card
    return mark_refused(card, refusal)


def build_touch_router() -> APIRouter:
    """The touch routes of the console: the card, the start and the step that saves the decision."""
    router = APIRouter(tags=["ui-approvals"])

    @router.post("/ui/approvals/{request_id}/touch", response_class=HTMLResponse)
    async def approval_touch_card(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_operator,
        reason: Annotated[str, Form(max_length=MAX_REASON_LENGTH)] = "",
    ) -> HTMLResponse:
        """The touch card, with the typed reason from the form body."""
        return await _render_card(request, session, request_id, reason=reason)

    @router.get("/ui/approvals/{request_id}/touch", response_class=HTMLResponse)
    async def approval_touch(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_operator,
        challenge: Annotated[uuid.UUID | None, Query()] = None,
    ) -> HTMLResponse:
        """The touch card of a link from the command line, else the result page."""
        if challenge is not None:
            card = await _link_card(request, session, request_id, challenge)
            if card is not None:
                return card
        return await render_touch_page(request, session, request_id)

    @router.post("/ui/approvals/{request_id}/touch/start")
    async def approval_touch_start(
        request: Request,
        request_id: uuid.UUID,
        challenge_id: Annotated[uuid.UUID, Form()],
        session: UISessionContext = _require_operator,
        reason: Annotated[str, Form(max_length=MAX_REASON_LENGTH)] = "",
    ) -> Response:
        """Send the browser to Keycloak for the passkey touch (delegates below)."""
        return await _start(request, session, request_id, challenge_id=challenge_id, reason=reason)

    @router.get("/ui/approvals/{request_id}/touch/finish")
    async def approval_touch_finish(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_operator,
        state: Annotated[str, Query(max_length=200)] = "",
    ) -> Response:
        """Save the decision of a checked passkey touch (delegates to ``touch_return``)."""
        return await finish_touch(request, session, request_id, state=state)

    return router
