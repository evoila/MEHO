# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The passkey touch of a standing grant change in the console (#6220).

With ``APPROVAL_PRESENCE_TOUCH=required`` the Permission grants page
(``/ui/grants``) makes no grant change without a passkey touch. Issuing a
grant (also one with an expiry, which raises an agent for a time) or
revoking one shows the touch card instead: the grant change as it will be
made, and a match code. The steps then are the ones of the approval touch
(:mod:`meho_backplane.ui.routes.approvals.touch`):

1. **The card.** :func:`render_grant_touch_card` counts the new card for
   the person with the touch start limit, then makes the challenge row
   (:func:`~meho_backplane.operations.grant_touch.start_grant_touch`),
   bound to a hash of the grant change the card shows. Over the limit, or
   when MEHO cannot count, no row is made: the answer is 429 or 503 with
   one sentence.
2. **The start** (``POST /ui/grants/touch/start``). The card posts its
   challenge and its grant change. MEHO first checks the change: it must
   be a valid change in MEHO's own form, and a revoke must name a grant of
   the tenant (else 422 or 404). A challenge that ended, or one that names
   another change, gets a window that says to start again. Else the start
   is counted for the person (the limit of #6218), and the browser goes
   to Keycloak with the binding hash as the ``nonce``. No answer of the
   start makes a new challenge row: a refused start or a Keycloak error
   shows the same card again.
3. **The return** from Keycloak checks the touch
   (:func:`~meho_backplane.ui.routes.approvals.touch_return.handle_touch_callback`)
   and sends the browser on to the next step.
4. **The next step** (``GET /ui/grants/touch/finish``). Only for the
   console session that started the touch, and only for a person who is a
   tenant admin. The challenge is marked used
   (:func:`~meho_backplane.operations.grant_touch.use_grant_touch`), which
   refuses a grant change that differs from the shown one. Then the grant
   change is made, with the proof of the touch on its audit row
   (``grant_touch``). A failed touch changes nothing.

The grant change travels in the card's form and, after the start, in the
flow kept on the server. The hash check at the start and at the next step
makes sure it is the change the person saw.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Final

import httpx
import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse

from meho_backplane.auth.approval_sign_in import TOUCH_LEVEL_ACR
from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge
from meho_backplane.operations.approval_presence import TouchChallengeError
from meho_backplane.operations.grant_touch import (
    GRANT_TOUCH_URL,
    grant_touch_audit,
    grant_touch_required,
    open_grant_touch,
    read_grant_card,
    start_grant_touch,
    use_grant_touch,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.flow import OAuthFlowConfigurationError, prepare_authorization_request
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.auth.routes import (
    AUTHORIZATION_STATE_EXPIRED_DETAIL,
    clear_login_binding_cookie,
    compute_redirect_uri,
)
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.touch_token import TOUCH_OK
from meho_backplane.ui.auth.verifier_store import TouchFlow
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.approvals.render import set_csrf_cookie
from meho_backplane.ui.routes.approvals.step_limit import mark_refused, refuse_touch_start
from meho_backplane.ui.routes.approvals.touch import _account_url, _to_keycloak
from meho_backplane.ui.routes.approvals.touch_result import TOUCH_RESULT_TEXT
from meho_backplane.ui.routes.approvals.touch_return import BINDING_COOKIE_PATH, _flow_of
from meho_backplane.ui.templating import get_templates

__all__ = ["GrantChangeError", "add_grant_touch_routes", "render_grant_touch_card"]

log = structlog.get_logger(__name__)

_session = Depends(require_ui_session)

#: What kind of session started a touch in the console (the challenge row's ``session_kind``).
_SESSION_KIND: Final[str] = "console"

#: The longest grant change the card form carries back (a few form fields).
_MAX_CARD_LENGTH: Final[int] = 16384

_ENDED_NOTICE: Final[str] = (
    "This passkey touch ended. Close this window and issue or revoke the grant again."
)
_NOT_STARTED_NOTICE: Final[str] = (
    "MEHO could not reach Keycloak for the passkey touch. Try again in a moment."
)
_NOT_CHANGED: Final[str] = "MEHO did not make the grant change: it needs a good passkey touch."

#: The labels of the grant fields on the card, in the order the card shows them.
_FIELD_LABELS: Final[tuple[tuple[str, str], ...]] = (
    ("principal_sub", "Principal"),
    ("principal_kind", "Principal kind"),
    ("op_id", "Operation"),
    ("op_pattern", "Operation"),
    ("connector_id", "Connector"),
    ("target_scope", "Target"),
    ("target_ids", "Targets"),
    ("verdict", "Verdict"),
    ("expires_at", "Expires"),
    ("reason", "Reason"),
)


class GrantChangeError(Exception):
    """A grant change after a good touch did not happen: the HTTP status and one sentence."""

    def __init__(self, status_code: int, text: str) -> None:
        self.status_code = status_code
        super().__init__(text)


#: Makes the grant change of a checked card (``grants._apply_change``). Raises
#: :class:`GrantChangeError` when the change is refused.
ApplyChange = Callable[[UISessionContext, Operator, dict[str, Any]], Awaitable[None]]

#: Checks a card the browser sent back (``grants._check_card``). Raises
#: :class:`GrantChangeError` (422 or 404) for a card MEHO must not use.
CheckCard = Callable[[UISessionContext, str], Awaitable[None]]


def _rows(change: dict[str, Any]) -> list[tuple[str, str]]:
    """The lines of the card: what the grant change is, field by field."""
    rows = [("Kind", f"{change.get('kind')} grant")]
    if change.get("action") == "revoke":
        rows.append(("Grant", str(change.get("grant_id"))))
        return rows
    fields = change.get("grant")
    fields = fields if isinstance(fields, dict) else {}
    for key, label in _FIELD_LABELS:
        value = fields.get(key)
        if isinstance(value, list):
            value = ", ".join(str(item) for item in value)
        if value not in (None, ""):
            rows.append((label, str(value)))
    return rows


async def render_grant_touch_card(
    request: Request,
    session: UISessionContext,
    operator: Operator,
    card: str,
) -> HTMLResponse:
    """Make a touch challenge for the grant change *card* and render the touch card.

    The new challenge is counted for the person first (the touch start
    limit). Over the limit, or when MEHO cannot count, no row is made and
    the answer is the closed window with the refusal (429 or 503).
    """
    refusal = await refuse_touch_start(operator)
    if refusal is not None:
        return mark_refused(_closed_window(request, refusal.text), refusal)
    async with get_sessionmaker()() as db_session:
        challenge = await start_grant_touch(
            db_session, operator=operator, card=card, session_kind=_SESSION_KIND
        )
        await db_session.commit()
    return _card_page(request, session, card, challenge)


def _card_page(
    request: Request,
    session: UISessionContext,
    card: str,
    challenge: ApprovalPresenceChallenge,
    *,
    notice: str | None = None,
) -> HTMLResponse:
    """The touch card of an existing *challenge*; it makes no row."""
    change = read_grant_card(card)
    csrf_token = mint_csrf_token(str(session.session_id))
    context: dict[str, object] = {
        "revoke": change.get("action") == "revoke",
        "rows": _rows(change),
        "card": card,
        "match_code": challenge.match_code,
        "challenge_id": str(challenge.id),
        "valid_seconds": get_settings().approval_presence_touch_valid_seconds,
        "account_url": _account_url(),
        "notice": notice,
        "csrf_token": csrf_token,
    }
    response = get_templates().TemplateResponse(request, "grants/_touch.html", context)
    set_csrf_cookie(response, csrf_token)
    return response


def _closed_window(request: Request, text: str) -> HTMLResponse:
    """The window of a touch that cannot go on: one sentence and Close, no form."""
    return get_templates().TemplateResponse(request, "grants/_touch_closed.html", {"text": text})


def _result_page(request: Request, text: str, status_code: int) -> HTMLResponse:
    """The page of a grant change that was not made, with the sentence why."""
    response = get_templates().TemplateResponse(
        request,
        "grants/touch_result.html",
        {"text": text, "active_surface": "grants", "page_title": "Passkey touch"},
        status_code=status_code,
    )
    response.headers["cache-control"] = "no-store"
    return response


def _not_required() -> HTTPException:
    """The answer of a touch step while the switch is not ``required``."""
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail="grant_touch_not_required")


def add_grant_touch_routes(
    router: APIRouter,
    *,
    human_admin: Callable[..., Awaitable[Operator]],
    check_card: CheckCard,
    apply_change: ApplyChange,
) -> None:
    """Add the start and the next step of the grant touch to *router*.

    *human_admin* is the dependency of the grants page that lets only a
    person who is a tenant admin change a grant; *check_card* checks a card
    the browser sent back; *apply_change* makes the checked change.
    """
    require_human_admin = Depends(human_admin)

    async def grant_touch_start(
        request: Request,
        challenge_id: Annotated[uuid.UUID, Form()],
        card: Annotated[str, Form(max_length=_MAX_CARD_LENGTH)],
        session: UISessionContext = _session,
        operator: Operator = require_human_admin,
    ) -> Response:
        """Send the browser to Keycloak for the touch of *challenge_id*.

        No answer here makes a challenge row: a bad card is 422 or 404, an
        ended challenge gets the closed window, and a refused start or a
        Keycloak error shows the same card again.
        """
        if not grant_touch_required():
            raise _not_required()
        try:
            await check_card(session, card)
        except GrantChangeError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        async with get_sessionmaker()() as db_session:
            challenge = await open_grant_touch(
                db_session, challenge_id, operator=operator, card=card
            )
        if challenge is None:
            return _closed_window(request, _ENDED_NOTICE)
        try:
            prepared = await prepare_authorization_request(
                redirect_uri=compute_redirect_uri(),
                return_to=GRANT_TOUCH_URL,
                acr_values=TOUCH_LEVEL_ACR,
                nonce=challenge.binding_hash,
                session_id=session.session_id,
                touch=TouchFlow(
                    challenge_id=challenge.id,
                    request_id=challenge.id,
                    tenant_id=session.tenant_id,
                    grant_card=card,
                ),
            )
        except (OAuthFlowConfigurationError, httpx.HTTPError, ValueError) as exc:
            log.warning(
                "ui_grant_touch_start_failed",
                error_class=type(exc).__name__,
                challenge_id=str(challenge.id),
            )
            return _card_page(request, session, card, challenge, notice=_NOT_STARTED_NOTICE)
        refusal = await refuse_touch_start(operator)
        if refusal is not None:
            card_page = _card_page(request, session, card, challenge, notice=refusal.text)
            return mark_refused(card_page, refusal)
        await prepared.register()
        log.info(
            "ui_grant_touch_redirect",
            challenge_id=str(challenge.id),
            session_ref=session_ref(session.session_id),
        )
        return _to_keycloak(request, prepared.url, prepared.state, prepared.browser_binding)

    async def grant_touch_finish(
        request: Request,
        session: UISessionContext = _session,
        operator: Operator = require_human_admin,
        state: Annotated[str, Query(max_length=200)] = "",
    ) -> Response:
        """Make the grant change of a checked touch, for the session that started it.

        The admin check runs first, so a session that may not change grants
        gets 403 before its ``state`` is read.
        """
        _pending, touch, session_id = await _flow_of(request, state, checked=True)
        if not touch.grant_card:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=AUTHORIZATION_STATE_EXPIRED_DETAIL
            )
        if session.session_id != session_id:
            log.warning("ui_grant_touch_other_session", session_ref=session_ref(session_id))
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This passkey touch was started in another console session.",
            )
        if not grant_touch_required():
            raise _not_required()
        result = touch.result or ""
        audit: dict[str, Any] | None = None
        if result == TOUCH_OK and touch.presence is not None:
            async with get_sessionmaker()() as db_session:
                try:
                    challenge = await use_grant_touch(
                        db_session,
                        touch.challenge_id,
                        operator=operator,
                        nonce=touch.nonce,
                        card=touch.grant_card,
                    )
                except TouchChallengeError as exc:
                    result = exc.reason
                else:
                    await db_session.commit()
                    audit = grant_touch_audit(challenge, touch.presence)
        log.info(
            "ui_grant_touch_done",
            challenge_id=str(touch.challenge_id),
            touch_result=result,
            operator_sub=operator.sub,
            session_ref=session_ref(session.session_id),
        )
        response: Response
        if audit is None:
            structlog.contextvars.bind_contextvars(
                audit_outcome="refused", audit_error={"error_code": "touch_required"}
            )
            reason = TOUCH_RESULT_TEXT.get(result)
            text = f"{_NOT_CHANGED} {reason}" if reason else _NOT_CHANGED
            response = _result_page(request, text, status.HTTP_401_UNAUTHORIZED)
        else:
            structlog.contextvars.bind_contextvars(audit_grant_touch=audit)
            try:
                await apply_change(session, operator, read_grant_card(touch.grant_card))
            except GrantChangeError as exc:
                structlog.contextvars.bind_contextvars(audit_outcome="refused")
                response = _result_page(request, str(exc), exc.status_code)
            else:
                response = RedirectResponse(url=GRANT_TOUCH_URL, status_code=status.HTTP_302_FOUND)
        clear_login_binding_cookie(response, state, path=BINDING_COOKIE_PATH)
        return response

    router.add_api_route(
        "/ui/grants/touch/start", grant_touch_start, methods=["POST"], response_model=None
    )
    router.add_api_route(
        "/ui/grants/touch/finish", grant_touch_finish, methods=["GET"], response_model=None
    )
