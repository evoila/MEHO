# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The way back from Keycloak after the passkey touch of a console approve.

The way back has two steps, because of one fact about browsers: the
session cookie of the console is ``SameSite=Strict``, so a browser leaves
it out on the request that Keycloak sends it to. That request cannot
prove which console session the browser has now.

1. **The return** (:func:`handle_touch_callback`, called by
   ``/ui/auth/callback``). It checks the touch and saves no decision. It
   keeps the checked result with the flow, on the server, and answers
   with a small page that makes the browser load the next step by
   itself. A redirect would not do: the browser would still count the
   next request as one that Keycloak started, and leave the cookie out
   again.
2. **The next step** (:func:`finish_touch`, ``GET
   /ui/approvals/{id}/touch/finish``). This request is one of the console
   itself, so it carries the session cookie. Only when that session is
   the one that started the touch does MEHO save the decision, with the
   sign-in check of today. Another session saves nothing and approves
   nothing. With no session, the console sends the browser to the login,
   as on every page, and nothing is saved.

Neither step makes or replaces a console session, and no token of the
touch is stored. With ``APPROVAL_PRESENCE_TOUCH=off`` both steps answer
like an unknown ``state``: a touch that started before the switch went
off is not accepted.
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Final
from urllib.parse import quote

import structlog
from fastapi import HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.approval_sign_in import ApprovalAuth, TouchPresence
from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge, ApprovalRequest
from meho_backplane.db.timestamps import as_utc
from meho_backplane.operations.approval_presence import (
    TouchChallengeError,
    touch_binding,
    use_touch,
)
from meho_backplane.operations.approval_queue import (
    ApprovalAskerBlockedError,
    ApprovalTouchRequiredError,
)
from meho_backplane.operations.grant_touch import GRANT_TOUCH_URL
from meho_backplane.operations.run_approval_touch import run_touch_page
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.flow import (
    OAuthFlowError,
    _verify_browser_binding,
    get_verifier_store,
)
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.auth.refresh import load_fresh_session
from meho_backplane.ui.auth.routes import (
    AUTHORIZATION_STATE_EXPIRED_DETAIL,
    clear_login_binding_cookie,
    compute_redirect_uri,
    login_binding_cookie_name,
    login_location,
)
from meho_backplane.ui.auth.session_cookie import read_session_cookie
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.touch_token import (
    TOUCH_OK,
    TouchTokenError,
    check_touch_claims,
    fetch_touch_id_token,
    read_touch_id_token,
)
from meho_backplane.ui.auth.verifier_store import PendingFlow, TouchFlow
from meho_backplane.ui.routes.approvals import routes as _routes
from meho_backplane.ui.routes.approvals.run_watch import start_approved_run
from meho_backplane.ui.routes.approvals.touch_result import (
    TOUCH_NOT_APPROVED_TEXT,
    render_touch_page,
    touch_page,
)
from meho_backplane.ui.templating import get_templates

__all__ = ["BINDING_COOKIE_PATH", "finish_touch", "handle_touch_callback"]

log = structlog.get_logger(__name__)

#: The path of the browser-binding cookie of a touch flow. Wider than the
#: one of a login (``/ui/auth``): the browser must send the cookie on the
#: return (``/ui/auth/callback``) and on the next step
#: (``/ui/approvals/{id}/touch/finish``).
BINDING_COOKIE_PATH: Final[str] = "/ui"

#: The answer when the browser has another console session than the one that started the touch.
_OTHER_SESSION_DETAIL: Final[str] = (
    "approval_touch_other_session: this passkey touch was started in another "
    "console session. Open the request again and click Approve."
)


async def _load_challenge(challenge_id: uuid.UUID) -> ApprovalPresenceChallenge | None:
    async with get_sessionmaker()() as db_session:
        return await db_session.get(ApprovalPresenceChallenge, challenge_id)


async def _touch_result(
    request: Request, *, pending: PendingFlow, state: str, idp_error: str | None, operator: Operator
) -> tuple[str, str, TouchPresence | None]:
    """Check the touch: ``(the result, the nonce of the ID token, the presence)``.

    The result is ``ok`` or the reason the touch fails. The presence is
    what the ID token says about a good touch, ``None`` otherwise. Nothing
    here raises: in ``observe`` a failed touch is only recorded, and in
    ``required`` the approve refuses it.
    """
    touch = pending.touch
    assert touch is not None
    if idp_error:
        return "keycloak_refused", "", None
    try:
        id_token = await fetch_touch_id_token(
            pending=pending,
            state=state,
            authorization_response=str(request.url),
            redirect_uri=compute_redirect_uri(),
        )
        claims = await read_touch_id_token(id_token)
    except TouchTokenError as exc:
        return exc.reason, "", None
    challenge = await _load_challenge(touch.challenge_id)
    if challenge is None:
        return "not_found", "", None
    result = check_touch_claims(
        claims,
        sub=operator.sub,
        binding_hash=challenge.binding_hash,
        challenge_created_at=as_utc(challenge.created_at),
    )
    nonce = claims.get("nonce")
    presence = None
    if result == TOUCH_OK:
        # check_touch_claims passed: acr is the touch level, amr is a list
        # and auth_time a whole number.
        presence = TouchPresence(
            acr=str(claims["acr"]),
            amr=tuple(str(item) for item in claims["amr"]),
            auth_time=int(claims["auth_time"]),
        )
    return result, nonce if isinstance(nonce, str) else "", presence


async def _flow_of(
    request: Request, state: str, *, checked: bool
) -> tuple[PendingFlow, TouchFlow, uuid.UUID]:
    """Take the touch flow of *state* from the store and check the browser that carries it.

    Returns the flow, its touch part and the id of the console session
    that started it. *checked* says which flow is wanted: one that still
    waits for the return from Keycloak (``False``), or one whose touch the
    return has checked (``True``). So a return cannot be sent twice, and
    the next step cannot run before the return.

    The same recoverable ``400`` as the login callback for an unknown or
    ended ``state``, for a browser that did not start the flow, and for
    every flow while the switch is off.
    """
    pending = await get_verifier_store().pop(state)
    try:
        if (
            get_settings().approval_presence_touch == "off"
            or pending is None
            or pending.touch is None
            or pending.session_id is None
            or (pending.touch.result is not None) != checked
        ):
            raise OAuthFlowError("unknown_or_expired_state")
        _verify_browser_binding(pending, request.cookies.get(login_binding_cookie_name(state)))
    except OAuthFlowError as exc:
        log.warning("ui_approval_touch_flow_rejected", error=str(exc), state=state, checked=checked)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=AUTHORIZATION_STATE_EXPIRED_DETAIL
        ) from exc
    return pending, pending.touch, pending.session_id


async def _started_by(
    request: Request, touch: TouchFlow, session_id: uuid.UUID
) -> UISessionContext | None:
    """The console session that started the touch, or ``None`` when it has ended.

    A browser can still send the session cookie on the return, when
    Keycloak is on the same site as MEHO. When that cookie names another
    session, the return is refused with ``403`` at once. The step that
    saves the decision checks the session in every case.
    """
    cookie = read_session_cookie(request.scope)
    if cookie and cookie != str(session_id):
        log.warning("ui_approval_touch_other_session", session_ref=session_ref(session_id))
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_OTHER_SESSION_DETAIL)
    decrypted = await load_fresh_session(session_id)
    if decrypted is None:
        return None
    return UISessionContext(
        session_id=session_id, operator_sub=decrypted.operator_sub, tenant_id=touch.tenant_id
    )


def _back_page(touch: TouchFlow) -> str:
    """The console page the touch belongs to: the request, the run approval or the grants page (#6220)."""
    if touch.grant_card:
        return GRANT_TOUCH_URL
    if touch.run_approval:
        return run_touch_page(touch.request_id)
    return touch_page(touch.request_id)


def _finish_path(touch: TouchFlow) -> str:
    """The path of the next step, the one that saves the decision."""
    if touch.grant_card:
        return f"{GRANT_TOUCH_URL}/touch/finish"
    if touch.run_approval:
        return f"{run_touch_page(touch.request_id)}/touch/finish"
    return f"/ui/approvals/{touch.request_id}/touch/finish"


async def handle_touch_callback(request: Request, *, state: str, idp_error: str | None) -> Response:
    """The return from Keycloak: check the passkey touch, and save no decision.

    Called by ``/ui/auth/callback`` for a ``state`` whose flow is a touch.
    The order:

    1. Take the flow from the store and check the browser binding, as the
       login callback does. A failure is a ``400``.
    2. Find the console session that started the touch. An ended session
       goes to the login; the cookie of another session is a ``403``.
    3. Check the role of that session, as the touch routes do. A
       ``read_only`` session is a ``403``, before the code is swapped.
    4. Check the touch. The result is ``ok`` or a reason.
    5. Keep the flow again, now with the result, and answer with the page
       that makes the browser load the next step (:func:`finish_touch`).

    Nothing is approved here, and the challenge is not marked used.
    """
    pending, touch, session_id = await _flow_of(request, state, checked=False)
    session = await _started_by(request, touch, session_id)
    if session is None:
        return RedirectResponse(
            url=login_location(_back_page(touch)), status_code=status.HTTP_302_FOUND
        )
    await require_ui_operator(request, session)
    operator = await _routes._resolve_operator(session)
    result, nonce, presence = await _touch_result(
        request, pending=pending, state=state, idp_error=idp_error, operator=operator
    )
    # The code is used up, so its verifier is not kept.
    await get_verifier_store().put_back(
        state,
        replace(
            pending,
            code_verifier="",
            touch=replace(touch, result=result, nonce=nonce, presence=presence),
        ),
    )
    log.info(
        "ui_approval_touch_checked",
        approval_request_id=str(touch.request_id),
        challenge_id=str(touch.challenge_id),
        touch_result=result,
        session_ref=session_ref(session_id),
    )
    response = get_templates().TemplateResponse(
        request,
        "approvals/touch_return.html",
        {"finish_url": f"{_finish_path(touch)}?state={quote(state, safe='')}"},
    )
    response.headers["cache-control"] = "no-store"
    return response


async def finish_touch(
    request: Request, session: UISessionContext, request_id: uuid.UUID, *, state: str
) -> Response:
    """Save the decision of a checked touch, for the console session that started it.

    *session* is the console session of this request, from its cookie.
    The order:

    1. Take the checked flow of *state* from the store and check the
       browser binding. A failure, or a flow of another request, is a
       ``400``. The flow is gone after this step in every case.
    2. Compare the sessions. A session that did not start the touch is a
       ``403``: nothing is saved and nothing is approved.
    3. Approve in one transaction with the mark on the challenge. With
       ``observe`` the sign-in check of today decides: the result of the
       touch goes on the audit row, and a failed touch does not stop the
       approve. With ``required`` (#6216) the approve records the touch
       as its proof (method ``passkey_touch``, presence and binding), and
       ``approve_request`` refuses it without a good touch for this
       request.
    4. Approved: send the browser to the result page. Not approved: show
       the result page at once, with the reason and the HTTP status of the
       refusal (``401``, ``403`` or ``409``). When the login that asked is
       blocked, or the block list cannot be read, the page says the
       sentence of the approve dialog: the request waits.
    """
    _pending, touch, session_id = await _flow_of(request, state, checked=True)
    if touch.grant_card or touch.run_approval or touch.request_id != request_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=AUTHORIZATION_STATE_EXPIRED_DETAIL
        )
    if session.session_id != session_id:
        log.warning("ui_approval_touch_other_session", session_ref=session_ref(session_id))
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_OTHER_SESSION_DETAIL)
    operator = await _routes._resolve_operator(session)
    assert touch.result is not None
    recorded = [touch.result]

    async def _record(db_session: AsyncSession, auth: ApprovalAuth) -> ApprovalAuth:
        challenge = None
        if recorded[0] == TOUCH_OK:
            try:
                challenge = await use_touch(
                    db_session, touch.challenge_id, operator=operator, nonce=touch.nonce
                )
            except TouchChallengeError as exc:
                recorded[0] = exc.reason
        if get_settings().approval_presence_touch == "required":
            if challenge is None or touch.presence is None:
                # No proof of a touch: approve_request refuses the approve.
                return auth
            return replace(
                auth,
                method="passkey_touch",
                presence=touch.presence,
                binding=touch_binding(challenge),
            )
        return replace(
            auth,
            presence_observe={"result": recorded[0], "challenge_id": str(touch.challenge_id)},
        )

    refused: int | None = None
    refused_text: str | None = None
    approval: ApprovalRequest | None = None
    try:
        approval = await _routes._commit_decision(
            operator=operator,
            request_id=request_id,
            decision="approved",
            reason=touch.reason,
            amend_auth=_record,
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_404_NOT_FOUND:
            raise
        # The answer is the result page with the HTTP status of the
        # refusal, so the audit middleware keeps this request as a refusal.
        # The audit row also names the kind of refusal.
        structlog.contextvars.bind_contextvars(
            audit_outcome="refused",
            audit_error={"error_code": _routes._refusal_code(exc.detail)},
        )
        refused = exc.status_code
        if isinstance(exc.__cause__, ApprovalAskerBlockedError):
            refused_text = str(exc.detail)
        elif isinstance(exc.__cause__, ApprovalTouchRequiredError):
            refused_text = TOUCH_NOT_APPROVED_TEXT
    log.info(
        "ui_approval_touch_done",
        approval_request_id=str(request_id),
        challenge_id=str(touch.challenge_id),
        touch_result=recorded[0],
        approved=approval is not None,
        operator_sub=operator.sub,
        session_ref=session_ref(session.session_id),
    )
    response: Response
    if approval is None:
        response = await render_touch_page(
            request,
            session,
            request_id,
            touch=recorded[0],
            refused=refused,
            refused_text=refused_text,
        )
        if refused is not None:
            response.status_code = refused
        response.headers["cache-control"] = "no-store"
    else:
        # The approval is saved. The run goes to the background, as after
        # a normal console approve.
        await start_approved_run(operator, approval)
        response = RedirectResponse(url=touch_page(request_id), status_code=status.HTTP_302_FOUND)
    clear_login_binding_cookie(response, state, path=BINDING_COOKIE_PATH)
    return response
