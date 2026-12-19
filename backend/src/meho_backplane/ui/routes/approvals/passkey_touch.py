# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The passkey touch right on the approvals page, with no trip to Keycloak.

A person who added a passkey on the account page (``/ui/account``) clicks
"Touch to approve" on the touch card. The browser asks for the passkey
(Touch ID, Face ID, Windows Hello or a security key) on the same page, and
the approval window shows the result in place. The person stays in the
approvals list.

* ``POST /ui/approvals/{id}/passkey/begin`` (form field ``challenge_id``,
  the touch challenge of the card) answers the options for
  ``navigator.credentials.get()`` as JSON. The options ask for user
  verification and allow only the person's passkeys in this tenant.
* ``POST /ui/approvals/{id}/passkey/finish`` (form fields
  ``challenge_id``, ``credential``: the browser's answer as JSON text, and
  ``reason``) checks the touch and approves. The answer is the outcome
  card, swapped into the approval window.

The passkey challenge carries :func:`passkey_binding`: a hash of the touch
challenge, the request, the tenant, the person, the binding hash and the
card hash. So a touch counts only for the card the person saw, in this
tenant, once, and only until the touch challenge ends. The approve then
marks the touch challenge used in the same transaction
(:func:`~meho_backplane.operations.approval_presence.use_touch`), which
refuses it when the request changed after the card was shown.

Every failure approves nothing, with ``APPROVAL_PRESENCE_TOUCH=observe``
too: a passkey answer MEHO did not accept, a used or old challenge, a
changed request. The touch card comes back with one sentence and a new
match code, with status 400, 409 or 503 and the header
:data:`PASSKEY_REFUSED_HEADER` (``approval-passkey-touch.js`` swaps it in).

The audit row of the approve names the touch: ``touch_method``
``webauthn`` and MEHO's id of the passkey (never the credential id of the
device). With ``required`` it is the ``presence`` block of a
``passkey_touch`` approve; with ``observe`` it is ``presence_observe``.

Both routes need the ``operator`` role, the CSRF token, and a person: the
robot login of test mode or a machine login gets ``403``. With the switch
``off`` no touch starts. Both stay out of the OpenAPI document.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import replace
from typing import Annotated, Final

import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.approval_sign_in import TOUCH_AMR, ApprovalAuth, TouchPresence
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.auth.webauthn_service import (
    PasskeyError,
    PasskeyRefusedError,
    begin_assertion,
    verify_assertion,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalPresenceChallenge
from meho_backplane.operations.approval_presence import (
    TouchChallengeError,
    open_touch,
    touch_binding,
    use_touch,
)
from meho_backplane.operations.approval_queue import MAX_REASON_LENGTH
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_operator
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.touch_token import TOUCH_OK
from meho_backplane.ui.routes.approvals import routes as _routes
from meho_backplane.ui.routes.approvals import touch as _touch
from meho_backplane.ui.routes.approvals.step_limit import mark_refused, refuse_touch_start
from meho_backplane.yolo_mode import is_test_mode_robot

__all__ = [
    "PASSKEY_BINDING_ALGORITHM",
    "PASSKEY_REFUSED_HEADER",
    "build_passkey_touch_router",
    "passkey_binding",
]

log = structlog.get_logger(__name__)

_require_operator = Depends(require_ui_operator)

#: The name and version of :func:`passkey_binding`.
PASSKEY_BINDING_ALGORITHM: Final[str] = "sha256/meho-passkey-approve-v1"

#: The header of a refused touch, so the console script swaps the card in.
PASSKEY_REFUSED_HEADER: Final[str] = "Meho-Passkey-Touch-Refused"

#: The ``touch_method`` of a touch MEHO checked itself.
TOUCH_METHOD_WEBAUTHN: Final[str] = "webauthn"

#: The largest browser answer MEHO reads. A real one is a few KiB.
_MAX_CREDENTIAL_LENGTH: Final[int] = 64 * 1024

_OFF = "The passkey touch is off on this MEHO. Open the request again."
_CARD_GONE = "This passkey step is not valid any more. Here is a new match code."
_NOT_A_PERSON = "Only a person can approve with a passkey."


def passkey_binding(challenge: ApprovalPresenceChallenge, request_id: uuid.UUID) -> str:
    """The binding hash of the passkey challenge of one touch card.

    SHA-256 over one fixed JSON text of the algorithm name, the touch
    challenge id, *request_id*, the tenant, the person, and the binding
    hash and card hash of the touch challenge. The binding hash already
    names each request's parameters and preview, so a change of any of
    them gives another hash.
    """
    encoding = {
        "algorithm": PASSKEY_BINDING_ALGORITHM,
        "challenge_id": str(challenge.id),
        "request_id": str(request_id),
        "tenant_id": str(challenge.tenant_id),
        "approver_sub": challenge.approver_sub,
        "binding_hash": challenge.binding_hash,
        "card_hash": challenge.card_hash,
    }
    text = json.dumps(encoding, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


async def _person(session: UISessionContext) -> Operator:
    """The operator of the session; ``403`` when it is not a person."""
    operator = await _routes._resolve_operator(session)
    if operator.principal_kind != PrincipalKind.USER or is_test_mode_robot(operator):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_NOT_A_PERSON)
    return operator


async def _open(
    operator: Operator, challenge_id: uuid.UUID, request_id: uuid.UUID
) -> ApprovalPresenceChallenge | None:
    async with get_sessionmaker()() as db_session:
        return await open_touch(db_session, challenge_id, operator=operator, request_id=request_id)


def _refusal_status(exc: PasskeyError) -> int:
    if isinstance(exc, PasskeyRefusedError):
        return status.HTTP_400_BAD_REQUEST
    return status.HTTP_503_SERVICE_UNAVAILABLE


async def _begin(
    session: UISessionContext, request_id: uuid.UUID, challenge_id: uuid.UUID
) -> Response:
    """The options of the browser's passkey prompt, for the touch card of *challenge_id*."""
    if get_settings().approval_presence_touch == "off":
        return PlainTextResponse(_OFF, status_code=status.HTTP_409_CONFLICT)
    operator = await _person(session)
    challenge = await _open(operator, challenge_id, request_id)
    if challenge is None:
        return PlainTextResponse(_CARD_GONE, status_code=status.HTTP_409_CONFLICT)
    # Each prompt counts as a touch start for the person, as on the way
    # through Keycloak.
    refusal = await refuse_touch_start(operator)
    if refusal is not None:
        return mark_refused(PlainTextResponse(refusal.text), refusal)
    try:
        async with get_sessionmaker()() as db_session:
            options = await begin_assertion(
                db_session,
                tenant_id=operator.tenant_id,
                user_sub=operator.sub,
                binding_hash=passkey_binding(challenge, request_id),
            )
    except PasskeyError as exc:
        return PlainTextResponse(exc.message, status_code=_refusal_status(exc))
    return Response(
        content=options, media_type="application/json", headers={"Cache-Control": "no-store"}
    )


async def _refused(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    *,
    reason: str,
    text: str,
    status_code: int,
) -> Response:
    """The touch card again, with *text* and a new match code; nothing is approved."""
    card = await _touch._render_card(request, session, request_id, reason=reason, notice=text)
    # A card that failed closed itself (503: MEHO cannot tell about
    # passkeys) keeps its status.
    if card.status_code < status.HTTP_400_BAD_REQUEST:
        card.status_code = status_code
    card.headers[PASSKEY_REFUSED_HEADER] = "1"
    card.headers["cache-control"] = "no-store"
    return card


async def _finish(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    *,
    challenge_id: uuid.UUID,
    credential: str,
    reason: str,
) -> Response:
    """Check the touch of the card *challenge_id* and approve *request_id*."""
    if get_settings().approval_presence_touch == "off":
        return await _routes._render_detail_modal(request, session, request_id)
    operator = await _person(session)
    challenge = await _open(operator, challenge_id, request_id)
    if challenge is None:
        return await _refused(
            request, session, request_id, reason=reason, text=_CARD_GONE, status_code=409
        )
    try:
        async with get_sessionmaker()() as db_session:
            passkey = await verify_assertion(
                db_session,
                tenant_id=operator.tenant_id,
                user_sub=operator.sub,
                credential_json=credential,
                binding_hash=passkey_binding(challenge, request_id),
            )
    except PasskeyError as exc:
        return await _refused(
            request,
            session,
            request_id,
            reason=reason,
            text=exc.message,
            status_code=_refusal_status(exc),
        )
    presence = TouchPresence(
        acr=TOUCH_METHOD_WEBAUTHN,
        amr=(TOUCH_AMR,),
        auth_time=int(time.time()),
        touch_method=TOUCH_METHOD_WEBAUTHN,
        passkey_id=str(passkey.id),
    )

    async def _record(db_session: AsyncSession, auth: ApprovalAuth) -> ApprovalAuth:
        # Raises when the request changed since the card was shown, or the
        # touch challenge was used: the approve rolls back.
        used = await use_touch(
            db_session, challenge.id, operator=operator, nonce=challenge.binding_hash
        )
        if get_settings().approval_presence_touch == "required":
            return replace(
                auth, method="passkey_touch", presence=presence, binding=touch_binding(used)
            )
        return replace(
            auth,
            presence_observe={
                "result": TOUCH_OK,
                "challenge_id": str(challenge.id),
                "touch_method": TOUCH_METHOD_WEBAUTHN,
                "passkey_id": str(passkey.id),
            },
        )

    try:
        answer = await _routes._decide(
            request, session, request_id, decision="approved", reason=reason, amend_auth=_record
        )
    except TouchChallengeError as exc:
        return await _refused(
            request, session, request_id, reason=reason, text=str(exc), status_code=409
        )
    # A refused approve answers the detail card; only a saved decision
    # carries the trigger of the outcome card.
    if answer.headers.get("HX-Trigger") == "meho:approval-decided":
        log.info(
            "ui_approval_passkey_touch_done",
            approval_request_id=str(request_id),
            challenge_id=str(challenge.id),
            passkey_id=str(passkey.id),
            operator_sub=operator.sub,
            session_ref=session_ref(session.session_id),
        )
    return answer


def build_passkey_touch_router() -> APIRouter:
    """The two routes of the passkey touch on the approvals page."""
    router = APIRouter(tags=["ui-approvals"], include_in_schema=False)

    @router.post("/ui/approvals/{request_id}/passkey/begin")
    async def approval_passkey_begin(
        request_id: uuid.UUID,
        challenge_id: Annotated[uuid.UUID, Form()],
        session: UISessionContext = _require_operator,
    ) -> Response:
        """The options of the browser's passkey prompt, as JSON."""
        return await _begin(session, request_id, challenge_id)

    @router.post("/ui/approvals/{request_id}/passkey/finish")
    async def approval_passkey_finish(
        request: Request,
        request_id: uuid.UUID,
        challenge_id: Annotated[uuid.UUID, Form()],
        session: UISessionContext = _require_operator,
        credential: Annotated[str, Form(max_length=_MAX_CREDENTIAL_LENGTH)] = "",
        reason: Annotated[str, Form(max_length=MAX_REASON_LENGTH)] = "",
    ) -> Response:
        """Check the touch and approve; the outcome card or the touch card again."""
        return await _finish(
            request,
            session,
            request_id,
            challenge_id=challenge_id,
            credential=credential,
            reason=reason,
        )

    return router
