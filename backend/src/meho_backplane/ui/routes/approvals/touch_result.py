# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The result page of the passkey touch of a console approve.

The page says where the request is now, and how the touch went. It takes
both from what MEHO stored: the status of the request, and the result of
the touch on the audit row of the approve
(``approval_auth.presence_observe``). It takes nothing from the address:
a changed query value changes nothing on the page. A request with no
recorded touch shows only its status.

The step that saves the decision renders the same page when MEHO did not
approve. It then passes the result of the touch and the refusal it has
just seen itself.

The page speaks to the person as "your" touch and "your" sign-in only
when that person made the approve. Another person of the tenant who opens
the page reads the same facts in neutral words.
"""

from __future__ import annotations

import uuid
from typing import Final

from fastapi import Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.auth.touch_token import TOUCH_OK
from meho_backplane.ui.routes.approvals import routes as _routes
from meho_backplane.ui.routes.approvals.touch_attempts import (
    NOT_STARTED_NOT_CONFIGURED,
    NOT_STARTED_NOT_COUNTED,
    NOT_STARTED_RATE_LIMITED,
    NOT_STARTED_UNAVAILABLE,
)
from meho_backplane.ui.templating import get_templates

__all__ = ["TOUCH_NOT_APPROVED_TEXT", "TOUCH_RESULT_TEXT", "render_touch_page", "touch_page"]

#: One plain sentence for each result of a touch, for the result page.
TOUCH_RESULT_TEXT: Final[dict[str, str]] = {
    TOUCH_OK: "Keycloak confirmed your passkey touch.",
    "keycloak_refused": "Keycloak did not finish the passkey touch.",
    "code_exchange_failed": "MEHO could not get the result of the passkey touch from Keycloak.",
    "keycloak_unreachable": "MEHO could not reach Keycloak to check the passkey touch.",
    "token_not_readable": "MEHO could not read the answer of Keycloak about the passkey touch.",
    "id_token_missing": "Keycloak sent no proof of the passkey touch.",
    "keys_unavailable": "MEHO could not load the keys of Keycloak to check the passkey touch.",
    "id_token_invalid": "MEHO could not check the proof of the passkey touch.",
    "other_person": "Another person made the passkey touch.",
    "nonce_mismatch": "The passkey touch was made for another approval.",
    "auth_time_before_challenge": "The passkey touch is older than this approval step.",
    "acr_not_touch_level": "The sign-in did not reach the passkey touch level.",
    "amr_without_passkey": "Keycloak did not name a passkey as the method of the touch.",
    "not_found": "MEHO does not know this passkey touch.",
    "used": "This passkey touch was already used.",
    "expired": "The passkey touch took too long.",
    "request_changed": "The request changed after the passkey touch was started.",
    "grant_changed": "The grant change is not the one the passkey touch was started for.",
    NOT_STARTED_UNAVAILABLE: "MEHO could not reach Keycloak to start the passkey touch.",
    NOT_STARTED_NOT_CONFIGURED: "MEHO is not set up to start the passkey touch.",
    NOT_STARTED_NOT_COUNTED: "MEHO could not count the passkey touch, so it did not start it.",
    NOT_STARTED_RATE_LIMITED: (
        "MEHO did not start the passkey touch: too many passkey touches were "
        "started in a short time."
    ),
}

#: One plain sentence for each HTTP status of a refused approve, for the result page.
_REFUSED_TEXT: Final[dict[int, str]] = {
    401: "MEHO did not approve the request: your sign-in is too old for an approval.",
    403: "MEHO did not approve the request: you may not approve it.",
    409: "MEHO did not approve the request: it was already decided, or its time has passed.",
}
_REFUSED_DEFAULT_TEXT: Final[str] = "MEHO did not approve the request."
#: The sentence of an approve refused for want of a good passkey touch (#6216).
TOUCH_NOT_APPROVED_TEXT: Final[str] = (
    "MEHO did not approve the request: it needs a good passkey touch. "
    "Click Approve again to start a new one."
)

#: The sentence of a good touch for a person who did not make the approve.
_OTHER_PERSON_OK_TEXT: Final[str] = "Keycloak confirmed the passkey touch of the approver."


def touch_page(request_id: uuid.UUID) -> str:
    """The address of the result page of *request_id*."""
    return f"/ui/approvals/{request_id}/touch"


async def _recorded_touch(approval: ApprovalRequest) -> str | None:
    """The result of the touch on the audit row of the approve, or ``None``.

    ``None`` for a request that is not approved, and for an approve that
    recorded no touch.
    """
    if approval.status != ApprovalRequestStatus.APPROVED.value:
        return None
    rows = select(AuditLog.payload).where(
        AuditLog.tenant_id == approval.tenant_id,
        AuditLog.path == "approval.decision",
        AuditLog.payload["approval_request_id"].as_string() == str(approval.id),
    )
    if approval.request_audit_id is not None:
        # Indexed narrowing: decision rows parent-link to the request row.
        rows = rows.where(AuditLog.parent_audit_id == approval.request_audit_id)
    async with get_sessionmaker()() as db_session:
        for payload in (await db_session.execute(rows)).scalars():
            auth = payload.get("approval_auth") if isinstance(payload, dict) else None
            if isinstance(auth, dict) and auth.get("method") == "passkey_touch":
                # APPROVAL_PRESENCE_TOUCH=required: only a good touch approves.
                return TOUCH_OK
            observe = auth.get("presence_observe") if isinstance(auth, dict) else None
            result = observe.get("result") if isinstance(observe, dict) else None
            if isinstance(result, str):
                return result
    return None


async def render_touch_page(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    *,
    touch: str | None = None,
    refused: int | None = None,
    refused_text: str | None = None,
) -> HTMLResponse:
    """Render the result page: where the request is now, and how the touch went.

    A page load passes neither *touch* nor *refused*: the page shows the
    stored status and the recorded touch, in "your" words only for the
    person who approved. The step that saves the decision passes the
    result of the touch it had, and the HTTP status of the refusal, when
    MEHO did not approve. *refused_text* is the sentence of a refusal
    whose status does not say why, for example a ``409`` for a request
    that still waits.
    """
    approval = await _routes._get_request_or_404(session, request_id)
    # The step that saves the decision speaks to the person who made it.
    own = True
    if touch is None and refused is None:
        touch = await _recorded_touch(approval)
        own = approval.reviewed_by == session.operator_sub
    touch_text = TOUCH_RESULT_TEXT.get(touch) if touch else None
    if touch == TOUCH_OK and not own:
        touch_text = _OTHER_PERSON_OK_TEXT
    context: dict[str, object] = {
        "approval": approval,
        "touch_text": touch_text,
        "touch_ok": touch == TOUCH_OK,
        "own": own,
        "approved": (refused is None and approval.status == ApprovalRequestStatus.APPROVED.value),
        "refused_text": (
            None
            if refused is None
            else refused_text or _REFUSED_TEXT.get(refused, _REFUSED_DEFAULT_TEXT)
        ),
        "active_surface": "approvals",
        "page_title": "Passkey touch",
    }
    return get_templates().TemplateResponse(request, "approvals/touch.html", context)
