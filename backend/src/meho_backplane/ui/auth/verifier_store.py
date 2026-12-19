# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Server-side store for in-flight PKCE ``code_verifier`` values.

Initiative #337 (G10.0 Frontend chassis), Task #865 (T4). The PKCE
``code_verifier`` must NOT live in a cookie -- a verifier alongside
the code on the redirect URI would defeat the property PKCE protects
(an intermediate that captures the code would also capture the
verifier). Server-side custody is the whole point.

This module ships :class:`PKCEVerifierStore`, keyed on the OAuth
``state`` parameter (which authlib generates per flow). Entries land in
:func:`meho_backplane.ui.auth.flow.build_authorization_request` and
are popped exactly once by
:func:`meho_backplane.ui.auth.flow.exchange_code_for_tokens` -- a
second callback request with the same ``state`` finds no verifier
and the flow fails-closed.

Shared by every replica
-----------------------

The flows live in the ``ui_pending_flows`` table
(:class:`~meho_backplane.ui.auth.pending_flow_models.UIPendingFlow`),
not in process memory. Keycloak may send the browser back to another
replica than the one that started the sign-in or the passkey touch;
that replica finds the flow too, so no sticky Ingress cookie is needed.

* The row key is the SHA-256 of ``state``, never ``state`` itself.
* The flow is Fernet-encrypted with ``UI_SESSION_ENCRYPTION_KEY`` (the
  key of the session tokens). A row that does not decrypt or does not
  read back is treated as unknown: the callback answers ``400``.
* :meth:`PKCEVerifierStore.pop` deletes the row and reads it in one
  ``DELETE ... RETURNING``, so of two callbacks with the same ``state``
  on two replicas only one gets the flow.
* Each call commits its own short transaction. A database error is
  raised, never read as "no flow" or as a fresh flow.

Expired-entry sweep
-------------------

Every :meth:`put` call also deletes flows older than
:data:`AUTHORIZATION_FLOW_TTL_SECONDS`. The age comes from the wall
clock (UTC) of the replica; replicas keep their clocks in sync, and a
few seconds of drift do not matter against ten minutes.

Size limit
----------

The store holds at most :data:`MAX_PENDING_FLOWS` flows. A new flow at the
limit drops the oldest one first (by start time). A flow that is kept again
after a :meth:`PKCEVerifierStore.pop` counts the same way. Two replicas that
add a flow at the same moment may go over the limit by a few rows; the next
:meth:`PKCEVerifierStore.put` brings it back.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import structlog
from cryptography.fernet import InvalidToken
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.approval_sign_in import TouchPresence
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.timestamps import as_utc
from meho_backplane.ui.auth.pending_flow_models import UIPendingFlow
from meho_backplane.ui.auth.session_store import _decrypt, _encrypt

__all__ = [
    "AUTHORIZATION_FLOW_TTL_SECONDS",
    "MAX_PENDING_FLOWS",
    "PKCEVerifierStore",
    "PendingFlow",
    "TouchFlow",
    "get_verifier_store",
    "reset_verifier_store_for_testing",
]


#: Maximum age (in seconds) of a pending authorization-code flow before
#: the stored PKCE verifier is reaped. 10 minutes is the published
#: Keycloak default ``authentication-session-lifespan`` -- a verifier
#: older than that cannot complete the flow on the IdP side anyway, so
#: we drop it. Tests override to sub-second values to exercise the
#: expiry path without sleeping.
AUTHORIZATION_FLOW_TTL_SECONDS: Final[int] = 600

#: Most pending flows the store holds at one time. When a new login
#: arrives at the limit, the oldest pending flow is dropped.
MAX_PENDING_FLOWS: Final[int] = 10_000


@dataclass(frozen=True)
class TouchFlow:
    """What a passkey touch for one console approve belongs to (#6215).

    Set on the pending flow when the console sends a person to Keycloak
    for the touch. ``challenge_id`` is the touch challenge row,
    ``request_id`` the approval request, ``tenant_id`` the tenant of the
    console page that started the touch, and ``reason`` the text the
    person typed for the approve.

    ``result`` is ``None`` until Keycloak sent the browser back. Then the
    console checks the touch and keeps the flow with the result: ``ok`` or
    the reason the touch failed. ``nonce`` is the ``nonce`` of the checked
    ID token. ``presence`` is what the ID token says about a good touch
    (``acr``, ``amr``, ``auth_time``), ``None`` otherwise. The next step of
    the console saves the decision with them.

    ``grant_card`` is set only for the touch of a standing grant change
    (#6220): the canonical text of the change the person saw
    (:func:`~meho_backplane.operations.grant_touch.grant_card`). Such a
    flow approves no request; its ``request_id`` is the challenge id.

    ``run_approval`` is true for the touch of a run approval list (#6220):
    then ``request_id`` is the id of the run approval, and the next step is
    the one of the run approval page.
    """

    challenge_id: uuid.UUID
    request_id: uuid.UUID
    tenant_id: uuid.UUID
    reason: str = ""
    run_approval: bool = False
    result: str | None = None
    nonce: str = ""
    presence: TouchPresence | None = None
    grant_card: str = ""


@dataclass(frozen=True)
class PendingFlow:
    """One unfinished authorization-code flow.

    Holds the PKCE ``code_verifier`` (server-side custody; never
    written to a cookie) and the originally-requested URL the
    callback should redirect to on success. ``created_at`` is when the
    flow started (UTC); the flow ends
    :data:`AUTHORIZATION_FLOW_TTL_SECONDS` later.

    ``browser_binding`` is the login-CSRF defence (F10, #272): a random
    per-flow secret handed to the initiating browser in a short-lived
    ``HttpOnly`` cookie at login time. The callback replays it from the
    cookie and :func:`exchange_code_for_tokens` rejects the flow when it
    is absent or mismatched -- so an attacker who starts their own login
    and induces a victim to follow the unconsumed callback URL cannot
    complete it in the victim's browser (the victim never holds the
    matching cookie). It is a distinct random value from ``state``
    precisely because ``state`` travels on the callback URL the attacker
    controls; the binding value lives only in the browser cookie.

    ``session_id`` is set only for the console's approval sign-in (#6282):
    the console session the sign-in belongs to. The callback reads it here,
    not from the session cookie, because a browser leaves that
    ``SameSite=Strict`` cookie out when the login server on another site
    sends it back.

    ``touch`` is set only for the passkey touch of a console approve
    (#6215). The console callback reads it to tell a touch from a login: a
    flow with ``touch`` never makes or replaces a console session.
    """

    code_verifier: str
    return_to: str
    browser_binding: str
    created_at: datetime
    session_id: uuid.UUID | None = None
    touch: TouchFlow | None = None


class PKCEVerifierStore:
    """Server-side store for in-flight PKCE ``code_verifier`` values.

    Keyed on ``state`` (the per-flow CSRF token authlib generates in
    :meth:`AsyncOAuth2Client.create_authorization_url`). Entries land
    in :func:`meho_backplane.ui.auth.flow.build_authorization_request`
    and are popped exactly once by
    :func:`meho_backplane.ui.auth.flow.exchange_code_for_tokens` -- a
    second callback request with the same ``state`` finds no verifier
    and the flow fails-closed.

    The flows live in the ``ui_pending_flows`` table, so the object
    holds no state of its own: every replica reads the same flows.
    """

    async def put(
        self,
        state: str,
        *,
        code_verifier: str,
        return_to: str,
        browser_binding: str,
        session_id: uuid.UUID | None = None,
        touch: TouchFlow | None = None,
    ) -> None:
        """Register a fresh flow.

        Deletes the expired flows first, so the table never grows beyond
        the live-flow set. ``browser_binding`` is the per-flow secret the
        callback cross-checks against the initiating browser's cookie
        (F10, #272).
        """
        now = _now()
        flow = PendingFlow(
            code_verifier=code_verifier,
            return_to=return_to,
            browser_binding=browser_binding,
            created_at=now,
            session_id=session_id,
            touch=touch,
        )
        async with get_sessionmaker()() as session, session.begin():
            cutoff = now - timedelta(seconds=AUTHORIZATION_FLOW_TTL_SECONDS)
            await session.execute(delete(UIPendingFlow).where(UIPendingFlow.created_at < cutoff))
            await _keep(session, state, flow)

    async def pop(self, state: str) -> PendingFlow | None:
        """Atomically remove and return the flow for *state*, or ``None``.

        Returns ``None`` when the state is unknown, already consumed,
        or past :data:`AUTHORIZATION_FLOW_TTL_SECONDS`. Callers
        translate ``None`` into a 400 -- the operator-facing shape is
        intentionally indistinguishable across the three causes
        (cookie/state replay, deep-link bookmark of an expired
        callback URL, ordinary browser-window race).
        """
        async with get_sessionmaker()() as session, session.begin():
            row = (
                await session.execute(
                    delete(UIPendingFlow)
                    .where(UIPendingFlow.state_hash == _state_hash(state))
                    .returning(UIPendingFlow.payload, UIPendingFlow.created_at)
                )
            ).one_or_none()
        if row is None:
            return None
        return _live_flow(row.payload, row.created_at)

    async def put_back(self, state: str, flow: PendingFlow) -> None:
        """Keep *flow* under *state* again, after a :meth:`pop`.

        The flow keeps the time it was first made, so it ends when it
        would have ended anyway. The passkey touch uses this between the
        return from Keycloak and the step that saves the decision. The
        limit of :data:`MAX_PENDING_FLOWS` holds here too.
        """
        async with get_sessionmaker()() as session, session.begin():
            await _keep(session, state, flow)

    async def is_touch(self, state: str) -> bool:
        """Whether the live flow for *state* is a passkey touch (#6215).

        Reads only: the flow stays in the store for its one
        :meth:`pop`. ``False`` for an unknown or ended flow.
        """
        flow = await self._read(state)
        return flow is not None and flow.touch is not None

    async def _read(self, state: str) -> PendingFlow | None:
        """The live flow for *state*, left in the store; ``None`` otherwise."""
        async with get_sessionmaker()() as session:
            row = (
                await session.execute(
                    select(UIPendingFlow.payload, UIPendingFlow.created_at).where(
                        UIPendingFlow.state_hash == _state_hash(state)
                    )
                )
            ).one_or_none()
        if row is None:
            return None
        return _live_flow(row.payload, row.created_at)

    async def size(self) -> int:
        """Return the current number of stored flows, expired ones included.

        Test-only helper -- never used on the request hot path.
        """
        async with get_sessionmaker()() as session:
            count = await session.scalar(select(func.count()).select_from(UIPendingFlow))
        return int(count or 0)


def _now() -> datetime:
    """The current time (UTC). A function, so tests can move the clock."""
    return datetime.now(UTC)


def _state_hash(state: str) -> str:
    """The row key of *state*: its SHA-256, in hex."""
    return hashlib.sha256(state.encode("utf-8")).hexdigest()


async def _keep(session: AsyncSession, state: str, flow: PendingFlow) -> None:
    """Store *flow* under *state* in the caller's transaction.

    A repeated ``state`` replaces its row. At the limit of
    :data:`MAX_PENDING_FLOWS`, the oldest flows go first.
    """
    key = _state_hash(state)
    await session.execute(delete(UIPendingFlow).where(UIPendingFlow.state_hash == key))
    count = await session.scalar(select(func.count()).select_from(UIPendingFlow)) or 0
    excess = count - MAX_PENDING_FLOWS + 1
    if excess > 0:
        oldest = (
            select(UIPendingFlow.state_hash)
            .order_by(UIPendingFlow.created_at, UIPendingFlow.state_hash)
            .limit(excess)
            .scalar_subquery()
        )
        await session.execute(delete(UIPendingFlow).where(UIPendingFlow.state_hash.in_(oldest)))
    session.add(
        UIPendingFlow(
            state_hash=key,
            payload=_encrypt(json.dumps(_flow_fields(flow))),
            created_at=flow.created_at,
        )
    )


def _live_flow(payload: bytes, created_at: datetime) -> PendingFlow | None:
    """The flow of a stored row, or ``None`` when it ended or cannot be read.

    A row that does not decrypt (another key) or has a wrong shape is
    never a flow: the callback then fails closed with its ``400``.
    """
    started = as_utc(created_at)
    if _now() - started > timedelta(seconds=AUTHORIZATION_FLOW_TTL_SECONDS):
        return None
    # A missing or broken key is raised: that is a setup error, not an
    # unknown flow.
    try:
        text = _decrypt(payload)
    except InvalidToken:
        _log_unreadable("InvalidToken")
        return None
    try:
        return _flow_from_fields(json.loads(text), started)
    except (ValueError, KeyError, TypeError) as exc:
        _log_unreadable(type(exc).__name__)
        return None


def _log_unreadable(error_type: str) -> None:
    """Log a stored flow that cannot be read; it counts as no flow."""
    structlog.get_logger(__name__).warning("ui_pending_flow_unreadable", error_type=error_type)


def _flow_fields(flow: PendingFlow) -> dict[str, Any]:
    """The JSON fields of *flow*, without ``created_at`` (a column of its own)."""
    touch = flow.touch
    return {
        "code_verifier": flow.code_verifier,
        "return_to": flow.return_to,
        "browser_binding": flow.browser_binding,
        "session_id": None if flow.session_id is None else str(flow.session_id),
        "touch": None
        if touch is None
        else {
            "challenge_id": str(touch.challenge_id),
            "request_id": str(touch.request_id),
            "tenant_id": str(touch.tenant_id),
            "reason": touch.reason,
            "run_approval": touch.run_approval,
            "result": touch.result,
            "nonce": touch.nonce,
            "presence": None
            if touch.presence is None
            else {
                "acr": touch.presence.acr,
                "amr": list(touch.presence.amr),
                "auth_time": touch.presence.auth_time,
            },
            "grant_card": touch.grant_card,
        },
    }


def _flow_from_fields(fields: dict[str, Any], created_at: datetime) -> PendingFlow:
    """Read back what :func:`_flow_fields` wrote; a wrong shape raises."""
    session_id = fields["session_id"]
    return PendingFlow(
        code_verifier=_text(fields["code_verifier"]),
        return_to=_text(fields["return_to"]),
        browser_binding=_text(fields["browser_binding"]),
        created_at=created_at,
        session_id=None if session_id is None else uuid.UUID(_text(session_id)),
        touch=None if fields["touch"] is None else _touch_from_fields(fields["touch"]),
    )


def _touch_from_fields(fields: dict[str, Any]) -> TouchFlow:
    """Read back the ``touch`` part of a stored flow; a wrong shape raises."""
    presence = fields["presence"]
    result = fields["result"]
    if not isinstance(fields["run_approval"], bool):
        raise TypeError("run_approval")
    return TouchFlow(
        challenge_id=uuid.UUID(_text(fields["challenge_id"])),
        request_id=uuid.UUID(_text(fields["request_id"])),
        tenant_id=uuid.UUID(_text(fields["tenant_id"])),
        reason=_text(fields["reason"]),
        run_approval=fields["run_approval"],
        result=None if result is None else _text(result),
        nonce=_text(fields["nonce"]),
        presence=None
        if presence is None
        else TouchPresence(
            acr=_text(presence["acr"]),
            amr=tuple(_text(method) for method in _list(presence["amr"])),
            auth_time=_whole_number(presence["auth_time"]),
        ),
        grant_card=_text(fields["grant_card"]),
    )


def _text(value: object) -> str:
    """*value* when it is a string; a ``TypeError`` otherwise."""
    if not isinstance(value, str):
        raise TypeError("expected a string")
    return value


def _list(value: object) -> list[object]:
    """*value* when it is a list; a ``TypeError`` otherwise."""
    if not isinstance(value, list):
        raise TypeError("expected a list")
    return value


def _whole_number(value: object) -> int:
    """*value* when it is a whole number (not a bool); a ``TypeError`` otherwise."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expected a whole number")
    return value


#: Process-wide verifier store. It holds no flows itself (they are in
#: the database); reset under test via
#: :func:`reset_verifier_store_for_testing`.
_VERIFIER_STORE: PKCEVerifierStore = PKCEVerifierStore()


def get_verifier_store() -> PKCEVerifierStore:
    """Return the process-wide :class:`PKCEVerifierStore`.

    A function (rather than re-exporting :data:`_VERIFIER_STORE` as a
    module attribute) so test seams that swap the store can do so with
    a single :func:`monkeypatch.setattr` against this lookup.
    """
    return _VERIFIER_STORE


def reset_verifier_store_for_testing() -> None:
    """Replace the process-wide store with a fresh instance.

    Test-only. The flows are in the database, which every test gets
    fresh; this only drops a store a test swapped in.
    """
    global _VERIFIER_STORE
    _VERIFIER_STORE = PKCEVerifierStore()
