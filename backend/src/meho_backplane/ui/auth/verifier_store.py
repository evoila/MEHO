# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Server-side store for in-flight PKCE ``code_verifier`` values.

Initiative #337 (G10.0 Frontend chassis), Task #865 (T4). The PKCE
``code_verifier`` must NOT live in a cookie -- a verifier alongside
the code on the redirect URI would defeat the property PKCE protects
(an intermediate that captures the code would also capture the
verifier). Server-side custody is the whole point.

This module ships :class:`PKCEVerifierStore` -- a per-process dict
keyed on the OAuth ``state`` parameter (which authlib generates per
flow). Entries land in
:func:`meho_backplane.ui.auth.flow.build_authorization_request` and
are popped exactly once by
:func:`meho_backplane.ui.auth.flow.exchange_code_for_tokens` -- a
second callback request with the same ``state`` finds no verifier
and the flow fails-closed.

Concurrency
-----------

The store is guarded by an :class:`asyncio.Lock`. Single-worker
uvicorn keeps the dict simple; a multi-worker deploy would need a
Redis-backed shared custody surface (tracked alongside the JWKS-cache
upgrade under Initiative #337).

Expired-entry sweep
-------------------

Every :meth:`put` call also drops entries older than
:data:`AUTHORIZATION_FLOW_TTL_SECONDS`. The sweep is bounded by the
map's size, runs under the lock, and amortises over the login
cadence (one drop pass per fresh login -- realistic under any
operator-facing traffic shape). No background task is needed.

Size limit
----------

The store holds at most :data:`MAX_PENDING_FLOWS` flows. A new flow at the
limit drops the oldest one first (insertion order is age order). A flow
that is kept again after a :meth:`PKCEVerifierStore.pop` counts the same way.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass
from typing import Final

from meho_backplane.auth.approval_sign_in import TouchPresence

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
#: the in-memory PKCE verifier is reaped. 10 minutes is the published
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
    callback should redirect to on success. ``created_at`` is the
    monotonic-clock value at registration so the reaper can drop
    abandoned entries without depending on wall-clock skew.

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
    created_at: float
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

    Tests reach :func:`reset_verifier_store_for_testing` between cases
    to clear state.
    """

    def __init__(self) -> None:
        self._flows: dict[str, PendingFlow] = {}
        self._lock = asyncio.Lock()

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

        Runs a bounded expired-entry sweep before the insert so the
        map never grows beyond the live-flow set. ``browser_binding`` is
        the per-flow secret the callback cross-checks against the
        initiating browser's cookie (F10, #272).
        """
        now = time.monotonic()
        async with self._lock:
            # Reap stale entries first. Bounded by the current size of
            # the map; one pass per fresh login under any traffic shape.
            stale = [
                key
                for key, flow in self._flows.items()
                if now - flow.created_at > AUTHORIZATION_FLOW_TTL_SECONDS
            ]
            for key in stale:
                del self._flows[key]
            self._make_room(state)
            self._flows[state] = PendingFlow(
                code_verifier=code_verifier,
                return_to=return_to,
                browser_binding=browser_binding,
                created_at=now,
                session_id=session_id,
                touch=touch,
            )

    async def pop(self, state: str) -> PendingFlow | None:
        """Atomically remove and return the flow for *state*, or ``None``.

        Returns ``None`` when the state is unknown, already consumed,
        or past :data:`AUTHORIZATION_FLOW_TTL_SECONDS`. Callers
        translate ``None`` into a 400 -- the operator-facing shape is
        intentionally indistinguishable across the three causes
        (cookie/state replay, deep-link bookmark of an expired
        callback URL, ordinary browser-window race).
        """
        now = time.monotonic()
        async with self._lock:
            flow = self._flows.pop(state, None)
            if flow is None:
                return None
            if now - flow.created_at > AUTHORIZATION_FLOW_TTL_SECONDS:
                return None
            return flow

    async def put_back(self, state: str, flow: PendingFlow) -> None:
        """Keep *flow* under *state* again, after a :meth:`pop`.

        The flow keeps the time it was first made, so it ends when it
        would have ended anyway. The passkey touch uses this between the
        return from Keycloak and the step that saves the decision. The
        limit of :data:`MAX_PENDING_FLOWS` holds here too.
        """
        async with self._lock:
            self._make_room(state)
            self._flows[state] = flow

    def _make_room(self, state: str) -> None:
        """Make room for the flow of *state*; the caller holds the lock.

        A repeated ``state`` replaces its entry: it is dropped first, so it
        moves to the newest position. At the limit, the oldest flow goes.
        """
        self._flows.pop(state, None)
        while len(self._flows) >= MAX_PENDING_FLOWS:
            del self._flows[next(iter(self._flows))]

    async def is_touch(self, state: str) -> bool:
        """Whether the live flow for *state* is a passkey touch (#6215).

        Reads only: the flow stays in the store for its one
        :meth:`pop`. ``False`` for an unknown or ended flow.
        """
        now = time.monotonic()
        async with self._lock:
            flow = self._flows.get(state)
            return (
                flow is not None
                and flow.touch is not None
                and now - flow.created_at <= AUTHORIZATION_FLOW_TTL_SECONDS
            )

    def size(self) -> int:
        """Return the current number of pending flows.

        Test-only helper -- never used on the request hot path. The
        size is not held under the lock; readers tolerate the
        eventual-consistency view because the value is diagnostic, not
        load-bearing.
        """
        return len(self._flows)


#: Process-wide verifier store. One per backplane worker; reset under
#: test via :func:`reset_verifier_store_for_testing`.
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

    Test-only -- production never resets the store under a running
    process. Tests that exercise multiple end-to-end flows under
    :class:`pytest.MonkeyPatch` call this between cases so a verifier
    from a prior flow never leaks into the current one.
    """
    global _VERIFIER_STORE
    _VERIFIER_STORE = PKCEVerifierStore()
