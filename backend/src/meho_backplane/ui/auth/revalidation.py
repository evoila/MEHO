# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Drift-gated access-token revalidation for the BFF read path.

The ``/ui/*`` read surfaces authenticate off the decrypted
``web_session`` row alone: :class:`~meho_backplane.ui.auth.middleware.
UISessionMiddleware` loads the row and every read-render handler takes
its identity from :func:`~meho_backplane.ui.auth.middleware.
require_ui_session` without ever re-presenting the stored access token
to the IdP-backed JWT chain. Because the row's ``expires_at`` slides
forward on active use (up to the absolute lifetime ceiling,
``ui_session_absolute_lifetime_seconds``, default 10 h), a session
whose IdP-side grant has been revoked keeps rendering authorized reads
until the absolute ceiling -- token re-validation only ran on the
write/admin path (``require_ui_admin``) and the per-route operator
lifts.

This module bounds that lag. :func:`revalidate_read_session` is called
by the session middleware after every successful row load and re-runs
the stored token through
:func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`
-- the same reactive-refresh seam the write path uses -- whenever the
session has not been revalidated within
``ui_session_read_revalidation_seconds`` (default 300). A failed
revalidation is treated exactly like a missing session: the middleware
redirects to login.

Accepted lag window
-------------------

On a JWKS cache hit the revalidation is a local signature + claims
check -- **no outbound Keycloak call**. Revocation at the IdP does not
invalidate an already-issued JWT, so revocation (and role demotion)
becomes visible only when the refresh grant is next presented -- which
happens the first time revalidation observes the access token past its
``exp``. The worst-case read-path revocation lag is therefore::

    access-token TTL  +  ui_session_read_revalidation_seconds

(~5 min Keycloak default + 300 s default = ~10 minutes), instead of
the previous bound of ``ui_session_absolute_lifetime_seconds`` (10 h).
Deployments wanting a tighter bound set
``UI_SESSION_READ_REVALIDATION_SECONDS=0`` (revalidate on every read
request) and/or shorten the IdP access-token TTL.

Why the drift anchor is *last validated*, not ``last_seen_at``
--------------------------------------------------------------

``web_session.last_seen_at`` is bumped on **every** successful load,
so a gate keyed on the gap since the previous request never fires for
a continuously active session -- exactly the session whose revocation
lag needs bounding. The anchor is instead the last time *this process*
proved the stored token valid, held in a process-local map. The map is
deliberately not persisted, and it is bounded: a session with no
anchor in this process -- first sight after a restart, or an anchor
dropped when the map was full -- is revalidated on its next read. A
missing anchor therefore only ever adds a check (one in-memory
signature check on a JWKS cache hit), never skips one. Creating a
session row seeds its anchor -- the login callback creates rows only
from a token it verified -- so the first reads after login stay
token-free. With ``AUDIT_CLIENT_IDENTITY`` on, the first read checks the
token once: the check builds the ``client`` block that the audit rows of
the session's page views carry, and the map keeps it next to the anchor.
Multi-replica deployments revalidate per replica, which only tightens the
bound.

References
----------

* OWASP ASVS v4 § 3.3 (idle vs absolute session timeout, prompt
  revocation): https://owasp.org/www-project-application-security-verification-standard/
* OWASP Session Management Cheat Sheet (session expiration):
  https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
* OAuth 2.0 for Browser-Based Apps BCP (BFF token handling):
  https://datatracker.ietf.org/doc/draft-ietf-oauth-browser-based-apps/
"""

from __future__ import annotations

import hashlib
import heapq
import time
import uuid
from typing import TYPE_CHECKING, Any, Final

import structlog
from fastapi import HTTPException

from meho_backplane.auth.client_identity import build_client_block
from meho_backplane.auth.operator import Operator, TenantRole, is_human_principal
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.refresh import verify_access_token_with_refresh
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.tenant import TenantRemovedError

if TYPE_CHECKING:
    from meho_backplane.ui.auth.session_store import DecryptedSession

__all__ = [
    "StoredTokenTenantRemovedError",
    "is_menu_admin",
    "mark_session_validated",
    "reset_read_revalidation_cache_for_testing",
    "revalidate_read_session",
    "session_client_block",
    "session_is_tenant_admin",
    "session_role_from_platform_admin",
]


#: Upper bound on tracked sessions. Sized an order of magnitude above
#: any realistic concurrent-operator count; the map only ever grows by
#: one entry per *live* session id that this process validated. When
#: the bound is exceeded the oldest anchors are dropped, never the
#: whole map, and a session without an anchor is revalidated on its
#: next read -- so a dropped anchor only adds a check, never skips one.
_MAX_TRACKED_SESSIONS: Final[int] = 4096

#: session id -> ``time.monotonic()`` instant of the last successful
#: token validation in this process. Monotonic (not wall-clock) so the
#: drift gate is immune to system-clock steps. Process-local by design
#: -- see the module docstring's anchor rationale.
_last_validated: dict[uuid.UUID, float] = {}

#: session id -> the ``client`` block of the last token check of the
#: session in this process (AUDIT_CLIENT_IDENTITY). Kept and dropped
#: together with the anchor, so every page view of the session can name
#: its login client without a new token check.
_client_blocks: dict[uuid.UUID, dict[str, Any]] = {}

#: session id -> (tenant id, whether the last token check of the session
#: in this process showed a person with the ``tenant_admin`` role in that
#: tenant). The
#: console menu reads it to show the entries that only an admin can open.
#: The tenant id is part of the entry, so a switch to another tenant
#: never shows the role of the old one. The tenant id is ``None`` while the
#: session waits for a tenant choice, so the first page after the choice
#: checks the token. Kept and dropped together with the anchor.
_tenant_admins: dict[uuid.UUID, tuple[uuid.UUID | None, bool]] = {}

#: session id -> (tenant id, SHA-256 of the access token that was checked,
#: whether the last token check of the session in this process showed a
#: platform admin who works in that tenant without a role group there). The
#: console session dependency binds the audit role note from it
#: (:func:`session_role_from_platform_admin`). When the session's stored
#: token or tenant is not the one of the entry (another route refreshed the
#: token, or the person switched tenant), the next request checks the token
#: again before the answer is used.
_platform_admin_roles: dict[uuid.UUID, tuple[uuid.UUID, bytes, bool]] = {}


class StoredTokenTenantRemovedError(TenantRemovedError):
    """:class:`TenantRemovedError` of a check that ran only for a newly stored token.

    Another route stored a new token, and the session middleware checked it
    before the route's own token check could. The middleware answers with
    the same ``303`` that the route's token check gives.
    """


def reset_read_revalidation_cache_for_testing() -> None:
    """Drop every revalidation anchor. Test-only."""
    _last_validated.clear()
    _client_blocks.clear()
    _tenant_admins.clear()
    _platform_admin_roles.clear()


def session_is_tenant_admin(session_id: uuid.UUID, tenant_id: uuid.UUID) -> bool:
    """Whether the last token check showed ``tenant_admin`` in *tenant_id*; ``False`` if unknown."""
    known = _tenant_admins.get(session_id)
    return known is not None and known[0] == tenant_id and known[1]


def session_role_from_platform_admin(session_id: uuid.UUID, tenant_id: uuid.UUID) -> bool:
    """Whether the last token check showed the role in *tenant_id* from the platform admin group.

    ``False`` when unknown, or when the check ran in another tenant.
    """
    known = _platform_admin_roles.get(session_id)
    return known is not None and known[0] == tenant_id and known[2]


def _token_digest(access_token: str) -> bytes:
    """Tell one stored access token from another, without keeping the token."""
    return hashlib.sha256(access_token.encode()).digest()


def is_menu_admin(operator: Operator) -> bool:
    """Whether the menu shows the admin-only entries: a person with ``tenant_admin``.

    The same check as the pages: a service, runner or agent login with
    ``tenant_admin`` gets 403 there, so it does not see the entries.
    """
    return operator.effective_tenant_role is TenantRole.TENANT_ADMIN and is_human_principal(
        operator
    )


def session_client_block(session_id: uuid.UUID) -> dict[str, Any] | None:
    """The ``client`` block of the session's last token check, or ``None``."""
    return _client_blocks.get(session_id)


def mark_session_validated(
    session_id: uuid.UUID,
    *,
    tenant_id: uuid.UUID | None = None,
    tenant_admin: bool | None = None,
    access_token: str | None = None,
    tenant_chosen: bool = True,
) -> None:
    """Record that this process just proved the session's token valid.

    The session store calls this when it creates a row: the login
    callback creates rows only from a token it verified through the
    JWT chain, so the first reads after login render without a second
    check. Read-path revalidation records its own successes itself.
    *tenant_admin* is the role the login token showed in *tenant_id*. Without them the menu
    hides the admin entries until the next token check. With *tenant_chosen*
    ``False`` the login waits for a tenant choice, and the first page after
    the choice checks the token.
    A login never works in a tenant through the platform admin group (that
    needs a tenant named in the request), so the role note of the login
    token *access_token* starts off.
    """
    _mark_validated(session_id, time.monotonic())
    if tenant_admin is not None and tenant_id is not None:
        _tenant_admins[session_id] = (tenant_id if tenant_chosen else None, tenant_admin)
    if access_token is not None and tenant_id is not None:
        _platform_admin_roles[session_id] = (tenant_id, _token_digest(access_token), False)


def _mark_validated(session_id: uuid.UUID, now_mono: float) -> None:
    """Record a validation instant; drop the oldest anchors on overflow."""
    _last_validated[session_id] = now_mono
    excess = len(_last_validated) - _MAX_TRACKED_SESSIONS
    if excess <= 0:
        return
    for sid in heapq.nsmallest(excess, _last_validated, key=_last_validated.__getitem__):
        del _last_validated[sid]
        _client_blocks.pop(sid, None)
        _tenant_admins.pop(sid, None)
        _platform_admin_roles.pop(sid, None)


def _forget(session_id: uuid.UUID) -> None:
    """Drop the anchor and the ``client`` block of a session."""
    _last_validated.pop(session_id, None)
    _client_blocks.pop(session_id, None)
    _tenant_admins.pop(session_id, None)
    _platform_admin_roles.pop(session_id, None)


async def revalidate_read_session(
    decrypted: DecryptedSession,
) -> DecryptedSession | None:
    """Re-validate the stored access token when the drift gate is due.

    Called by :class:`~meho_backplane.ui.auth.middleware.
    UISessionMiddleware` after every successful session-row load.
    Behaviour, keyed on ``ui_session_read_revalidation_seconds``:

    * Anchor fresher than the threshold -> return *decrypted*
      unchanged (zero added cost beyond one dict read).
    * No anchor in this process (first sight after a restart, or the
      anchor was dropped when the map was full), anchor stale, or
      threshold == 0 (the strict revalidate-every-request mode) ->
      present the stored token to
      :func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`.
      On a JWKS cache hit that is an in-memory signature check; only
      when the token is past ``exp`` does the reactive leg round-trip
      Keycloak's token endpoint -- the point where IdP-side revocation
      or role demotion surfaces as ``invalid_grant``.

    Returns the (possibly rotated) session on success, or ``None``
    when validation failed for any reason -- the caller treats ``None``
    exactly like a missing session and redirects to login. Failing
    closed on *every* ``HTTPException`` (not just ``session_expired``)
    is deliberate: on the read path a signature or audience failure of
    the *stored* token means the session is unusable, and bouncing to
    login is strictly safer than rendering; a systemic misconfiguration
    still surfaces loudly because the login round-trip itself validates
    the fresh token through the same chain.

    One exception passes through: :class:`~meho_backplane.ui.auth.tenant.TenantRemovedError`
    (#5240). The token no longer allows the session's tenant, the row
    was already moved, and the middleware sends the person to the
    tenant picker instead of to login.
    """
    settings = get_settings()
    threshold = float(settings.ui_session_read_revalidation_seconds)
    now_mono = time.monotonic()
    anchor = _last_validated.get(decrypted.id)
    # With AUDIT_CLIENT_IDENTITY on, a session without a kept ``client``
    # block (the first read after login) is checked once to build it.
    keep_client = settings.audit_client_identity
    has_block = decrypted.id in _client_blocks or not keep_client
    # After a switch to another tenant, or the first tenant choice, the role
    # of the entry is stale: check once.
    role_known = _tenant_admins.get(decrypted.id)
    role_tenant = decrypted.tenant_id if decrypted.tenant_chosen else None
    has_role = role_known is None or role_known[0] == role_tenant
    # The role note belongs to one token: after another route refreshed the
    # stored token, check the new one once.
    note_known = _platform_admin_roles.get(decrypted.id)
    has_note = note_known is None or (
        note_known[0] == decrypted.tenant_id
        and note_known[1] == _token_digest(decrypted.access_token)
    )
    fresh = anchor is not None and now_mono - anchor < threshold
    if fresh and has_block and has_role and has_note:
        return decrypted

    log = structlog.get_logger(__name__)
    try:
        refreshed, operator = await verify_access_token_with_refresh(
            decrypted,
            expected_audience=settings.keycloak_audience,
        )
    except TenantRemovedError as exc:
        _forget(decrypted.id)
        if fresh and has_block and has_role:
            # The check ran only because another route stored a new token.
            raise StoredTokenTenantRemovedError() from exc
        raise
    except HTTPException as exc:
        _forget(decrypted.id)
        # No token material -- only the classifier's detail code.
        log.warning(
            "ui_read_session_revalidation_failed",
            session_ref=session_ref(decrypted.id),
            status_code=exc.status_code,
            detail=str(exc.detail),
        )
        return None
    _mark_validated(decrypted.id, now_mono)
    # The tenant the check ran in: a refresh reads the row again, and
    # another tab may have switched its tenant in the meantime.
    _tenant_admins[decrypted.id] = (
        refreshed.tenant_id if refreshed.tenant_chosen else None,
        is_menu_admin(operator),
    )
    _platform_admin_roles[decrypted.id] = (
        refreshed.tenant_id,
        _token_digest(refreshed.access_token),
        operator.role_from_platform_admin,
    )
    if keep_client:
        _client_blocks[decrypted.id] = build_client_block(operator)
    return refreshed
