# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``resolve_ui_operator`` -- lift a full :class:`Operator` from a BFF session.

Initiative #341 (G10.4 Memory UI), Task #877 (T1). The chassis
:class:`~meho_backplane.ui.auth.middleware.UISessionContext` carries
``operator_sub`` + ``tenant_id`` only; the per-scope memory RBAC matrix
(:mod:`~meho_backplane.memory.rbac`) also needs
:attr:`~meho_backplane.auth.operator.Operator.tenant_role` to gate:

* edit-in-place rendering on the detail view (operator vs tenant_admin),
* the actual ``PATCH`` / ``DELETE`` handlers (re-checks the matrix
  server-side; never trusts a client-supplied role hint),
* the create / promote handlers T2 #878 will add on this same router.

The dependency uses the shared strict lift
(:func:`~meho_backplane.ui.roles.lift_ui_operator`): it loads the session
row, re-checks the access token through
:func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`
(refreshing once on ``token_expired``, #2088), and rejects a token whose
identity differs from the session row.

Why not store the role on the session row
-----------------------------------------

Two reasons:

1. The role can change between login and now (a tenant admin demotes
   the operator to ``read_only`` mid-session). Re-validating the
   access token catches that the next time the operator's browser
   issues a memory write. Storing a cached role on the session row
   would extend the demotion's effective window to the session's
   absolute TTL.

2. The session row is encrypted with the BFF's Fernet key; widening
   its schema means a migration plus a re-encrypt step on every
   row. The current shape (encrypted tokens only) keeps the schema
   minimal and lets the chassis carry the BFF concern without
   memory-specific contamination.

The cost is one in-process JWT decode per write request (~µs once the
JWKS is cached). Read requests still build a synthesised
:class:`Operator` with :attr:`TenantRole.OPERATOR` directly from the
:class:`UISessionContext` because the RBAC matrix only blocks reads
on the per-row ``user_sub`` check, which doesn't need the role. The
:func:`build_read_operator` helper exposes that path for the list /
recall handlers.
"""

from __future__ import annotations

from fastapi import Request

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.roles import lift_ui_operator

__all__ = ["build_read_operator", "resolve_ui_operator"]


def build_read_operator(session_ctx: UISessionContext) -> Operator:
    """Build a synthesised :class:`Operator` for read-only memory paths.

    The memory RBAC matrix's read branch
    (:meth:`~meho_backplane.memory.rbac.MemoryRbacResolver.can_read`)
    gates user-flavoured rows on the stored ``user_sub`` match and
    treats tenant / target rows as visible to every operator in the
    tenant -- the role is not consulted. Synthesising an
    :class:`Operator` with :attr:`TenantRole.OPERATOR` is therefore
    sound for ``list_memories`` / ``recall``. The chassis session
    middleware already enforced authentication; this helper avoids the
    JWT round-trip on every list refresh.

    It checks no role, so it is for memory reads only: their REST floor
    is ``read_only``. A console read whose REST twin needs the operator
    role uses
    :func:`~meho_backplane.ui.routes.operator_read.require_ui_read_operator`.

    The synthesised ``raw_jwt`` is a stable string (``"ui-session"``)
    so any consumer that introspects it for chain-of-custody logging
    can distinguish a UI-mediated read from an ``/api/*`` request
    (which carries a real JWT).
    """
    return Operator(
        sub=session_ctx.operator_sub,
        raw_jwt="ui-session",
        tenant_id=session_ctx.tenant_id,
        tenant_role=TenantRole.OPERATOR,
        # The person of the web console session.
        in_code_kind="person",
    )


async def resolve_ui_operator(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> Operator:
    """FastAPI dependency: lift the full :class:`Operator` from the BFF session.

    Used by every memory write handler (``PATCH`` / ``DELETE``). Reads
    the encrypted session row and presents its access token to the
    chassis JWT chain through
    :func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`,
    which silently refreshes once on the ``token_expired`` 401 before
    re-verifying, to produce a fully-validated :class:`Operator`
    carrying :attr:`tenant_role`. Failure modes:

    * The session middleware should have rejected the request before
      this dependency runs; if the session row vanished between the
      middleware check and now (revoked / expired in the gap), this
      raises ``401`` with ``ui_session_required``.
    * A token whose ``sub`` / tenant differs from the session row raises
      ``401`` with ``ui_session_identity_mismatch``.
    * An expired-but-refreshable access token is refreshed once and the
      write proceeds; a refresh that itself fails raises ``401`` with
      ``session_expired`` (the BFF error handler maps it to a login
      redirect for HTML requests).
    * A non-expiry JWT-validation failure (signature drift, wrong
      audience, structural break) raises ``401`` with the chassis JWT
      chain's own ``detail`` code -- propagated unchanged so the
      operator can see the actual reason.

    Parameters
    ----------
    request:
        The FastAPI :class:`Request`. Used only to pull the chassis-
        bound :class:`UISessionContext` off ``request.state`` when the
        explicit ``session_ctx`` parameter isn't supplied.
    session_ctx:
        Optional pre-resolved session context. When ``None`` (the
        normal FastAPI dependency path), the helper invokes
        :func:`require_ui_session` to read it off ``request.state``.
    """
    if session_ctx is None:
        session_ctx = await require_ui_session(request)
    return await lift_ui_operator(session_ctx)
