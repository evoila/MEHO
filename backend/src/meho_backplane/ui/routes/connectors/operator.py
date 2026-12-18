# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Operator-role lift for the connectors detail + probe routes.

Initiative #340 (G10.3 Connectors + Targets UI), Task #873 (T1). The
chassis :class:`~meho_backplane.ui.auth.middleware.UISessionContext`
carries ``operator_sub`` + ``tenant_id`` only; the connectors detail
template needs to know whether to render the re-probe button
(tenant_admin-only) and the probe handler needs to gate the write.

The lift mirrors the pattern
:mod:`~meho_backplane.ui.routes.memory.operator` ships for the
memory surface: read the encrypted session row, decrypt the access
token, re-validate it through the chassis JWT chain to produce a
full :class:`~meho_backplane.auth.operator.Operator` carrying
``tenant_role``. The JWT round-trip catches a same-session role
demotion the next time the operator browses the detail page; storing
a cached role on the session row would extend the demotion's
effective window to the session's absolute TTL.

Two surfaces:

* :class:`OperatorRoleProbe` -- a tiny shape carrying the booleans
  the detail template reads (``is_tenant_admin``). The full
  :class:`Operator` is heavier than the template needs and the
  detail route is read-only, so passing the probe shape (rather than
  the operator itself) keeps the template helper-free of auth
  internals.

* :func:`resolve_role_probe` -- the FastAPI dependency the detail
  handler uses. Used only for read paths (the probe handler uses
  :func:`resolve_operator_or_403` to get the full Operator + 403
  on a non-admin call).

* :func:`resolve_human_admin_or_403` -- :func:`resolve_operator_or_403`,
  then a person. The target create, edit, delete and import pages use it:
  a console session of a machine login (agent, service or runner) gets
  403 ``human_principal_required``, the same as on the REST target routes.

* :func:`resolve_operator_or_403` -- the FastAPI dependency the
  probe handler uses. Returns the full :class:`Operator` after
  asserting :class:`~meho_backplane.auth.operator.TenantRole.TENANT_ADMIN`;
  a non-admin caller raises 403 with a structured detail so the
  HTMX response carries the gate-failure semantics the template's
  ``hx-on::after-request`` handler can branch on.
"""

from __future__ import annotations

from dataclasses import dataclass

import structlog
from fastapi import Depends, HTTPException, Request, status

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.human import ensure_ui_human
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.auth.refresh import (
    SESSION_EXPIRED_DETAIL,
    load_fresh_session,
    verify_access_token_with_refresh,
)
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.tenant import TenantChangedError, TenantRemovedError

__all__ = [
    "OperatorRoleProbe",
    "lift_operator_from_session",
    "lift_person_admin",
    "resolve_human_admin_or_403",
    "resolve_operator_or_403",
    "resolve_person_admin_or_403",
    "resolve_role_probe",
]

_log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class OperatorRoleProbe:
    """Tiny shape carrying the role booleans the detail template reads.

    The connectors detail page only needs to know whether to render the
    re-probe button (tenant_admin-only). The probe RBAC gate is the
    server-side authority -- this shape is a UX hint that hides the
    affordance from operators who can't use it. The two role classes
    we surface today are ``tenant_admin`` (re-probe surface) and the
    catch-all ``operator`` (read surfaces); the dataclass leaves
    room for future role flags without rewriting the call sites.
    """

    is_tenant_admin: bool
    is_operator: bool


def _probe_from_operator(operator: Operator) -> OperatorRoleProbe:
    """Project a full :class:`Operator` into the booleans the template reads."""
    return OperatorRoleProbe(
        is_tenant_admin=operator.effective_tenant_role == TenantRole.TENANT_ADMIN,
        is_operator=operator.effective_tenant_role
        in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN),
    )


def _assert_identity_matches(operator: Operator, session_ctx: UISessionContext) -> None:
    """Reject a token whose sub / tenant_id diverges from the session row.

    A mismatch is a security anomaly (token swapped under the same
    session row); it must surface as 401, not a silently-honoured
    cross-identity read.

    The token check already ran in the session's current tenant (#5240):
    the shared tenant choice compared the session tenant with the token's
    tenant list, so ``operator.tenant_id`` is the session tenant unless
    the row changed in between.
    """
    if operator.sub != session_ctx.operator_sub or operator.tenant_id != session_ctx.tenant_id:
        _log.warning(
            "ui_connectors_session_identity_mismatch",
            session_sub=session_ctx.operator_sub,
            session_tenant_id=str(session_ctx.tenant_id),
            token_sub=operator.sub,
            token_tenant_id=str(operator.tenant_id),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="ui_session_identity_mismatch",
        )


async def lift_operator_from_session(session_ctx: UISessionContext) -> Operator:
    """Lift the full :class:`Operator` from the BFF session row.

    Common helper for the read-only role probe and the write-gating
    403 dependency. Loads the session and presents its access token to
    the chassis JWT chain through
    :func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`,
    which silently refreshes once on the ``token_expired`` 401 before
    re-verifying -- so an expired-but-refreshable token serves the
    surface (including the topology write gates that reuse this helper)
    instead of 401-ing mid-session. The JWT chain caches the JWKS in
    process so the round-trip is local-only after the first hit.

    Public so sibling console surfaces that need the same
    JWT-revalidated operator (e.g. the topology curated-edge write gate,
    Task #1953) reuse one identity-assertion path rather than
    re-implementing the load + verify + identity-match chain.

    Raises :class:`fastapi.HTTPException` 401 when the session was
    revoked / expired in the gap since the middleware check, or when
    the refresh attempt itself fails (``session_expired`` -- the BFF
    error handler maps it to a login redirect for HTML requests).
    """
    decrypted = await load_fresh_session(session_ctx.session_id)
    if decrypted is None:
        _log.info("ui_connectors_session_gone", session_ref=session_ref(session_ctx.session_id))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="ui_session_required",
        )
    settings = get_settings()
    _refreshed, operator = await verify_access_token_with_refresh(
        decrypted,
        expected_audience=settings.keycloak_audience,
        request_tenant=session_ctx.tenant_id,
    )
    _assert_identity_matches(operator, session_ctx)
    return operator


#: Backwards-compatible private alias. The helper was introduced as
#: ``_lift_operator`` (used by the two dependencies below); promoting it to
#: the public name keeps both internal call sites working without churning
#: this module's own references.
_lift_operator = lift_operator_from_session


async def resolve_role_probe(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> OperatorRoleProbe:
    """FastAPI dependency: project the BFF session's operator role into
    the booleans the detail template reads.

    Used by the read-only ``GET /ui/connectors/{name}`` handler. Fails
    **soft** for a *transient* JWT-validation hiccup (session row gone,
    JWKS endpoint unreachable from this deploy, malformed/bad-signature
    stored token, token swapped): projects to a "no privileges" probe
    rather than 5xx-ing the page. The probe handler
    (``POST /ui/connectors/{name}/probe``) remains the server-side
    authority -- a soft "no privileges" hint just hides the re-probe
    button optimistically; an attacker who crafts the POST with a forged
    form still hits the 403 gate on the write surface. The read surface
    must keep rendering even when the JWT round-trip can't complete
    (transient JWKS outage, etc.).

    The one exception is a **terminal** ``session_expired`` -- the token
    aged out and its refresh failed, so the session row is dead. That is
    re-raised so the app-level handler
    (:mod:`meho_backplane.ui.auth.errors`) redirects the browser to
    re-authenticate, rather than silently degrading a genuine
    ``tenant_admin`` to the no-privileges render (#143; sibling of the
    runbooks read-surface fix in ``routes.py::_resolve_role``).
    """
    if session_ctx is None:
        session_ctx = await require_ui_session(request)
    try:
        operator = await _lift_operator(session_ctx)
    except (TenantChangedError, TenantRemovedError):
        raise
    except Exception as exc:
        if (
            isinstance(exc, HTTPException)
            and exc.status_code == status.HTTP_401_UNAUTHORIZED
            and exc.detail == SESSION_EXPIRED_DETAIL
        ):
            raise
        _log.info(
            "ui_connectors_role_probe_unavailable",
            session_ref=session_ref(session_ctx.session_id),
            reason=type(exc).__name__,
        )
        return OperatorRoleProbe(is_tenant_admin=False, is_operator=False)
    return _probe_from_operator(operator)


async def resolve_operator_or_403(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> Operator:
    """FastAPI dependency: lift the operator + gate to tenant_admin.

    Used by ``POST /ui/connectors/{name}/probe``. A non-admin call
    raises 403 with the structured detail the HTMX response carries
    back to the template's ``hx-on::after-request`` so the surface
    can render the "insufficient privilege" alert without losing the
    rest of the page state.
    """
    if session_ctx is None:
        session_ctx = await require_ui_session(request)
    operator = await _lift_operator(session_ctx)
    if operator.effective_tenant_role != TenantRole.TENANT_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="re-probe requires tenant_admin",
        )
    return operator


async def resolve_human_admin_or_403(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> Operator:
    """FastAPI dependency: a tenant admin who is a person.

    Used by the target write pages (create, edit, delete, import). They
    call the REST target handlers as plain functions, so the person check
    of the REST routes does not run there; this gate runs it.
    """
    operator = await resolve_operator_or_403(request, session_ctx)
    ensure_ui_human(operator)
    return operator


async def lift_person_admin(session_ctx: UISessionContext) -> Operator:
    """Lift the operator; 403 unless it is a person, then unless it is a tenant admin.

    The person check comes first, so an agent login (MEHO caps its role
    below ``tenant_admin``) also learns the real reason: 403
    ``human_principal_required``.
    """
    operator = await _lift_operator(session_ctx)
    ensure_ui_human(operator)
    if operator.effective_tenant_role != TenantRole.TENANT_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="re-probe requires tenant_admin",
        )
    return operator


_session_dep = Depends(require_ui_session)


async def resolve_person_admin_or_403(
    session_ctx: UISessionContext = _session_dep,
) -> Operator:
    """FastAPI dependency: a person, then a tenant admin (:func:`lift_person_admin`).

    Used by the event-source and broadcast-override console writes. They
    call REST handlers as plain functions, so the person check of the REST
    routes does not run there; this gate runs it, before the form or the
    path is read. The session comes from a dependency, so a form posted to
    a route with no form fields is never read as this gate's input.
    """
    return await lift_person_admin(session_ctx)
