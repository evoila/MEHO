# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared BFF operator lift for ``/ui/*`` routes.

:class:`~meho_backplane.ui.auth.middleware.UISessionContext` carries only
``operator_sub`` + ``tenant_id``; a route that needs the role, or the full
:class:`~meho_backplane.auth.operator.Operator` for a tenant-scoped service
call, decrypts the stored access token and re-runs the chassis JWT chain.
The role is never cached on the session row, so a same-session demotion
takes effect on the next request.

This module is the one place that does it:

* :func:`lift_ui_operator` -- strict. Raises 401 when the session row is
  gone, when the token check fails, or when the token's ``sub`` / tenant
  differs from the session row. Write routes and tenant-scoped reads use it.
* :func:`resolve_ui_operator` -- soft. Returns ``None`` instead of raising,
  so a read page that only hides a button keeps rendering when the token
  check does not pass. It still re-raises a tenant change, a dead session
  (``session_expired``), a gone session row and a token of another person
  or tenant, so those never look like a valid read-only viewer.
* :class:`OperatorRoleProbe` / :func:`role_probe` -- the two role flags
  the list and detail templates read.
"""

from __future__ import annotations

from dataclasses import dataclass

import structlog
from fastapi import HTTPException, status

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.auth.refresh import (
    SESSION_EXPIRED_DETAIL,
    load_fresh_session,
    verify_access_token_with_refresh,
)
from meho_backplane.ui.auth.session_ref import session_ref
from meho_backplane.ui.auth.tenant import TenantChangedError, TenantRemovedError

__all__ = [
    "OperatorRoleProbe",
    "is_ui_operator",
    "is_ui_tenant_admin",
    "lift_ui_operator",
    "resolve_ui_operator",
    "role_probe",
]

log = structlog.get_logger(__name__)

_SESSION_GONE_DETAIL = "ui_session_required"
_IDENTITY_MISMATCH_DETAIL = "ui_session_identity_mismatch"


@dataclass(frozen=True)
class OperatorRoleProbe:
    """The role flags a template reads to show or hide write buttons.

    Only a hint for the page. The write route checks the role again on the
    server, so a forged form still gets 403.
    """

    is_tenant_admin: bool
    is_operator: bool


def role_probe(operator: Operator | None) -> OperatorRoleProbe:
    """Turn a lifted operator (or ``None`` from a soft lift) into role flags."""
    if operator is None:
        return OperatorRoleProbe(is_tenant_admin=False, is_operator=False)
    role = operator.effective_tenant_role
    return OperatorRoleProbe(
        is_tenant_admin=role == TenantRole.TENANT_ADMIN,
        is_operator=role in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN),
    )


async def lift_ui_operator(session_ctx: UISessionContext) -> Operator:
    """Lift the full :class:`Operator` from the BFF session row, or raise 401.

    Loads the session and presents its access token to the chassis JWT
    chain through
    :func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`,
    which refreshes once on ``token_expired`` before checking again. The
    check runs in the session's current tenant (#5240).

    Raises :class:`fastapi.HTTPException` 401:

    * ``ui_session_required`` -- the session row was revoked or expired
      after the middleware check;
    * ``session_expired`` -- the refresh failed (the BFF error handler
      sends an HTML request to the sign-in page);
    * ``ui_session_identity_mismatch`` -- the token's ``sub`` or tenant is
      not the session row's. That is a swapped token, never a valid
      cross-identity read.

    Any other code from the JWT chain is passed on unchanged.
    """
    decrypted = await load_fresh_session(session_ctx.session_id)
    if decrypted is None:
        log.info("ui_session_gone", session_ref=session_ref(session_ctx.session_id))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_SESSION_GONE_DETAIL,
        )
    _refreshed, operator = await verify_access_token_with_refresh(
        decrypted,
        expected_audience=get_settings().keycloak_audience,
        request_tenant=session_ctx.tenant_id,
    )
    if operator.sub != session_ctx.operator_sub or operator.tenant_id != session_ctx.tenant_id:
        log.warning(
            "ui_session_identity_mismatch",
            session_sub=session_ctx.operator_sub,
            session_tenant_id=str(session_ctx.tenant_id),
            token_sub=operator.sub,
            token_tenant_id=str(operator.tenant_id),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_IDENTITY_MISMATCH_DETAIL,
        )
    return operator


#: 401 codes the soft lift passes on: the session is dead or gone, or the
#: token is not the session's. Any other token-check 401 means no rights.
_FAIL_CLOSED_DETAILS: frozenset[str] = frozenset(
    {SESSION_EXPIRED_DETAIL, _SESSION_GONE_DETAIL, _IDENTITY_MISMATCH_DETAIL}
)


def _must_pass_on(exc: Exception) -> bool:
    return (
        isinstance(exc, HTTPException)
        and exc.status_code == status.HTTP_401_UNAUTHORIZED
        and exc.detail in _FAIL_CLOSED_DETAILS
    )


async def resolve_ui_operator(session_ctx: UISessionContext) -> Operator | None:
    """:func:`lift_ui_operator`, but ``None`` when the token check fails.

    For read pages that only hide or show a control. A JWKS hiccup or a
    token-check 401 such as a bad signature returns ``None`` -- the caller
    treats the request as having no extra rights. A read page must never
    5xx because the role lift could not finish.

    These still pass through:

    * a tenant change (the page must reload in the new tenant);
    * ``session_expired`` -- the browser signs in again (#143);
    * ``ui_session_required`` -- the session row is gone;
    * ``ui_session_identity_mismatch`` -- the token's person or tenant is
      not the session's, a swapped token.
    """
    try:
        return await lift_ui_operator(session_ctx)
    except (TenantChangedError, TenantRemovedError):
        raise
    except Exception as exc:
        if _must_pass_on(exc):
            raise
        log.info(
            "ui_role_lift_unavailable",
            session_ref=session_ref(session_ctx.session_id),
            reason=type(exc).__name__,
        )
        return None


async def is_ui_tenant_admin(session_ctx: UISessionContext) -> bool:
    """Resolve whether the session's operator is a ``tenant_admin``.

    Thin wrapper over :func:`resolve_ui_operator` returning just the admin
    verdict. Fails soft to ``False`` (operator privileges) so a gated
    affordance is disabled whenever the role lift can't complete; the
    write/replay surfaces re-check server-side, so a forged-enabled
    affordance still 403s there.
    """
    operator = await resolve_ui_operator(session_ctx)
    return operator is not None and operator.effective_tenant_role is TenantRole.TENANT_ADMIN


async def is_ui_operator(session_ctx: UISessionContext) -> bool:
    """Resolve whether the session's operator holds ``operator`` or higher.

    The audit API serves its rows to ``operator`` and ``tenant_admin``
    only (``require_role(TenantRole.OPERATOR)`` in ``api/v1/audit.py``).
    Console surfaces that show audit rows (#3758: the dashboard tray and
    the connector recent-operations card) use this helper to apply the
    same minimum. Fails soft to ``False``: a ``read_only`` session, or a
    role lift that cannot complete, sees no audit rows. Denying on a
    failed lift is deliberate here, unlike :func:`is_ui_tenant_admin`
    which only hides an affordance -- these surfaces return the data
    itself.
    """
    operator = await resolve_ui_operator(session_ctx)
    return operator is not None and operator.effective_tenant_role in (
        TenantRole.OPERATOR,
        TenantRole.TENANT_ADMIN,
    )
