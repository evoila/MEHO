# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Operator-role lift for the connectors detail + probe routes.

Initiative #340 (G10.3 Connectors + Targets UI), Task #873 (T1). The
chassis :class:`~meho_backplane.ui.auth.middleware.UISessionContext`
carries ``operator_sub`` + ``tenant_id`` only; the connectors detail
template needs to know whether to render the re-probe button
(tenant_admin-only) and the probe handler needs to gate the write.

The lift itself is the shared one in :mod:`meho_backplane.ui.roles`
(:func:`~meho_backplane.ui.roles.lift_ui_operator`); this module adds the
connectors role gates on top.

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

from fastapi import HTTPException, Request, status

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.ui.auth.human import ensure_ui_human
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.roles import (
    OperatorRoleProbe,
    lift_ui_operator,
    resolve_ui_operator,
    role_probe,
)

__all__ = [
    "OperatorRoleProbe",
    "resolve_human_admin_or_403",
    "resolve_operator_or_403",
    "resolve_role_probe",
]


async def resolve_role_probe(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> OperatorRoleProbe:
    """FastAPI dependency: the role flags the connectors detail page reads.

    Used by the read-only ``GET /ui/connectors/{name}`` handler. Fails
    soft through :func:`~meho_backplane.ui.roles.resolve_ui_operator`: a
    lift that cannot finish shows the page with no write buttons. The
    probe handler (``POST /ui/connectors/{name}/probe``) stays the
    server-side check. A dead session (``session_expired``) is re-raised
    so the browser signs in again (#143).
    """
    if session_ctx is None:
        session_ctx = await require_ui_session(request)
    return role_probe(await resolve_ui_operator(session_ctx))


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
    operator = await lift_ui_operator(session_ctx)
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
