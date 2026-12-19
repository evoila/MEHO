# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Operator-role lift for the agents console surface.

Initiative #1824 (G10.8 Agents console), Task #1825 (T1). The chassis
:class:`~meho_backplane.ui.auth.middleware.UISessionContext` carries
``operator_sub`` + ``tenant_id`` only; the agents surface needs the
operator's role, read through
:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`,
to:

* hide the create / edit / enable-disable / delete affordances from
  non-admins on the list + detail templates (UX hint), and
* gate the actual create / edit / toggle / delete write handlers
  server-side with a 403 a crafted POST cannot bypass.

The lift itself is the shared one in :mod:`meho_backplane.ui.roles`
(:func:`~meho_backplane.ui.roles.lift_ui_operator`); this module adds the
agents role gates on top.

Two dependencies:

* :func:`resolve_role_probe` -- the read-path dependency (list +
  detail). Fails **soft**: any JWT-validation hiccup (session row
  gone, JWKS endpoint unreachable, token swapped) projects to a
  "no privileges" probe rather than 5xx-ing the page, so the
  read surface keeps rendering. The write handlers remain the
  security authority.
* :func:`resolve_operator_or_403` -- the write-path dependency
  (create / edit / toggle / delete). Returns the full
  :class:`Operator` after asserting
  :class:`~meho_backplane.auth.operator.TenantRole.TENANT_ADMIN`; a
  non-admin caller raises 403.
* :func:`resolve_human_admin_or_403` -- the gate of agent-principal
  register: :func:`resolve_operator_or_403`, then
  :func:`ensure_ui_human` (a console session of an agent, service or
  runner login gets 403 ``human_principal_required``, as on REST).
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
    "ensure_ui_human",
    "resolve_human_admin_or_403",
    "resolve_operator_or_403",
    "resolve_role_probe",
    "resolve_run_operator_or_403",
]


async def resolve_role_probe(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> OperatorRoleProbe:
    """FastAPI dependency: project the session's operator role into booleans.

    Used by the read-only ``GET /ui/agents`` + ``GET /ui/agents/{name}``
    handlers. Fails **soft**: a JWT-validation hiccup projects to a
    "no privileges" probe rather than 5xx-ing the page; a dead session
    (``session_expired``) still sends the browser to sign in again. The write
    handlers (create / edit / toggle / delete) remain the server-side
    authority -- a soft "no privileges" hint only hides the affordances
    optimistically; a crafted POST still hits the 403 gate.
    """
    if session_ctx is None:
        session_ctx = await require_ui_session(request)
    return role_probe(await resolve_ui_operator(session_ctx))


async def resolve_operator_or_403(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> Operator:
    """FastAPI dependency: lift the operator + gate to tenant_admin.

    Used by the agent create / edit / enable-disable / delete write
    handlers. A non-admin call raises 403 with a structured detail so
    the HTMX response carries the gate-failure semantics back to the
    surface.
    """
    if session_ctx is None:
        session_ctx = await require_ui_session(request)
    operator = await lift_ui_operator(session_ctx)
    if operator.effective_tenant_role != TenantRole.TENANT_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="agent_write_requires_tenant_admin",
        )
    return operator


async def resolve_human_admin_or_403(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> Operator:
    """FastAPI dependency: a tenant admin who is a person.

    Used by ``POST /ui/agents/principals/register`` and by the revoke
    modal and submit (``/ui/agents/principals/{name}/revoke``): only a
    person registers or revokes an agent principal.
    """
    operator = await resolve_operator_or_403(request, session_ctx)
    ensure_ui_human(operator)
    return operator


async def resolve_run_operator_or_403(
    request: Request,
    session_ctx: UISessionContext | None = None,
) -> Operator:
    """FastAPI dependency: lift the operator + gate to operator-or-above.

    Used by the run console's run-initiation ``POST`` and SSE bridge
    (T2 #1829). Running an agent is an **operator**-level action -- the
    same floor the REST surface applies
    (``POST /api/v1/agents/{name}/run`` requires
    :class:`~meho_backplane.auth.operator.TenantRole.OPERATOR`); it is
    *not* a tenant_admin-only write like definition CRUD. A ``read_only``
    operator is rejected with 403. The lifted :class:`Operator` is the
    tenant-isolation lever: the invoker call the run / stream handlers
    make is tenant-scoped through it, never through a request parameter.
    """
    if session_ctx is None:
        session_ctx = await require_ui_session(request)
    operator = await lift_ui_operator(session_ctx)
    if operator.effective_tenant_role not in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="agent_run_requires_operator",
        )
    return operator
