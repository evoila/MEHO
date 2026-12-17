# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/agents/grants*`` — REST surface for agent permission grants.

G11.2-T6 (#819) under Initiative #803 (the P3 agent identity + RBAC +
approval gate). Five routes that expose
:class:`~meho_backplane.agents.grants.AgentGrantService` to operators
and agents.

Route inventory
---------------

* ``GET /api/v1/agents/grants`` — list grants in the operator's tenant.
  Query params: ``principal_sub``, ``include_expired``, ``limit``,
  ``offset``. Returns :class:`~meho_backplane.agents.grant_schemas.AgentGrantListResponse`.
  Role: ``tenant_admin``.
* ``GET /api/v1/agents/grants/{grant_id}`` — fetch one grant by id.
  Returns :class:`~meho_backplane.agents.grant_schemas.AgentGrantRead`;
  404 when absent. Role: ``tenant_admin``.
* ``POST /api/v1/agents/grants`` — create a grant (permanent or
  time-bounded). Body: :class:`~meho_backplane.agents.grant_schemas.AgentGrantCreate`.
  Returns the row with HTTP 201. Role: ``tenant_admin``.
* ``POST /api/v1/agents/grants/elevate`` — shorthand for creating a
  time-bounded elevation (``expires_at`` required). Body:
  :class:`~meho_backplane.agents.grant_schemas.AgentElevationCreate`.
  Returns the row with HTTP 201. Role: ``tenant_admin``.
* ``DELETE /api/v1/agents/grants/{grant_id}`` — revoke a grant. Returns
  204; 404 when absent / cross-tenant. Role: ``tenant_admin``; a
  ``deny`` or ``needs-approval`` grant also needs a person.

With ``APPROVAL_PRESENCE_TOUCH=required`` (#6220) create, elevate and
revoke answer 401 ``touch_required``: a standing grant change needs a
passkey touch, which only the web console makes. The body's
``detail.touch_url`` is the console page (``/ui/grants``). With ``off``
or ``observe`` nothing changes.

Why ``tenant_admin``-only for reads
-------------------------------------

Grant listings reveal which agent principals have which permissions —
sensitive information under the least-privilege model. Unlike agent
definitions (where ``operator`` can read), grants are governance data
that only tenant admins need to inspect. The MCP surface follows the
same gate.

Tenant scoping
--------------

Every route derives ``tenant_id`` from the JWT-validated
:class:`~meho_backplane.auth.operator.Operator`; no surface accepts a
tenant id from the body or query string.

Audit + broadcast
-----------------

Every route binds ``audit_op_id`` + ``audit_op_class`` before the
service call. All writes bind ``audit_agent_name`` (the principal_sub)
so the audit payload carries which principal was affected.
"""

from __future__ import annotations

from typing import Annotated, Final
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi import status as http_status
from fastapi.responses import Response

from meho_backplane.agents.grant_schemas import (
    AgentElevationCreate,
    AgentGrantCreate,
    AgentGrantListResponse,
    AgentGrantRead,
)
from meho_backplane.agents.grants import (
    AgentGrantService,
    GrantRevokeNeedsPersonError,
    GrantValidationError,
)
from meho_backplane.auth.operator import Operator, TenantRole, is_human_principal
from meho_backplane.auth.rbac import ensure_human_principal, require_human_principal, require_role
from meho_backplane.operations.grant_touch import (
    grant_touch_required,
    refuse_grant_change_without_touch,
)

__all__ = ["router"]

router = APIRouter(prefix="/api/v1/agents/grants", tags=["agent-grants"])

_require_admin = Depends(require_role(TenantRole.TENANT_ADMIN))

#: Human-only governance gate. Attached to grant
#: **create** and **elevate** so a non-human ``principal_kind`` (agent /
#: service / runner) cannot mint or widen a grant over REST, even holding
#: the ``tenant_admin`` role an agent principal is minted with — the REST
#: half of :mod:`meho_backplane.mcp.human_only`'s policy. Read / show keep
#: the plain ``tenant_admin`` gate. Revoke keeps it for an ``auto-execute``
#: row; a ``deny`` or ``needs-approval`` row needs a person, because
#: removing it can let a broader grant apply again (:func:`revoke_grant`).
_require_human = Depends(require_human_principal)

#: The text of the 403 when a machine login revokes a ``deny`` or
#: ``needs-approval`` grant.
_REVOKE_NEEDS_PERSON: Final[str] = (
    "only a person removes an agent grant whose verdict is deny or needs-approval. "
    "Remove it as a person in the operator console, or with "
    "`meho agent grant revoke <grant-id>`. A machine login may remove an "
    "auto-execute grant."
)

#: The 403 text of a machine login's grant delete with the touch required.
_REVOKE_NEEDS_TOUCH: Final[str] = (
    "removing an agent grant needs a person's passkey touch. Remove it as a "
    "person in the operator console."
)

_GRANT_OP_IDS: Final[dict[str, str]] = {
    "list": "agent.grant.list",
    "show": "agent.grant.show",
    "create": "agent.grant.create",
    "elevate": "agent.grant.elevate",
    "revoke": "agent.grant.revoke",
}


@router.get("", response_model=AgentGrantListResponse)
async def list_grants(
    operator: Operator = _require_admin,
    principal_sub: str | None = Query(default=None),
    include_expired: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> AgentGrantListResponse:
    """List permission grants for the operator's tenant.

    ``principal_sub`` filters to one agent's grants. ``include_expired``
    includes past elevations (useful for audit inspection). Tenant-scoped
    to the operator's JWT — no cross-tenant access.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["list"],
        audit_op_class="read",
        row_is_audit_query=False,
    )
    service = AgentGrantService()
    grants = await service.list_(
        operator.tenant_id,
        principal_sub=principal_sub,
        include_expired=include_expired,
        limit=limit,
        offset=offset,
    )
    return AgentGrantListResponse(grants=grants)


@router.get("/{grant_id}", response_model=AgentGrantRead)
async def show_grant(
    grant_id: Annotated[UUID, Path()],
    operator: Operator = _require_admin,
) -> AgentGrantRead:
    """Return one grant by id.

    Cross-tenant probes return 404 ``grant_not_found`` (never 403).
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["show"],
        audit_op_class="read",
        row_is_audit_query=False,
    )
    service = AgentGrantService()
    entry = await service.get(operator.tenant_id, grant_id)
    if entry is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="grant_not_found",
        )
    return entry


@router.post(
    "",
    response_model=AgentGrantRead,
    status_code=http_status.HTTP_201_CREATED,
    dependencies=[_require_human],
)
async def create_grant(
    payload: AgentGrantCreate,
    operator: Operator = _require_admin,
) -> AgentGrantRead:
    """Create a permission grant (permanent or time-bounded).

    A grant with ``expires_at`` is a time-bounded elevation. The grant
    is audited automatically via :class:`~meho_backplane.audit.AuditMiddleware`.
    Returns HTTP 422 when ``expires_at`` is in the past or
    ``target_scope`` is an invalid UUID.

    With ``APPROVAL_PRESENCE_TOUCH=required`` the answer is 401
    ``touch_required`` (``detail.touch_url`` is the console page).
    """
    # After the sign-in and role checks, so a caller without them gets 401/403 first.
    refuse_grant_change_without_touch()
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["create"],
        audit_op_class="write",
        row_is_audit_query=False,
        audit_agent_name=payload.principal_sub,
    )
    service = AgentGrantService()
    try:
        entry = await service.grant(operator.tenant_id, operator.sub, payload)
    except GrantValidationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.message,
        ) from exc
    return entry


@router.post(
    "/elevate",
    response_model=AgentGrantRead,
    status_code=http_status.HTTP_201_CREATED,
    dependencies=[_require_human],
)
async def elevate_grant(
    payload: AgentElevationCreate,
    operator: Operator = _require_admin,
) -> AgentGrantRead:
    """Create a time-bounded elevation grant (``expires_at`` required).

    Shorthand route for change windows. The grant-expiry sweeper
    removes the row automatically after ``expires_at``, reverting the
    agent to its baseline permissions.

    With ``APPROVAL_PRESENCE_TOUCH=required`` the answer is 401
    ``touch_required`` (``detail.touch_url`` is the console page).
    """
    # After the sign-in and role checks, so a caller without them gets 401/403 first.
    refuse_grant_change_without_touch()
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["elevate"],
        audit_op_class="write",
        row_is_audit_query=False,
        audit_agent_name=payload.principal_sub,
    )
    service = AgentGrantService()
    try:
        entry = await service.grant(operator.tenant_id, operator.sub, payload)
    except GrantValidationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.message,
        ) from exc
    return entry


@router.delete(
    "/{grant_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
)
async def revoke_grant(
    grant_id: Annotated[UUID, Path()],
    operator: Operator = _require_admin,
) -> Response:
    """Revoke (delete) a permission grant.

    Returns 204 on success; 404 when the grant is absent or belongs to
    another tenant. A machine login (agent / service / runner) removes
    only an ``auto-execute`` grant; a ``deny`` or ``needs-approval``
    grant gets 403 ``human_principal_required`` and stays. The
    revocation is audited via the audit middleware.

    With ``APPROVAL_PRESENCE_TOUCH=required`` a person gets 401
    ``touch_required`` (``detail.touch_url`` is the console page), and a
    machine login gets 403 ``human_principal_required`` for any verdict:
    it cannot make a passkey touch.
    """
    # After the sign-in and role checks, so a caller without them gets 401/403 first.
    # A machine login gets its 403 before the touch rule, which names the console page.
    if grant_touch_required():
        ensure_human_principal(operator, remediation=_REVOKE_NEEDS_TOUCH)
    refuse_grant_change_without_touch()
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["revoke"],
        audit_op_class="write",
        row_is_audit_query=False,
    )
    service = AgentGrantService()
    try:
        deleted = await service.revoke(
            operator.tenant_id, grant_id, auto_execute_only=not is_human_principal(operator)
        )
    except GrantRevokeNeedsPersonError:
        ensure_human_principal(operator, remediation=_REVOKE_NEEDS_PERSON)
        raise
    if not deleted:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="grant_not_found",
        )
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)
