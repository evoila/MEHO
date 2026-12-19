# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/service-principals/grants*`` — REST surface for standing grants (#3151).

Operator-only CRUD over
:class:`~meho_backplane.operations.service_grants.ServicePrincipalGrantService`.
Creating a grant IS the operator's upfront approval of an unattended
operation for a service principal (the review flow — ``reason`` is
required); listing and revoking manage the grant history.

Create and revoke need a person. A standing grant is a person's approval
given in advance, so only a human principal may write one: both routes
carry :func:`~meho_backplane.auth.rbac.require_human_principal` next to
the role check, the same way the approval decision routes and the
agent-grant create / elevate routes do. A token of an agent, a service
principal or a runner gets HTTP 403 ``human_principal_required`` before
the route runs. List and show keep the role check alone.

Route inventory
---------------

* ``GET /api/v1/service-principals/grants`` — list grants in the operator's
  tenant. Query: ``principal_sub``, ``include_revoked``, ``limit``,
  ``offset``. Role: ``operator``.
* ``GET /api/v1/service-principals/grants/{grant_id}`` — fetch one grant.
  404 when absent / cross-tenant. Role: ``operator``.
* ``POST /api/v1/service-principals/grants`` — create grants. Body:
  :class:`~meho_backplane.operations.service_grant_schemas.ServiceGrantCreate`.
  The body names an explicit list of targets (``target_ids``); MEHO makes
  one grant per target, all or none, and answers the list. 201 on success;
  422 on a target the tenant does not have, a removed target selector
  field, a wildcard, a delete-shaped op, a past expiry, or
  a duplicate active grant. Role: ``operator`` + human principal; a grant
  for an op with a role floor (the ``topology.*`` writes) needs
  ``tenant_admin``: 403 ``role_floor_required``. A grant for
  ``targets.register`` or ``targets.update`` is refused: a person approves
  each call of these ops (422; 403 ``role_floor_required`` below
  ``tenant_admin``).
* ``DELETE /api/v1/service-principals/grants/{grant_id}`` — revoke
  (soft-delete). Query: optional ``reason``, stored on the grant row and
  on the audit row. 204 on success; 404 when absent / already revoked /
  cross-tenant. Role: ``operator`` + human principal.

With ``APPROVAL_PRESENCE_TOUCH=required`` (#6220) create and revoke
answer 401 ``touch_required``: a standing grant change needs a passkey
touch, which only the web console makes. The body's ``detail.touch_url``
is the console page (``/ui/grants``). With ``off`` or ``observe`` nothing
changes.

Role: ``operator`` (not ``tenant_admin``) — mirrors the approvals surface,
because a standing grant is the persistent form of the same approve
decision an operator already makes on the approval queue.

Tenant scoping: every route derives ``tenant_id`` from the JWT-validated
:class:`~meho_backplane.auth.operator.Operator`; no surface accepts a
tenant id from the body or query string. Every route binds ``audit_op_id``
+ ``audit_op_class`` so the write lands on the audit ledger.
"""

from __future__ import annotations

from typing import Annotated, Final
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi import status as http_status
from fastapi.responses import Response

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import require_human_principal, require_role
from meho_backplane.operations.grant_touch import refuse_grant_change_without_touch
from meho_backplane.operations.service_grant_schemas import (
    ServiceGrantCreate,
    ServiceGrantListResponse,
    ServiceGrantRead,
)
from meho_backplane.operations.service_grants import (
    GrantApproveRuleError,
    GrantRoleFloorError,
    GrantValidationError,
    ServicePrincipalGrantService,
)

__all__ = ["router"]

router = APIRouter(prefix="/api/v1/service-principals/grants", tags=["service-principal-grants"])

#: Module-level Depends closure — avoids ruff B008 (mutable call in a
#: default-argument position). Same pattern as ``api.v1.approvals``.
_require_operator = Depends(require_role(TenantRole.OPERATOR))

#: People-only gate on create and revoke (#4616). A standing grant is a
#: person's approval given in advance, so a machine ``principal_kind``
#: (agent / service / runner) is refused 403 ``human_principal_required``
#: even when it holds the ``operator`` role — the same gate the approval
#: decision routes and ``api.v1.agent_grants`` carry. List and show keep
#: the plain role check.
_require_human = Depends(require_human_principal)

_GRANT_OP_IDS: Final[dict[str, str]] = {
    "list": "service_grant.list",
    "show": "service_grant.show",
    "create": "service_grant.create",
    "revoke": "service_grant.revoke",
}


@router.get("", response_model=ServiceGrantListResponse)
async def list_grants(
    operator: Operator = _require_operator,
    principal_sub: str | None = Query(default=None),
    include_revoked: bool = Query(default=False),
    include_expired: bool = Query(default=True),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> ServiceGrantListResponse:
    """List standing grants for the operator's tenant.

    ``principal_sub`` filters to one service principal's grants;
    ``include_revoked`` surfaces the revoked history. Tenant-scoped to the
    operator's JWT — no cross-tenant access.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["list"],
        audit_op_class="read",
        row_is_audit_query=False,
    )
    service = ServicePrincipalGrantService()
    grants = await service.list_(
        operator.tenant_id,
        principal_sub=principal_sub,
        include_revoked=include_revoked,
        include_expired=include_expired,
        limit=limit,
        offset=offset,
    )
    return ServiceGrantListResponse(grants=grants)


@router.get("/{grant_id}", response_model=ServiceGrantRead)
async def show_grant(
    grant_id: Annotated[UUID, Path()],
    operator: Operator = _require_operator,
) -> ServiceGrantRead:
    """Return one grant by id. Cross-tenant probes return 404 (never 403)."""
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["show"],
        audit_op_class="read",
        row_is_audit_query=False,
    )
    service = ServicePrincipalGrantService()
    entry = await service.get(operator.tenant_id, grant_id)
    if entry is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="grant_not_found",
        )
    return entry


@router.post(
    "",
    response_model=ServiceGrantListResponse,
    status_code=http_status.HTTP_201_CREATED,
    dependencies=[_require_human],
)
async def create_grant(
    payload: ServiceGrantCreate,
    operator: Operator = _require_operator,
) -> ServiceGrantListResponse:
    """Create one standing grant per named target (the operator's upfront review).

    ``target_ids`` names each target by its id; an empty list makes one
    grant for an op that has no target. Each target is checked by itself,
    and when one is refused no grant is made.

    Only a person may create one: a machine principal gets 403
    ``human_principal_required`` before this runs.
    Returns 422 when the op is delete-shaped, a scope field carries a
    wildcard, ``expires_at`` is in the past, or an active grant for the
    same fully-scoped key already exists. MEHO makes no delete grant.
    A grant lets the service principal run
    the op with no approval, so the caller needs the op's role floor
    (the ``topology.*`` writes need ``tenant_admin``); below it the answer
    is 403 ``role_floor_required``. A grant for ``targets.register`` or
    ``targets.update`` is refused, because a person approves each call of
    these ops: 422, or 403 ``role_floor_required`` below ``tenant_admin``.
    The caller must also be a person who may approve the calls the grant
    covers, by the same approve rule and stored policy entries
    (``approvals.levels``, ``approvals.operations``) as an approval of a
    waiting call; otherwise the answer is 403 ``approval_group_required``.
    Audited via the audit middleware; the
    payload's ``created_via`` is ``api``.

    With ``APPROVAL_PRESENCE_TOUCH=required`` the answer is 401
    ``touch_required``: create the grant in the web console with a
    passkey touch (``detail.touch_url``).
    """
    # After the sign-in and role checks, so a caller without them gets 401/403 first.
    refuse_grant_change_without_touch()
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["create"],
        audit_op_class="write",
        row_is_audit_query=False,
        audit_agent_name=payload.principal_sub,
        audit_created_via="api",
    )
    service = ServicePrincipalGrantService()
    try:
        entries = await service.create(
            operator.tenant_id,
            operator.sub,
            payload,
            creator_role=operator.effective_tenant_role,
            creator_platform_admin=operator.platform_admin,
        )
    except GrantApproveRuleError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=f"approval_group_required: {exc.message}",
        ) from exc
    except GrantRoleFloorError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=f"role_floor_required: {exc.message}",
        ) from exc
    except GrantValidationError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.message,
        ) from exc
    return ServiceGrantListResponse(grants=entries)


@router.delete(
    "/{grant_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    dependencies=[_require_human],
)
async def revoke_grant(
    grant_id: Annotated[UUID, Path()],
    operator: Operator = _require_operator,
    reason: str | None = Query(
        default=None,
        min_length=1,
        max_length=2048,
        description="Optional reason for the revoke. Stored on the grant and the audit row.",
    ),
) -> Response:
    """Revoke (soft-delete) a standing grant.

    Only a person may revoke one: a machine principal gets 403
    ``human_principal_required`` before this runs.
    ``reason`` is optional, so a revoke without one stays valid. When given,
    it is stored as ``revoked_reason`` on the grant row and as ``reason`` in
    the audit row payload, the same way create records its ``reason``.
    It is a query parameter, not a body, because a DELETE body is not well
    supported by HTTP clients and proxies.

    Returns 204 on success; 404 when the grant is absent, already revoked,
    or belongs to another tenant. Audited via the audit middleware.

    With ``APPROVAL_PRESENCE_TOUCH=required`` the answer is 401
    ``touch_required``: revoke the grant in the web console with a
    passkey touch (``detail.touch_url``).
    """
    # After the sign-in and role checks, so a caller without them gets 401/403 first.
    refuse_grant_change_without_touch()
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["revoke"],
        audit_op_class="write",
        row_is_audit_query=False,
        audit_reason=reason,
    )
    service = ServicePrincipalGrantService()
    revoked = await service.revoke(operator.tenant_id, grant_id, operator.sub, reason=reason)
    if not revoked:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="grant_not_found",
        )
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)
