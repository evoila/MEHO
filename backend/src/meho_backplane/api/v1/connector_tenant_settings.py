# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/connectors/{connector_id}/tenant-settings`` — per-tenant on/off (#5029).

A built-in operation's ``is_enabled`` flag is the install default, shared by
every tenant. These routes let one tenant turn built-in operations on or off
for itself only. The logic lives in
:mod:`meho_backplane.operations.tenant_operation_settings`.

Route inventory
---------------

* ``GET /api/v1/connectors/{connector_id}/tenant-settings`` — the
  operations the tenant has its own setting for, each with the install
  default (``default_enabled``), the tenant setting (``tenant_enabled``) and
  the effective value (``enabled``). Role: ``operator``.
* ``PUT /api/v1/connectors/{connector_id}/tenant-settings/operations/{op_id}``
  — set the tenant setting for one operation. Body:
  :class:`TenantSettingBody` (``enabled``: ``true`` / ``false`` / ``null``
  for "use the install default"). Role: ``tenant_admin``.
* ``PUT /api/v1/connectors/{connector_id}/tenant-settings/groups/{group_key}``
  — the same for every operation in one group. Role: ``tenant_admin``.

Tenant scoping: every route acts on the caller's own tenant. The optional
``tenant_id`` query parameter names another tenant; that needs
``platform_admin`` (403 ``cross_tenant_requires_platform_admin`` otherwise,
:func:`~meho_backplane.auth.rbac.authorize_tenant_scope`).

``connector_id`` names the connector that a call of the same id runs. One
function finds it for these routes and for the console review drawer
(:func:`~meho_backplane.operations.tenant_operation_settings.connector_of_a_call`),
so a setting written here is the one a call obeys, and the one the drawer
shows.

Errors: 404 when no stored connector has this id as a call reads it, when
the connector has no built-in operations, or when the operation / group
does not exist; 409 ``tenant_owns_connector`` when the tenant has an
operation row of its own for the connector (a call then runs the tenant's
rows, and its own rows are the switch); 409 ``connector_id_ambiguous`` when
two or more stored connectors have this id text (the message names each
of them, and nothing is read or stored). A tenant that a call runs a
built-in operation for can always turn it off here. Every change writes
one audit row (``meho_connector_tenant_setting``). The two writes need a
person with ``tenant_admin``: a service or runner login gets 403
``human_principal_required``.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import status as http_status
from pydantic import BaseModel, ConfigDict

from meho_backplane.api.v1.connectors_ingest import require_admin_person
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import authorize_tenant_scope, require_role
from meho_backplane.operations.tenant_operation_settings import (
    ConnectorIdAmbiguousError,
    OperationDisallowedByAllowlistError,
    TenantOperationSettingItem,
    TenantOperationSettingNotFoundError,
    TenantOperationSettingsResponse,
    TenantOwnsConnectorError,
    list_operation_settings,
    set_group_setting,
    set_operation_setting,
)

__all__ = ["TenantSettingBody", "router"]

router = APIRouter(prefix="/api/v1/connectors", tags=["connectors"])

_require_operator = Depends(require_role(TenantRole.OPERATOR))
_require_admin_person = Depends(require_admin_person)
_TENANT_QUERY = Query(
    default=None,
    description=(
        "Act on this tenant instead of your own. Needs platform_admin when it is not your tenant."
    ),
)


class TenantSettingBody(BaseModel):
    """Body of the tenant-setting writes.

    ``enabled`` is required: ``true`` turns the operation on for the tenant,
    ``false`` turns it off, ``null`` removes the setting so the tenant uses
    the install default again.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None


class TenantGroupSettingResponse(BaseModel):
    """The group's operations after a group write."""

    model_config = ConfigDict(frozen=True)

    connector_id: str
    tenant_id: UUID
    group_key: str
    items: list[TenantOperationSettingItem]


#: The refusals of the tenant-settings logic that a route maps to an answer.
_SERVICE_ERRORS = (
    TenantOwnsConnectorError,
    ConnectorIdAmbiguousError,
    TenantOperationSettingNotFoundError,
    OperationDisallowedByAllowlistError,
)


def _http_error(
    exc: (
        TenantOwnsConnectorError
        | ConnectorIdAmbiguousError
        | TenantOperationSettingNotFoundError
        | OperationDisallowedByAllowlistError
    ),
) -> HTTPException:
    """Map a service error to 409, 422, or 404."""
    if isinstance(exc, TenantOwnsConnectorError):
        return HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail={"detail": "tenant_owns_connector", "message": exc.message},
        )
    if isinstance(exc, ConnectorIdAmbiguousError):
        return HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail={"detail": "connector_id_ambiguous", "message": exc.message},
        )
    if isinstance(exc, OperationDisallowedByAllowlistError):
        return HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"detail": "operation_disallowed_by_allowlist", "message": exc.message},
        )
    return HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail=exc.message)


@router.get(
    "/{connector_id}/tenant-settings",
    response_model=TenantOperationSettingsResponse,
)
async def list_tenant_settings_endpoint(
    connector_id: str,
    operator: Operator = _require_operator,
    tenant_id: UUID | None = _TENANT_QUERY,
) -> TenantOperationSettingsResponse:
    """List the operations the tenant turned on or off for itself, with the install default."""
    target_tenant = authorize_tenant_scope(operator, tenant_id)
    try:
        return await list_operation_settings(tenant_id=target_tenant, connector_id=connector_id)
    except _SERVICE_ERRORS as exc:
        raise _http_error(exc) from exc


@router.put(
    "/{connector_id}/tenant-settings/operations/{op_id:path}",
    response_model=TenantOperationSettingItem,
)
async def set_tenant_operation_setting_endpoint(
    connector_id: str,
    op_id: str,
    body: TenantSettingBody,
    operator: Operator = _require_admin_person,
    tenant_id: UUID | None = _TENANT_QUERY,
) -> TenantOperationSettingItem:
    """Turn one built-in operation on or off for the tenant, or back to the install default.

    The ``op_id`` path parameter uses the ``:path`` converter so an op id
    with slashes (``GET:/api/vcenter/cluster``) round-trips.
    """
    target_tenant = authorize_tenant_scope(operator, tenant_id)
    try:
        return await set_operation_setting(
            operator,
            tenant_id=target_tenant,
            connector_id=connector_id,
            op_id=op_id,
            enabled=body.enabled,
        )
    except _SERVICE_ERRORS as exc:
        raise _http_error(exc) from exc


@router.put(
    "/{connector_id}/tenant-settings/groups/{group_key}",
    response_model=TenantGroupSettingResponse,
)
async def set_tenant_group_setting_endpoint(
    connector_id: str,
    group_key: str,
    body: TenantSettingBody,
    operator: Operator = _require_admin_person,
    tenant_id: UUID | None = _TENANT_QUERY,
) -> TenantGroupSettingResponse:
    """Turn every built-in operation in one group on or off for the tenant, or back to default."""
    target_tenant = authorize_tenant_scope(operator, tenant_id)
    try:
        items = await set_group_setting(
            operator,
            tenant_id=target_tenant,
            connector_id=connector_id,
            group_key=group_key,
            enabled=body.enabled,
        )
    except _SERVICE_ERRORS as exc:
        raise _http_error(exc) from exc
    return TenantGroupSettingResponse(
        connector_id=connector_id,
        tenant_id=target_tenant,
        group_key=group_key,
        items=items,
    )
