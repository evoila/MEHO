# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/sensors*`` -- REST surface for the Sensor admin CRUD.

Task #2503 under Initiative #2416 (parent goal #221). Three routes that
expose :class:`~meho_backplane.checks.service.SensorAdminService` to
operators. The MCP verbs (:mod:`meho_backplane.mcp.tools.sensors`) and the
Go CLI verbs (``cli/internal/cmd/sensor``) call into the same service from
their own transports; this module is the HTTP front of the check-layer
registration substrate.

Route inventory
---------------

* ``GET /api/v1/sensors`` -- paginated list of sensors for the operator's
  tenant, newest-first. Query params: ``limit``, ``offset``, ``status``,
  ``cadence_kind``, ``tenant_filter`` (platform_admin only). Role:
  ``operator``. The list response carries the latest-result projection, so
  it is also the status view (there is no REST GET-by-id -- the mould
  exposes none).
* ``POST /api/v1/sensors`` -- create a sensor. Body:
  :class:`~meho_backplane.checks.schemas.SensorCreate`. Returns the row
  with HTTP 201. Role: ``tenant_admin``. The safe-only guard refuses a
  non-safe / unknown op with 422. A new sensor starts ``active``.
* ``DELETE /api/v1/sensors/{sensor_id}`` -- hard-delete a sensor. Returns
  204. Role: ``tenant_admin``.
* ``PATCH /api/v1/sensors/{sensor_id}`` -- edit a sensor in place: the id,
  the result history and the dashboard memberships stay, and the sensor
  runs once right after the change. Body:
  :class:`~meho_backplane.checks.sensor_edit.SensorUpdate`. Role:
  ``tenant_admin``. The audit row carries ``before`` / ``after`` with the
  changed fields. A body with only ``status`` (``paused`` or ``active``)
  pauses or resumes the sensor: a paused sensor is not run and keeps its
  id, history and dashboards. The runner also pauses a sensor after a few
  refused logins; a resume runs it again at once.

* ``POST /api/v1/sensors/{sensor_id}/run`` -- run one sensor once now. It
  makes the sensor due at once; the runner runs it at its next tick. Role:
  ``tenant_admin``. Answers 202 with the sensor id and its next due time. A
  paused sensor is 409 ``sensor_paused``. Op id ``sensor.run``.

Tenant scoping + cross-tenant admin
-----------------------------------

Callers are scoped to their JWT's ``tenant_id`` claim; passing a
*different* ``tenant_id`` in the create body or ``tenant_filter`` in the
query surfaces as 403 ``cross_tenant_requires_platform_admin`` unless the
caller holds the ``platform_admin`` cross-tenant capability. A
cross-tenant probe by id surfaces as 404 ``sensor_not_found`` (never 403)
so the existence of a sensor is not leaked across the tenant boundary.

Audit + broadcast contract
--------------------------

Every route binds ``audit_op_id`` + ``audit_op_class`` before the service
call so the chassis audit middleware and the publish-on-write broadcast
hook classify the row correctly. ``read`` for list, ``write`` for create /
delete. The ``audit_tenant_scope`` contextvar records ``self`` vs
``other``.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Final
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi import status as http_status
from fastapi.responses import Response

from meho_backplane.api.v1._errors import http_for, register_error
from meho_backplane.api.v1._person_writes import (
    MACHINE_SENSOR_WRITE_REMEDIATION,
    require_admin_person,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import authorize_tenant_scope, require_role
from meho_backplane.checks.runner_binding import SensorRunnerBindingError
from meho_backplane.checks.schemas import (
    SensorCadenceFilter,
    SensorCreate,
    SensorListResponse,
    SensorRead,
    SensorResultListResponse,
    SensorResultsQuery,
    SensorStatusFilter,
)
from meho_backplane.checks.sensor_edit import (
    SensorEditInvalidError,
    SensorUpdate,
)
from meho_backplane.checks.sensor_edit import edit_sensor as apply_sensor_edit
from meho_backplane.checks.sensor_run import (
    SensorPausedError,
    SensorRunAccepted,
    request_sensor_run,
)
from meho_backplane.checks.service import (
    SensorAdminService,
    SensorConnectorMismatchError,
    SensorGraphNodeNotFoundError,
    SensorIdentitySubForbiddenError,
    SensorNameConflictError,
    SensorOperationNotFoundError,
    SensorRequiresSafeOperationError,
    SensorResultsCursorError,
    SensorTargetNeverAnsweredError,
)
from meho_backplane.redaction.secret_fields import scrub_secret_fields

__all__ = ["router"]

router = APIRouter(prefix="/api/v1/sensors", tags=["sensors"])

#: Module-level Depends closures -- required to satisfy ruff B008 (calls in
#: default argument positions are disallowed). Same shape as
#: :mod:`meho_backplane.api.v1.scheduler`.
_require_operator = Depends(require_role(TenantRole.OPERATOR))
_require_admin = Depends(require_role(TenantRole.TENANT_ADMIN))
_require_admin_person = require_admin_person(MACHINE_SENSOR_WRITE_REMEDIATION)

register_error(
    SensorConnectorMismatchError,
    status=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
    type_tag=SensorConnectorMismatchError.error_code,
    loc=("body", "connector_id"),
)
register_error(
    SensorTargetNeverAnsweredError,
    status=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
    type_tag=SensorTargetNeverAnsweredError.error_code,
    loc=("body", "target"),
)
register_error(
    SensorGraphNodeNotFoundError,
    status=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
    type_tag=SensorGraphNodeNotFoundError.error_code,
    loc=("body", "graph_node"),
)

#: Canonical operation identifiers bound into ``audit_op_id`` per route.
_SENSOR_OP_IDS: Final[dict[str, str]] = {
    "list": "sensor.list",
    "create": "sensor.create",
    "delete": "sensor.delete",
    "edit": "sensor.edit",
    "run": "sensor.run",
    "results": "sensor.results",
}


def _bind_tenant_scope_contextvar(
    *,
    operator_tenant_id: UUID,
    target_tenant_id: UUID,
) -> None:
    """Bind ``audit_tenant_scope=self|other`` for the active request."""
    structlog.contextvars.bind_contextvars(
        audit_tenant_scope=("other" if target_tenant_id != operator_tenant_id else "self"),
    )


@router.get("", response_model=SensorListResponse)
async def list_sensors(
    operator: Annotated[Operator, _require_operator],
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    status: SensorStatusFilter | None = Query(default=None),
    cadence_kind: SensorCadenceFilter | None = Query(default=None),
    tenant_filter: UUID | None = Query(default=None),
) -> SensorListResponse:
    """List sensors for the operator's tenant, newest-first.

    Tenant scoping: callers are scoped to ``operator.tenant_id``; a
    ``tenant_filter`` naming a *different* tenant returns 403
    ``cross_tenant_requires_platform_admin`` unless the caller holds the
    ``platform_admin`` cross-tenant capability. The list response carries
    the latest-result projection (``last_state`` / ``last_evaluated_at`` /
    ...), which is the status view for each sensor.
    """
    target_tenant = authorize_tenant_scope(operator, tenant_filter)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["list"],
        audit_op_class="read",
        row_is_audit_query=False,
    )
    _bind_tenant_scope_contextvar(
        operator_tenant_id=operator.tenant_id,
        target_tenant_id=target_tenant,
    )
    service = SensorAdminService()
    sensors = await service.list_(
        target_tenant,
        status=status,
        cadence_kind=cadence_kind,
        limit=limit,
        offset=offset,
    )
    structlog.contextvars.bind_contextvars(audit_row_count=len(sensors))
    return SensorListResponse(items=list(sensors))


@router.post(
    "",
    response_model=SensorRead,
    status_code=http_status.HTTP_201_CREATED,
)
async def create_sensor(
    body: SensorCreate,
    operator: Annotated[Operator, _require_admin_person],
) -> SensorRead:
    """Create one sensor under the operator's tenant.

    ``tenant_admin`` only. ``body.tenant_id`` is optional: when set, the
    sensor is created under that tenant (cross-tenant admin); when null,
    under ``operator.tenant_id``. The safe-only guard refuses a non-safe or
    unknown op with 422; a duplicate name returns 409. A connector that does
    not fit the target's product and version is refused with 422
    ``sensor_connector_mismatch`` unless the body sets ``force``. A target
    whose last probe failed and that has never answered a call is refused
    with 422 ``sensor_target_never_answered`` unless the body sets ``force``.
    """
    target_tenant = authorize_tenant_scope(operator, body.tenant_id)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["create"],
        audit_op_class="write",
        row_is_audit_query=False,
        audit_sensor_cadence_kind=body.cadence_kind.value,
    )
    _bind_tenant_scope_contextvar(
        operator_tenant_id=operator.tenant_id,
        target_tenant_id=target_tenant,
    )
    service = SensorAdminService()
    try:
        entry = await service.create(
            tenant_id=target_tenant,
            created_by_sub=operator.sub,
            payload=body,
        )
    except SensorIdentitySubForbiddenError as exc:
        # 422 -- identity_sub named a principal the creator does not own.
        # identity_sub is the audited dispatch principal, so only the
        # __sensor__ sentinel or the creator's own sub is accepted (#2699).
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.error_code,
        ) from exc
    except SensorOperationNotFoundError as exc:
        # 422 -- (connector_id, op_id) resolves to no enabled descriptor.
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.error_code,
        ) from exc
    except SensorRequiresSafeOperationError as exc:
        # 422 -- the op is not safety_level='safe'; a Sensor evaluates
        # unattended, so only safe ops may be bound to it.
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.error_code,
        ) from exc
    except SensorConnectorMismatchError as exc:
        # 422 -- the connector does not fit the target's product and
        # version, and the body did not set force. The validation-error
        # list shape, so the typed CLI client can read it; ``msg`` is the
        # plain warning, naming the connector that fits when there is one.
        raise http_for(exc) from exc
    except SensorTargetNeverAnsweredError as exc:
        # 422 -- the target's last probe failed and no call to it has
        # worked yet, and the body did not set force. Same list shape.
        raise http_for(exc) from exc
    except SensorGraphNodeNotFoundError as exc:
        raise http_for(exc) from exc
    except SensorRunnerBindingError as exc:
        # 422 -- the runner is unknown in this tenant, or runner checks are off.
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.error_code,
        ) from exc
    except SensorNameConflictError as exc:
        # 409 -- the (tenant_id, name) pair is already taken.
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=exc.error_code,
        ) from exc
    structlog.contextvars.bind_contextvars(audit_sensor_id=str(entry.id))
    return entry


@router.delete(
    "/{sensor_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def delete_sensor(
    sensor_id: Annotated[uuid.UUID, Path()],
    operator: Annotated[Operator, _require_admin_person],
    tenant_filter: UUID | None = Query(default=None),
) -> Response:
    """Hard-delete one sensor by id.

    ``tenant_admin`` only. A cross-tenant / absent id returns 404
    ``sensor_not_found`` -- never 403 -- so the existence of a sensor is
    not leaked across the tenant boundary. The delete is a hard ``DELETE``:
    no tombstone row is retained.
    """
    target_tenant = authorize_tenant_scope(operator, tenant_filter)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["delete"],
        audit_op_class="write",
        row_is_audit_query=False,
        audit_sensor_id=str(sensor_id),
    )
    _bind_tenant_scope_contextvar(
        operator_tenant_id=operator.tenant_id,
        target_tenant_id=target_tenant,
    )
    service = SensorAdminService()
    deleted = await service.delete(target_tenant, sensor_id)
    if not deleted:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="sensor_not_found",
        )
    return Response(status_code=http_status.HTTP_204_NO_CONTENT)


@router.get("/{sensor_id}/results", response_model=SensorResultListResponse)
async def list_sensor_results(
    sensor_id: Annotated[uuid.UUID, Path()],
    operator: Annotated[Operator, _require_operator],
    query: Annotated[SensorResultsQuery, Query()],
) -> SensorResultListResponse:
    """Return a page of a sensor's per-tick evidence history, ``evaluated_at ASC``.

    The forensic trend query (#2756) -- "when did this start degrading / how
    fast is it filling". ``operator`` role. Binary filters only: an inclusive
    ``from`` / ``to`` window, an exact ``state``, a bounded ``limit``, and an
    opaque keyset ``cursor`` (echo ``next_cursor`` back to page). An unknown
    query param is a 422 (the :class:`SensorResultsQuery` model forbids extras)
    so "no aggregation knobs" holds at the wire; a malformed ``cursor`` is a 422
    ``sensor_results_invalid_cursor``. An absent sensor id (or one owned by
    another tenant) returns 404 ``sensor_not_found`` -- never 403 -- so neither
    a sensor's existence nor its history leaks across the tenant boundary.

    Scoped to the caller's own tenant: unlike ``list`` / ``delete`` there is no
    platform-admin ``tenant_filter`` here. Cross-tenant forensic history is not
    a stated need, the MCP ``meho_sensor_results`` tool is likewise
    own-tenant-only, and folding a standalone cross-tenant query param in beside
    the :class:`SensorResultsQuery` model would collapse the flattened OpenAPI
    query parameters into a single opaque object -- breaking the typed Go CLI
    client the ``meho sensor results`` verb is generated from.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["results"],
        audit_op_class="read",
        row_is_audit_query=False,
        audit_sensor_id=str(sensor_id),
    )
    service = SensorAdminService()
    try:
        page = await service.list_results(operator.tenant_id, sensor_id, query)
    except SensorResultsCursorError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.error_code,
        ) from exc
    if page is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="sensor_not_found",
        )
    structlog.contextvars.bind_contextvars(audit_row_count=len(page.items))
    return page


@router.patch("/{sensor_id}", response_model=SensorRead)
async def edit_sensor(
    sensor_id: Annotated[uuid.UUID, Path()],
    body: SensorUpdate,
    operator: Annotated[Operator, _require_admin_person],
    tenant_filter: UUID | None = Query(default=None),
) -> SensorRead:
    """Change some fields of one sensor; keep its id, history and dashboards.

    ``tenant_admin`` only. Only the fields in the body change. The changed
    sensor is checked like a new one: an invalid result is 422
    ``sensor_edit_invalid``, an unknown or non-safe operation is 422, and a
    name that is taken is 409. A cross-tenant / absent id is 404
    ``sensor_not_found``. After the change the sensor is due at once, so the
    runner checks it on its next tick. The audit row of the request carries
    ``before`` and ``after`` with the changed fields (secret-named values
    hidden).

    When the edit changes the connector, operation, params or check, and
    the sensor runs as another person (not the editor, not ``__sensor__``),
    the sensor's ``identity_sub`` becomes ``__sensor__``. ``before`` and
    ``after`` show that change too.

    ``status`` (``paused`` or ``active``), sent alone, pauses or resumes the
    sensor. A paused sensor is not run and keeps its id, history and
    dashboards. Pause and resume are safe to send twice.
    """
    target_tenant = authorize_tenant_scope(operator, tenant_filter)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["edit"],
        audit_op_class="write",
        row_is_audit_query=False,
        audit_sensor_id=str(sensor_id),
    )
    _bind_tenant_scope_contextvar(
        operator_tenant_id=operator.tenant_id,
        target_tenant_id=target_tenant,
    )
    try:
        result = await apply_sensor_edit(target_tenant, sensor_id, body, editor_sub=operator.sub)
    except SensorEditInvalidError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{exc.error_code}: {exc}",
        ) from exc
    except (
        SensorOperationNotFoundError,
        SensorRequiresSafeOperationError,
        SensorRunnerBindingError,
    ) as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=exc.error_code,
        ) from exc
    except SensorGraphNodeNotFoundError as exc:
        raise http_for(exc) from exc
    except SensorNameConflictError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=exc.error_code,
        ) from exc
    if result is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="sensor_not_found",
        )
    structlog.contextvars.bind_contextvars(
        audit_before=scrub_secret_fields(result.before),
        audit_after=scrub_secret_fields(result.after),
    )
    return result.sensor


@router.post(
    "/{sensor_id}/run",
    response_model=SensorRunAccepted,
    status_code=http_status.HTTP_202_ACCEPTED,
)
async def run_sensor_now(
    sensor_id: Annotated[uuid.UUID, Path()],
    operator: Annotated[Operator, _require_admin],
    tenant_filter: UUID | None = Query(default=None),
) -> SensorRunAccepted:
    """Run one sensor once now.

    ``tenant_admin`` only. The call makes the sensor due at once. The
    runner runs it at its next tick, with its normal login and rules, and
    the result shows in the sensor's results. The call never runs the
    operation itself. A paused sensor is 409 ``sensor_paused``: resume it
    first. A cross-tenant / absent id is 404 ``sensor_not_found``. A sensor
    that is already due is fine: the call answers 202 and changes nothing.
    """
    target_tenant = authorize_tenant_scope(operator, tenant_filter)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["run"],
        audit_op_class="write",
        row_is_audit_query=False,
        audit_sensor_id=str(sensor_id),
    )
    _bind_tenant_scope_contextvar(
        operator_tenant_id=operator.tenant_id,
        target_tenant_id=target_tenant,
    )
    try:
        accepted = await request_sensor_run(target_tenant, sensor_id)
    except SensorPausedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=f"{exc.error_code}: {exc}",
        ) from exc
    if accepted is None:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="sensor_not_found",
        )
    return accepted
