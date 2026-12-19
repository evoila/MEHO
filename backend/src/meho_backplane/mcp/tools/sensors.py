# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Admin MCP tools for the Sensor CRUD surface (#2503).

Task #2503 under Initiative #2416 (parent goal #221) -- three
``meho_sensor_*`` tools that mirror the REST surface (``/api/v1/sensors``)
onto the MCP transport:

* ``meho_sensor_list`` -- list the operator's tenant's sensors (with
  optional status / cadence filters). Role: ``operator``.
* ``meho_sensor_create`` -- create a sensor. Role: ``tenant_admin``.
* ``meho_sensor_delete`` -- hard-delete a sensor by id. Role:
  ``tenant_admin``.

Three verbs (rather than one parametric tool) so an MCP client's
``tools/list`` surfaces the available actions discoverably -- the same
rationale :mod:`meho_backplane.mcp.tools.scheduler` documents.

Each handler instantiates the stateless
:class:`~meho_backplane.checks.service.SensorAdminService` and translates
the result into the MCP wire shape. Service-level errors map to
:class:`~meho_backplane.mcp.server.McpInvalidParamsError`: the safe-only
guard surfaces ``sensor_requires_safe_operation``, an unknown op
``sensor_operation_not_found``, a duplicate name ``sensor_name_conflict``,
a cross-tenant create by a non-platform-admin
``cross_tenant_requires_platform_admin`` (the shared
:func:`~meho_backplane.auth.rbac.authorize_tenant_scope` seam the REST
route uses, the #1638 IDOR primitive), and a not-found / cross-tenant
delete target ``sensor_not_found`` -- the same codes the REST route
surfaces. Each handler binds the same audit-side
contextvars the REST handlers do so an MCP call produces an audit row
identical in shape (modulo the ``method="MCP"`` distinction).

What a sensor read returns to the model
=======================================

``meho_sensor_list`` and ``meho_sensor_results`` return values that the
checked target sent back (``last_value`` / ``last_evidence``, and
``value`` / ``evidence`` / ``reason`` of each result). A target can put
any text there, so every string inside them is wrapped in the
untrusted-text envelope
(:func:`~meho_backplane.untrusted_text.wrap_untrusted_strings`), and both
answers carry ``data_notice``.

Both answers also stay under ``result_complete_response_wire_max_bytes``
on the wire. When a page does not fit, its last rows are left out,
``delivery`` is ``partial`` and the answer says where to go on:
``next_offset`` for the list, ``next_cursor`` for the results. So paging
still reaches every row. A list page that is full at ``limit`` while more
sensors remain is also ``partial`` with ``next_offset``, and a results
page with a ``next_cursor`` is ``partial`` too. A single row too
large to send on its own is refused with ``output_too_large``: the CLI and
REST still read it.
"""

from __future__ import annotations

import copy
import uuid
from typing import Any, Final

import structlog
from fastapi import HTTPException
from pydantic import ValidationError

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import authorize_tenant_scope
from meho_backplane.checks.runner_binding import SensorRunnerBindingError
from meho_backplane.checks.schemas import SensorCreate, SensorRead, SensorResultsQuery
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
    _encode_results_cursor,
)
from meho_backplane.input_refusal import refusal_text
from meho_backplane.mcp.human_only import ensure_human_mcp_caller, person_only_check
from meho_backplane.mcp.registry import ToolDefinition, ToolSurface, register_mcp_tool
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.mcp.wire_trim import keep_first_rows_that_fit
from meho_backplane.settings import get_settings
from meho_backplane.untrusted_text import with_data_notice, wrap_untrusted_strings

#: Canonical operation identifiers bound into ``audit_op_id`` per tool.
#: The same identifiers the REST routes use so a row's op_id is
#: transport-independent.
#: Where a person changes a sensor, named in the refusal a machine login
#: gets from the sensor write tools.
SENSOR_HUMAN_PATH: Final[str] = (
    "A person changes a sensor in the operator console, or with the CLI: "
    "`meho sensor create`, `meho sensor delete <sensor_id>`, "
    "`meho sensor pause <sensor_id>` or `meho sensor resume <sensor_id>`."
)

_SENSOR_OP_IDS: Final[dict[str, str]] = {
    "list": "sensor.list",
    "create": "sensor.create",
    "delete": "sensor.delete",
    "results": "sensor.results",
}


#: The fields of a sensor whose value the checked target sent back.
_TARGET_SENT_SENSOR_FIELDS: Final[tuple[str, ...]] = ("last_value", "last_evidence")

#: The fields of a sensor result whose value the checked target sent back.
_TARGET_SENT_RESULT_FIELDS: Final[tuple[str, ...]] = ("value", "evidence", "reason")


def _row_to_dict(entry: SensorRead) -> dict[str, Any]:
    """Serialise a :class:`SensorRead` to the MCP wire dict."""
    return entry.model_dump(mode="json")


def _wrapped(row: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    """*row* with every string inside *fields* wrapped as untrusted data."""
    return {
        key: wrap_untrusted_strings(value) if key in fields else value for key, value in row.items()
    }


def _too_large(what: str, max_bytes: int, cli: str) -> McpInvalidParamsError:
    """The refusal for one row that does not fit the wire limit on its own."""
    return McpInvalidParamsError(
        f"{what} is over the {max_bytes}-byte delivery limit, so it was not "
        f"delivered (delivery unavailable). Read it with the CLI instead: `{cli}`.",
        data={"reason": "output_too_large", "delivery": "unavailable"},
    )


def _require_sensor_id(arguments: dict[str, Any]) -> uuid.UUID:
    """Extract a required ``sensor_id`` UUID or raise invalid-params."""
    raw = arguments.get("sensor_id")
    if not isinstance(raw, str) or not raw:
        raise McpInvalidParamsError("sensor_id is required and must be a non-empty string")
    try:
        return uuid.UUID(raw)
    except ValueError as exc:
        raise McpInvalidParamsError(f"sensor_id is not a valid UUID: {raw!r}") from exc


# ---------------------------------------------------------------------------
# meho_sensor_list
# ---------------------------------------------------------------------------


async def _list_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["list"],
        audit_op_class="read",
    )
    status = arguments.get("status")
    cadence_kind = arguments.get("cadence_kind")
    limit_raw = arguments.get("limit", 100)
    offset_raw = arguments.get("offset", 0)
    # The inputSchema does first-pass shape + bounds; the int() cast is a
    # defensive narrow for the static type-checker.
    limit = int(limit_raw)
    offset = int(offset_raw)
    service = SensorAdminService()
    # One row more than the page, so the answer knows when more rows remain.
    sensors = await service.list_(
        operator.tenant_id,
        status=status if isinstance(status, str) else None,
        cadence_kind=cadence_kind if isinstance(cadence_kind, str) else None,
        limit=limit + 1,
        offset=offset,
    )
    more_rows = len(sensors) > limit
    rows = [_wrapped(_row_to_dict(s), _TARGET_SENT_SENSOR_FIELDS) for s in sensors[:limit]]
    max_bytes = get_settings().result_complete_response_wire_max_bytes

    def build(kept: int) -> dict[str, Any]:
        answer: dict[str, Any] = {"sensors": rows[:kept], "delivery": "complete"}
        if kept < len(rows):
            answer["delivery"] = "partial"
            answer["omitted_sensors"] = len(rows) - kept
            answer["next_offset"] = offset + kept
            answer["remediation"] = (
                f"{len(rows) - kept} sensors were left out to keep this answer under "
                f"{max_bytes} bytes. Call again with offset={offset + kept} to read them."
            )
        elif more_rows:
            answer["delivery"] = "partial"
            answer["next_offset"] = offset + kept
            answer["remediation"] = (
                f"More sensors than limit={limit}. "
                f"Call again with offset={offset + kept} to read them."
            )
        return with_data_notice(answer)

    answer, kept = keep_first_rows_that_fit(build, len(rows), max_bytes)
    if kept == 0 and rows:
        raise _too_large(f"sensor {rows[0]['id']}", max_bytes, "meho sensor list")
    structlog.contextvars.bind_contextvars(audit_row_count=kept)
    return answer


register_mcp_tool(
    definition=ToolDefinition(
        feature="sensors",
        name="meho_sensor_list",
        surface=ToolSurface.OPERATOR,
        description=(
            "List sensors for the operator's tenant. "
            "Operator-level read. Returns {sensors: [sensor, ...]} sorted "
            "newest-first; each sensor carries the latest-result projection "
            "(last_state, last_value, last_evidence, last_evaluated_at, "
            "state_since) so the list is also the status view, and "
            "connector_fit (the target's product and version, and a warning "
            "when the sensor's connector does not fit them). Optional "
            "filters: status ('active'|'paused'), cadence_kind "
            "('interval'|'cron'). Text the target sent back (last_value, "
            "last_evidence) is wrapped as untrusted data. When more sensors "
            "remain, delivery is 'partial': call again with next_offset. "
            "Tenant-scoped via the JWT; cross-tenant "
            "listing is not exposed on the MCP transport."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": ["active", "paused"],
                    "description": "Optional status filter.",
                },
                "cadence_kind": {
                    "type": "string",
                    "enum": ["interval", "cron"],
                    "description": "Optional cadence-kind filter.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 100,
                    "description": "Max sensors per page. Default 100; max 500.",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "Rows to skip before the first returned sensor. Default 0.",
                },
            },
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        op_class="read",
    ),
    handler=_list_handler,
)


# ---------------------------------------------------------------------------
# meho_sensor_create
# ---------------------------------------------------------------------------


async def _create_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    ensure_human_mcp_caller(operator, "meho_sensor_create", SENSOR_HUMAN_PATH)
    # Re-validate through Pydantic so the cadence-union check, the cron
    # syntax check, the assertion spec parse, and the size cap all run for
    # MCP as for REST. The inputSchema does first-pass shape checks.
    try:
        payload = SensorCreate.model_validate(arguments)
    except ValidationError as exc:
        raise McpInvalidParamsError(f"invalid arguments: {refusal_text(exc)}") from exc
    # Cross-tenant admin: a payload.tenant_id naming a *different* tenant
    # crosses the tenant boundary, which is a platform-level capability --
    # not something tenant-admin *rank* confers. Reuse the REST route's
    # shared authz seam (authorize_tenant_scope, the #1638 cross-tenant
    # IDOR primitive) rather than gating on rank: the tool already requires
    # tenant_admin, so a rank check would be dead code and let any
    # tenant-admin write a sensor into any tenant. authorize_tenant_scope
    # returns the caller's own tenant for the same-tenant / null case and
    # only allows a different tenant for operator.platform_admin.
    try:
        target_tenant = authorize_tenant_scope(operator, payload.tenant_id)
    except HTTPException as exc:
        # 403 cross_tenant_requires_platform_admin -> the MCP wire-error;
        # the same detail token the REST caller sees. A permission refusal,
        # so it keeps its decision row like the REST 403 does (#3757).
        detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        raise McpPermissionDeniedError(detail) from exc
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["create"],
        audit_op_class="write",
        audit_sensor_cadence_kind=payload.cadence_kind.value,
        audit_tenant_scope=("other" if target_tenant != operator.tenant_id else "self"),
    )
    service = SensorAdminService()
    try:
        entry = await service.create(
            tenant_id=target_tenant,
            created_by_sub=operator.sub,
            payload=payload,
        )
    except SensorIdentitySubForbiddenError as exc:
        raise McpInvalidParamsError(exc.error_code) from exc
    except SensorOperationNotFoundError as exc:
        raise McpInvalidParamsError(exc.error_code) from exc
    except SensorRequiresSafeOperationError as exc:
        raise McpInvalidParamsError(exc.error_code) from exc
    except SensorConnectorMismatchError as exc:
        raise McpInvalidParamsError(f"{exc.error_code}: {exc}") from exc
    except SensorTargetNeverAnsweredError as exc:
        raise McpInvalidParamsError(f"{exc.error_code}: {exc}") from exc
    except SensorRunnerBindingError as exc:
        raise McpInvalidParamsError(exc.error_code) from exc
    except SensorNameConflictError as exc:
        raise McpInvalidParamsError(exc.error_code) from exc
    except SensorGraphNodeNotFoundError as exc:
        raise McpInvalidParamsError(f"{exc.error_code}: {exc}") from exc
    structlog.contextvars.bind_contextvars(audit_sensor_id=str(entry.id))
    return {"sensor_id": str(entry.id), "sensor": _row_to_dict(entry)}


_RUNNER_NAME_PROPERTY: Final[dict[str, Any]] = {
    "type": "string",
    "minLength": 1,
    "maxLength": 128,
    "description": (
        "Name of a runner of this tenant that runs the check at its site "
        "(the central check loop does not run it). The runner must exist "
        "('sensor_runner_unknown') and be able to run the op unattended "
        "('sensor_runner_op_unsupported'). Omit it for a central check."
    ),
}


_GRAPH_NODE_ID_PROPERTY: Final[dict[str, Any]] = {
    "type": ["string", "null"],
    "format": "uuid",
    "description": (
        "Optional topology node UUID to pin this sensor directly onto a "
        "resource (e.g. a datastore, VM, host, or gateway). Omit to fall "
        "back to the target's root topology node."
    ),
}

_GRAPH_NODE_PROPERTY: Final[dict[str, Any]] = {
    "type": ["string", "null"],
    "maxLength": 256,
    "description": (
        "Optional topology node name or canonical identity (IP/FQDN/UUID) "
        "to pin this sensor onto a specific resource instead of passing "
        "graph_node_id."
    ),
}


def _create_for_settings(definition: ToolDefinition, _operator: Operator) -> ToolDefinition:
    """``meho_sensor_create`` as shown under the current settings.

    With ``RUNNER_CHECKS_ENABLED`` on, the input has ``runner_name``. With
    ``TOPOLOGY_ESTATE_GRAPH`` on, the input has ``graph_node_id`` and
    ``graph_node``. With both off, the tool is the registered one, unchanged.
    """
    settings = get_settings()
    if not settings.runner_checks_enabled and not settings.topology_estate_graph:
        return definition
    schema = copy.deepcopy(definition.inputSchema)
    if settings.runner_checks_enabled:
        schema["properties"]["runner_name"] = _RUNNER_NAME_PROPERTY
    if settings.topology_estate_graph:
        schema["properties"]["graph_node_id"] = _GRAPH_NODE_ID_PROPERTY
        schema["properties"]["graph_node"] = _GRAPH_NODE_PROPERTY
    return definition.model_copy(update={"inputSchema": schema})


register_mcp_tool(
    definition=ToolDefinition(
        feature="sensors",
        name="meho_sensor_create",
        surface=ToolSurface.OPERATOR,
        description=(
            "Create one sensor under the operator's tenant. "
            "A person with tenant_admin only. A sensor pins an (op + args + "
            "assertion + cadence + severity) tuple the check runner "
            "evaluates on a schedule. Args: name (unique per tenant), "
            "connector_id + op_id (the operation; MUST resolve to a "
            "safety_level='safe' descriptor -- a non-safe or unknown op is "
            "refused with 'sensor_requires_safe_operation' / "
            "'sensor_operation_not_found'), assertion (a bounded "
            "select->compare spec; a bad path or comparator is rejected), "
            "cadence_kind ('interval'|'cron') plus exactly one of "
            "interval_seconds (5..86400) or cron_expr (+ optional timezone). "
            "Optional: target (dispatch target object), params (op params "
            "object), severity ('degraded'|'critical', default 'critical'), "
            "for_seconds (hold-time hysteresis, default 0), retry_times "
            "(consecutive confirming re-checks required before a state "
            "change commits + notifies, 0..5, default 0 = off) with "
            "retry_backoff_seconds (accelerated re-check spacing while "
            "pending, 5..300, default 15), identity_sub "
            "(the sub the runner dispatches -- and audit-attributes -- each "
            "evaluation under; only the '__sensor__' sentinel (default) or "
            "your own sub is accepted, any other value is refused with "
            "'sensor_identity_sub_forbidden'), tenant_id (platform-admin-only "
            "cross-tenant target; a non-platform tenant-admin naming "
            "another tenant is refused with "
            "'cross_tenant_requires_platform_admin'), force (create even "
            "when the connector does not fit the target's product and "
            "version; without it such a create is refused with "
            "'sensor_connector_mismatch' and a warning that names the "
            "connector that fits). A duplicate name -> "
            "'sensor_name_conflict'. "
            "A new sensor starts 'active' (clients cannot supply status). "
            "meho_sensor_pause and meho_sensor_resume pause and resume it; "
            "the check runner also pauses it after a few refused logins. "
            "Response: {sensor_id, sensor: {...}}; sensor.connector_fit "
            "holds the target's product, version and any warning."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 128},
                "connector_id": {"type": "string", "minLength": 1, "maxLength": 256},
                "op_id": {"type": "string", "minLength": 1, "maxLength": 256},
                "target": {
                    "type": ["object", "null"],
                    "description": "Optional dispatch target the op is scoped to.",
                },
                "params": {
                    "type": "object",
                    "description": "Op params (default {}).",
                },
                "assertion": {
                    "type": "object",
                    "description": (
                        "Bounded select->compare assertion spec: "
                        "{select: {path, aggregate?}, compare: {type, ...}}."
                    ),
                },
                "cadence_kind": {
                    "type": "string",
                    "enum": ["interval", "cron"],
                },
                "interval_seconds": {
                    "type": ["integer", "null"],
                    "minimum": 5,
                    "maximum": 86400,
                    "description": "Interval in seconds (required when cadence_kind=interval).",
                },
                "cron_expr": {
                    "type": ["string", "null"],
                    "maxLength": 128,
                    "description": "5-field cron expression (required when cadence_kind=cron).",
                },
                "timezone": {
                    "type": "string",
                    "maxLength": 64,
                    "description": "IANA timezone for cron evaluation (default 'UTC').",
                },
                "severity": {
                    "type": "string",
                    "enum": ["degraded", "critical"],
                    "description": "Worst state a failing assertion drives (default critical).",
                },
                "for_seconds": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Hold-time hysteresis seconds (default 0).",
                },
                "retry_times": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 5,
                    "description": (
                        "Consecutive confirming re-evaluations required "
                        "after the first differing reading before a state "
                        "change commits + notifies (Nagios soft/hard "
                        "states; default 0 = off, every reading commits "
                        "immediately)."
                    ),
                },
                "retry_backoff_seconds": {
                    "type": "integer",
                    "minimum": 5,
                    "maximum": 300,
                    "description": (
                        "Accelerated re-check spacing in seconds while a "
                        "state change is pending confirmation (default "
                        "15; inert while retry_times is 0)."
                    ),
                },
                "identity_sub": {
                    "type": "string",
                    "maxLength": 256,
                    "description": (
                        "Identity sub the runner dispatches under and "
                        "audit-attributes each evaluation to (default "
                        "__sensor__). Only the __sensor__ sentinel or your own "
                        "sub is accepted; any other value is refused with "
                        "sensor_identity_sub_forbidden."
                    ),
                },
                "tenant_id": {
                    "type": ["string", "null"],
                    "format": "uuid",
                    "description": (
                        "Target tenant UUID for cross-tenant admin create "
                        "(platform-admin only, the cross-tenant "
                        "capability -- a non-platform tenant-admin naming a "
                        "different tenant is refused with "
                        "'cross_tenant_requires_platform_admin'). When omitted "
                        "or null, the sensor is created under the caller's tenant."
                    ),
                },
                "force": {
                    "type": "boolean",
                    "description": (
                        "Create the sensor even when its connector does not "
                        "fit the target's product and version (default false)."
                    ),
                },
            },
            "required": ["name", "connector_id", "op_id", "assertion", "cadence_kind"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        caller_check=person_only_check("meho_sensor_create", SENSOR_HUMAN_PATH),
        op_class="write",
        for_settings=_create_for_settings,
    ),
    handler=_create_handler,
)


# ---------------------------------------------------------------------------
# meho_sensor_delete
# ---------------------------------------------------------------------------


async def _delete_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    ensure_human_mcp_caller(operator, "meho_sensor_delete", SENSOR_HUMAN_PATH)
    sensor_id = _require_sensor_id(arguments)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["delete"],
        audit_op_class="write",
        audit_sensor_id=str(sensor_id),
    )
    service = SensorAdminService()
    deleted = await service.delete(operator.tenant_id, sensor_id)
    if not deleted:
        raise McpInvalidParamsError("sensor_not_found")
    return {"sensor_id": str(sensor_id), "deleted": True}


register_mcp_tool(
    definition=ToolDefinition(
        feature="sensors",
        name="meho_sensor_delete",
        surface=ToolSurface.OPERATOR,
        description=(
            "Hard-delete one sensor by id. A person with "
            "tenant_admin only. Removes the row (no tombstone). Cross-tenant / absent id "
            "-> 'sensor_not_found' (existence not leaked across tenants). "
            "Response: {sensor_id, deleted: true}."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "sensor_id": {
                    "type": "string",
                    "format": "uuid",
                    "description": "UUID of the sensor to delete.",
                },
            },
            "required": ["sensor_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        caller_check=person_only_check("meho_sensor_delete", SENSOR_HUMAN_PATH),
        op_class="write",
    ),
    handler=_delete_handler,
)


# ---------------------------------------------------------------------------
# meho_sensor_results (#2756)
# ---------------------------------------------------------------------------


async def _results_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    sensor_id = _require_sensor_id(arguments)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SENSOR_OP_IDS["results"],
        audit_op_class="read",
        audit_sensor_id=str(sensor_id),
    )
    # Re-validate the filter args through the frozen query model: this is the
    # MCP-side "schema refusal" for an unknown param (``extra="forbid"``
    # rejects an aggregation knob), and it applies the same date-time / enum /
    # bounds parsing the REST route gets. ``sensor_id`` is the path arg, not a
    # filter field, so it is stripped before validation.
    filter_args = {k: v for k, v in arguments.items() if k != "sensor_id"}
    try:
        query = SensorResultsQuery.model_validate(filter_args)
    except ValidationError as exc:
        raise McpInvalidParamsError(refusal_text(exc)) from exc
    service = SensorAdminService()
    try:
        page = await service.list_results(operator.tenant_id, sensor_id, query)
    except SensorResultsCursorError as exc:
        raise McpInvalidParamsError(exc.error_code) from exc
    if page is None:
        raise McpInvalidParamsError("sensor_not_found")
    rows = [
        _wrapped(item.model_dump(mode="json"), _TARGET_SENT_RESULT_FIELDS) for item in page.items
    ]
    max_bytes = get_settings().result_complete_response_wire_max_bytes

    def build(kept: int) -> dict[str, Any]:
        if kept == len(rows):
            answer: dict[str, Any] = {
                "items": rows,
                "next_cursor": page.next_cursor,
                "delivery": "complete",
            }
            if page.next_cursor is not None:
                answer["delivery"] = "partial"
                answer["remediation"] = "More rows remain. Send next_cursor to read them."
            return with_data_notice(answer)
        # The cursor of the last row sent, so the next page starts right after it.
        return with_data_notice(
            {
                "items": rows[:kept],
                "next_cursor": _encode_results_cursor(page.items[kept - 1].evaluated_at)
                if kept
                else None,
                "delivery": "partial",
                "omitted_items": len(rows) - kept,
                "remediation": (
                    f"{len(rows) - kept} rows were left out of this page to keep it under "
                    f"{max_bytes} bytes. Send next_cursor to read them."
                ),
            }
        )

    answer, kept = keep_first_rows_that_fit(build, len(rows), max_bytes)
    if kept == 0 and rows:
        first = rows[0]["evaluated_at"]
        raise _too_large(
            f"the sensor result at {first}", max_bytes, f"meho sensor results {sensor_id}"
        )
    structlog.contextvars.bind_contextvars(audit_row_count=kept)
    return answer


register_mcp_tool(
    definition=ToolDefinition(
        feature="sensors",
        name="meho_sensor_results",
        surface=ToolSurface.OPERATOR,
        description=(
            "Per-tick evidence trend query for one sensor. "
            "Operator-level read -- the forensic 'when did this start "
            "degrading / how fast is it filling' history the latest-result "
            "projection discards. Returns {items: [{sensor_id, evaluated_at, "
            "state, value, evidence, reason}, ...], next_cursor} in "
            "evaluated_at ASC order. Binary filters only: from / to (inclusive "
            "ISO-8601 window), state (exact), limit (bounded); page via the "
            "opaque cursor (echo next_cursor back). Raw rows -- no smoothing, "
            "downsampling, or aggregation (the client aggregates). Text the "
            "target sent back (value, evidence, reason) is wrapped as "
            "untrusted data. When more rows remain, delivery is 'partial': "
            "send next_cursor to read the rest. "
            "Tenant-scoped via the JWT; a cross-tenant / absent sensor id -> "
            "'sensor_not_found'."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "sensor_id": {
                    "type": "string",
                    "format": "uuid",
                    "description": "UUID of the sensor whose evidence history to read.",
                },
                "from": {
                    "type": "string",
                    "format": "date-time",
                    "description": "Inclusive lower bound on evaluated_at (ISO 8601). Optional.",
                },
                "to": {
                    "type": "string",
                    "format": "date-time",
                    "description": "Inclusive upper bound on evaluated_at (ISO 8601). Optional.",
                },
                "state": {
                    "type": "string",
                    "enum": ["ok", "degraded", "critical", "unknown", "skip"],
                    "description": "Optional exact state filter.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 100,
                    "description": "Max rows per page. Default 100; max 500.",
                },
                "cursor": {
                    "type": "string",
                    "description": (
                        "Opaque keyset pagination token; echo the response's "
                        "next_cursor back here to fetch the next page. Optional."
                    ),
                },
            },
            "required": ["sensor_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        op_class="read",
    ),
    handler=_results_handler,
)
