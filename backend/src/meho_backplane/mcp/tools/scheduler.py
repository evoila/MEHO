# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Admin MCP tools for the scheduled-trigger CRUD surface.

G11.3-T5 (#826) under Initiative #804 -- three ``meho_scheduler_*``
tools that mirror the REST surface (``/api/v1/scheduler/triggers``)
onto the MCP transport:

* ``meho_scheduler_list`` -- list the operator's tenant's triggers
  (with optional kind / status filters). Role: ``operator``.
* ``meho_scheduler_create`` -- create a trigger. Role: ``tenant_admin``.
* ``meho_scheduler_cancel`` -- cancel a trigger by id (terminal
  ``status='cancelled'`` transition). Role: ``tenant_admin``.

Why three tools rather than one parametric ``manage_scheduled_trigger``
======================================================================

The :mod:`meho_backplane.mcp.tools.agents` precedent ships five
separate verbs (one per CRUD action); the operations meta-tool ships a
single parametric :func:`call` that dispatches inside. The deciding
factor here is what an MCP client sees in ``tools/list``: three
verbs make the available actions discoverable (the operator's MCP
client renders three buttons; an agent's tool selector sees three
distinct option shapes); one parametric verb hides the actions behind
a free-form ``action`` arg the client has no way to enumerate.
Discoverability wins for an admin surface a human operator is likely
to drive interactively.

RBAC enforcement happens at two layers: the registry filter
(``required_role`` hides write tools from ``tools/list`` for non-admins)
and the dispatcher's call-time re-check. Reads require ``operator``;
writes require ``tenant_admin`` and a person login: an agent, service or
runner login gets ``human_principal_required``, the same as on REST.

In-process call into the service
================================

Each handler instantiates the stateless
:class:`~meho_backplane.scheduler.service.SchedulerAdminService` (which
opens its own session per method) and translates the result into the
MCP wire shape (the :class:`ScheduledTriggerRead` Pydantic model
dumped to JSON). Service-level errors map to the MCP wire shape: a
missing FK (:class:`AgentDefinitionMissingError`) and a not-found /
cross-tenant cancel target both surface as
:class:`~meho_backplane.mcp.server.McpInvalidParamsError`.

Audit + broadcast inheritance
=============================

Each handler binds the same audit-side contextvars the REST handlers do
(``audit_op_id``, ``audit_op_class``, ``audit_trigger_kind`` /
``audit_trigger_id`` on mutations), so an MCP call produces an audit
row + broadcast event identical in shape to the REST call's row
(modulo the ``method="MCP"`` distinction the chassis records).
"""

from __future__ import annotations

import uuid
from typing import Any, Final

import structlog
from fastapi import HTTPException
from pydantic import ValidationError

from meho_backplane.agents.grant_sets import AGENT_SETUP_PERSON_ONLY
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import authorize_tenant_scope
from meho_backplane.input_refusal import refusal_text
from meho_backplane.mcp.human_only import ensure_human_mcp_caller, person_only_check
from meho_backplane.mcp.registry import ToolDefinition, ToolSurface, register_mcp_tool
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.mcp.tools._work_ref_argument import work_ref_argument
from meho_backplane.scheduler.schemas import (
    ScheduledTriggerCreate,
    ScheduledTriggerRead,
)
from meho_backplane.scheduler.service import (
    AgentDefinitionMissingError,
    CheckSourceNotFoundError,
    SchedulerAdminService,
)
from meho_backplane.settings import get_settings

_log = structlog.get_logger(__name__)


#: Canonical operation identifiers bound into ``audit_op_id`` per tool.
#: Same identifiers the REST routes use so a row's op_id is transport-
#: independent -- ``meho audit query`` cannot tell whether a trigger was
#: created via REST or MCP except by the ``method`` column.
_SCHEDULER_OP_IDS: Final[dict[str, str]] = {
    "list": "scheduler.list",
    "create": "scheduler.create",
    "cancel": "scheduler.cancel",
}


def _mirror_trigger_id(payload: dict[str, Any]) -> dict[str, Any]:
    """Mirror the native ``id`` response key as ``trigger_id``.

    The row model :class:`ScheduledTriggerRead` is shared with the REST
    route ``/api/v1/scheduler/triggers``, so the MCP handler mirrors the
    id at the wire boundary instead of renaming it: every trigger row
    carries ``trigger_id`` — the field ``meho_scheduler_cancel`` accepts
    verbatim, and the same top-level key ``meho_scheduler_create``
    already returns — alongside the model's native ``id``.
    """
    if "id" in payload:
        payload["trigger_id"] = payload["id"]
    return payload


def _row_to_dict(entry: ScheduledTriggerRead) -> dict[str, Any]:
    """Serialise a :class:`ScheduledTriggerRead` to the MCP wire dict."""
    return _mirror_trigger_id(entry.model_dump(mode="json"))


def _require_trigger_id(arguments: dict[str, Any]) -> uuid.UUID:
    """Extract a required ``trigger_id`` UUID or raise invalid-params."""
    raw = arguments.get("trigger_id")
    if not isinstance(raw, str) or not raw:
        raise McpInvalidParamsError("trigger_id is required and must be a non-empty string")
    try:
        return uuid.UUID(raw)
    except ValueError as exc:
        raise McpInvalidParamsError(f"trigger_id is not a valid UUID: {raw!r}") from exc


# ---------------------------------------------------------------------------
# meho_scheduler_list
# ---------------------------------------------------------------------------


async def _list_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SCHEDULER_OP_IDS["list"],
        audit_op_class="read",
    )
    kind = arguments.get("kind")
    status = arguments.get("status")
    work_ref = work_ref_argument(arguments.get("work_ref"))
    limit_raw = arguments.get("limit", 100)
    offset_raw = arguments.get("offset", 0)
    # The inputSchema does first-pass shape + bounds; the int() cast is
    # a defensive narrow for the static type-checker.
    limit = int(limit_raw)
    offset = int(offset_raw)
    service = SchedulerAdminService()
    triggers = await service.list_(
        operator.tenant_id,
        kind=kind if isinstance(kind, str) else None,
        status=status if isinstance(status, str) else None,
        work_ref=work_ref,
        limit=limit,
        offset=offset,
    )
    structlog.contextvars.bind_contextvars(audit_row_count=len(triggers))
    return {"triggers": [_row_to_dict(t) for t in triggers]}


register_mcp_tool(
    definition=ToolDefinition(
        feature="scheduler",
        name="meho_scheduler_list",
        surface=ToolSurface.OPERATOR,
        description=(
            "List scheduled triggers for the operator's tenant. "
            "Operator-level read. Returns "
            "{triggers: [trigger, ...]} sorted newest-first; each row "
            "carries `trigger_id` (accepted verbatim by "
            "meho_scheduler_cancel) alongside the model-native `id`. "
            "Optional filters: kind ('cron'|'one_off'|'event'), "
            "status ('active'|'paused'|'cancelled'|'fired'), "
            "work_ref (the whole ticket id; white space at both ends is ignored). "
            "Tenant-scoped via the JWT; cross-tenant listing is not "
            "exposed on the MCP transport."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": ["cron", "one_off", "event"],
                    "description": "Optional kind filter.",
                },
                "status": {
                    "type": "string",
                    "enum": ["active", "paused", "cancelled", "fired"],
                    "description": "Optional status filter.",
                },
                "work_ref": {
                    "type": "string",
                    "description": (
                        "Filter by the whole ticket id (for example "
                        "'gh:evoila/meho#13'). White space at both ends is "
                        "ignored. A value with control or invisible "
                        "characters, or longer than 256 characters, is "
                        "refused."
                    ),
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 100,
                    "description": "Max triggers per page. Default 100; max 500.",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "Rows to skip before the first returned trigger. Default 0.",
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
# meho_scheduler_create
# ---------------------------------------------------------------------------


async def _create_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    # Re-validate through Pydantic so the discriminated-union check, the
    # cron-expr syntax check, and the timezone check all run for MCP as
    # for REST. The inputSchema does first-pass shape checks.
    try:
        payload = ScheduledTriggerCreate.model_validate(arguments)
    except ValidationError as exc:
        raise McpInvalidParamsError(f"invalid arguments: {refusal_text(exc)}") from exc
    # Cross-tenant admin: a payload.tenant_id naming a *different* tenant
    # crosses the tenant boundary, which is a platform-level capability --
    # not something tenant-admin *rank* confers. Reuse the REST route's
    # shared authz seam (authorize_tenant_scope, the #1638 cross-tenant
    # IDOR primitive) rather than gating on rank: this tool already
    # requires tenant_admin, so a rank check would be dead code and let
    # any tenant-admin write a trigger into any tenant. authorize_tenant_scope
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
        audit_op_id=_SCHEDULER_OP_IDS["create"],
        audit_op_class="write",
        audit_trigger_kind=payload.kind.value,
        audit_tenant_scope=("other" if target_tenant != operator.tenant_id else "self"),
    )
    ensure_human_mcp_caller(operator, "meho_scheduler_create", AGENT_SETUP_PERSON_ONLY)
    service = SchedulerAdminService()
    try:
        entry = await service.create(
            tenant_id=target_tenant,
            created_by_sub=operator.sub,
            payload=payload,
        )
    except AgentDefinitionMissingError as exc:
        raise McpInvalidParamsError("agent_definition_not_found") from exc
    except CheckSourceNotFoundError as exc:
        raise McpInvalidParamsError("check_source_not_found") from exc
    structlog.contextvars.bind_contextvars(audit_trigger_id=str(entry.id))
    return {"trigger_id": str(entry.id), "trigger": _row_to_dict(entry)}


_CHECK_SOURCE_AFTER: Final[str] = "dispatched by the event drain, not the clock. "
_CHECK_SOURCE_SENTENCE: Final[str] = (
    "Instead of event_filter, check_source ({kind: sensor|dashboard, id or "
    "name, only_worsening}) starts the agent on a Sensor or Dashboard "
    "change; no id and no name means any. "
)
_CHECK_SOURCE_INPUT: Final[dict[str, Any]] = {
    "type": ["object", "null"],
    "description": (
        "Only for kind=event, not with event_filter. Pick a "
        "Sensor or Dashboard: {kind: 'sensor'|'dashboard', "
        "id or name (none = any), only_worsening (bool)}."
    ),
    "properties": {
        "kind": {"type": "string", "enum": ["sensor", "dashboard"]},
        "id": {"type": ["string", "null"], "format": "uuid"},
        "name": {"type": ["string", "null"]},
        "only_worsening": {"type": "boolean"},
    },
    "required": ["kind"],
    "additionalProperties": False,
}


def _create_for_settings(definition: ToolDefinition, operator: Operator) -> ToolDefinition:
    """Show the ``check_source`` input only while ``CHECKS_AGENT_EVENTS`` is on.

    With the switch off the tool has the same text and input as before
    ``check_source`` existed, and the input check refuses the field.
    """
    del operator
    if not get_settings().checks_agent_events:
        return definition
    schema = definition.inputSchema
    return definition.model_copy(
        update={
            "description": definition.description.replace(
                _CHECK_SOURCE_AFTER, _CHECK_SOURCE_AFTER + _CHECK_SOURCE_SENTENCE, 1
            ),
            "inputSchema": {
                **schema,
                "properties": {**schema["properties"], "check_source": _CHECK_SOURCE_INPUT},
            },
        }
    )


register_mcp_tool(
    definition=ToolDefinition(
        feature="scheduler",
        name="meho_scheduler_create",
        surface=ToolSurface.OPERATOR,
        description=(
            "Create one scheduled trigger under the operator's tenant. "
            "Tenant_admin only, person login only. Args: kind "
            "('cron'|'one_off'|'event'), agent_definition_id (UUID of an "
            "agent definition in the operator's tenant), and exactly one "
            "of cron_expr (for kind=cron), fire_at (ISO 8601 string for "
            "kind=one_off), or event_filter (object for kind=event). A "
            "kind=event trigger fires whenever a MEHO event's payload "
            "contains its event_filter (payload @> event_filter); it is "
            "dispatched by the event drain, not the clock. "
            "A webhook (external) event fires only a trigger whose "
            "event_filter names its event source: "
            "{source: {slug: '<source-slug>'}} or {source: {id: ...}}. For "
            "kind=cron/one_off, inputs (JSON object) is REQUIRED and must "
            "render a non-empty prompt (a 'prompt' string, or any non-empty "
            "object; inputs: {} is rejected); it is optional for kind=event "
            "(the matcher synthesises a prompt from the matched event when "
            "inputs is omitted). "
            "Optional: timezone (IANA name, default 'UTC'), "
            "identity_sub (default '__scheduler__'), "
            "in_flight_policy ('fail_into_audit'|'resume', default "
            "'fail_into_audit'), tenant_id (UUID; platform-admin-only "
            "cross-tenant target), work_ref (change-ticket reference "
            "inherited by every dispatched run's audit rows). Invalid "
            "cron expression -> error with "
            "detail 'invalid_arguments'; unknown agent_definition_id -> "
            "'agent_definition_not_found'; a cron/one_off with no usable "
            "inputs -> invalid arguments (422); a non-platform-admin passing "
            "another tenant's id -> 'cross_tenant_requires_platform_admin'. Response: {trigger_id, "
            "trigger: {...}}."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": ["cron", "one_off", "event"],
                },
                "agent_definition_id": {
                    "type": "string",
                    "format": "uuid",
                },
                "cron_expr": {
                    "type": ["string", "null"],
                    "maxLength": 128,
                    "description": "5-field cron expression (required when kind=cron).",
                },
                "fire_at": {
                    "type": ["string", "null"],
                    "format": "date-time",
                    "description": "ISO 8601 fire time (required when kind=one_off).",
                },
                "event_filter": {
                    "type": ["object", "null"],
                    "description": (
                        "Event-match filter (required when kind=event). To "
                        "start on webhook events it must name the event "
                        "source: source.slug or source.id."
                    ),
                },
                "timezone": {
                    "type": "string",
                    "maxLength": 64,
                    "description": "IANA timezone name (default 'UTC').",
                },
                "inputs": {
                    "type": ["object", "null"],
                    "description": (
                        "JSON payload rendered into the agent run's user "
                        "prompt. Required for kind=cron/one_off and must "
                        "render a non-empty prompt (a 'prompt' string, or "
                        "any non-empty object; an empty {} is rejected). "
                        "Optional for kind=event."
                    ),
                },
                "identity_sub": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Identity sub the scheduler impersonates at fire time.",
                },
                "in_flight_policy": {
                    "type": "string",
                    "enum": ["fail_into_audit", "resume"],
                    "description": "Killed-mid-flight policy (default fail_into_audit).",
                },
                "tenant_id": {
                    "type": ["string", "null"],
                    "format": "uuid",
                    "description": (
                        "Target tenant UUID for cross-tenant admin create "
                        "(platform-admin only; a non-platform-admin naming "
                        "another tenant sees 'cross_tenant_requires_platform_admin'). "
                        "When omitted or null, the trigger is created under the "
                        "caller's tenant."
                    ),
                },
                "work_ref": {
                    "type": ["string", "null"],
                    "description": (
                        "Optional external change-ticket reference (a "
                        "GitHub issue 'gh:evoila/meho#13', a Jira key, a "
                        "CR id) the trigger -- and every run it dispatches "
                        "-- works under. Pinned on the trigger and "
                        "inherited by each dispatched run's audit rows. "
                        "Set-at-create-only."
                    ),
                },
            },
            "required": ["kind", "agent_definition_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
        caller_check=person_only_check("meho_scheduler_create", AGENT_SETUP_PERSON_ONLY),
        for_settings=_create_for_settings,
    ),
    handler=_create_handler,
)


# ---------------------------------------------------------------------------
# meho_scheduler_cancel
# ---------------------------------------------------------------------------


async def _cancel_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    trigger_id = _require_trigger_id(arguments)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_SCHEDULER_OP_IDS["cancel"],
        audit_op_class="write",
        audit_trigger_id=str(trigger_id),
    )
    ensure_human_mcp_caller(operator, "meho_scheduler_cancel", AGENT_SETUP_PERSON_ONLY)
    service = SchedulerAdminService()
    # Same look-up-then-act shape the REST route uses so we can
    # distinguish 404 (absent / cross-tenant) from 409 (already
    # terminal-fired).
    existing = await service.get(operator.tenant_id, trigger_id)
    if existing is None:
        raise McpInvalidParamsError("trigger_not_found")
    cancelled = await service.cancel(operator.tenant_id, trigger_id)
    if not cancelled:
        raise McpInvalidParamsError("trigger_already_fired")
    return {"trigger_id": str(trigger_id), "cancelled": True}


register_mcp_tool(
    definition=ToolDefinition(
        feature="scheduler",
        name="meho_scheduler_cancel",
        surface=ToolSurface.OPERATOR,
        description=(
            "Cancel one scheduled trigger by id. "
            "Tenant_admin only, person login only. Transitions status='cancelled'; the row "
            "is retained for audit but never fires again. Idempotent on "
            "an already-cancelled trigger. Cross-tenant / absent id -> "
            "'trigger_not_found' (existence not leaked across tenants). "
            "A terminal-fired one-off -> 'trigger_already_fired'. "
            "Response: {trigger_id, cancelled: true}."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "trigger_id": {
                    "type": "string",
                    "format": "uuid",
                    "description": "UUID of the trigger to cancel.",
                },
            },
            "required": ["trigger_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
        caller_check=person_only_check("meho_scheduler_cancel", AGENT_SETUP_PERSON_ONLY),
    ),
    handler=_cancel_handler,
)
