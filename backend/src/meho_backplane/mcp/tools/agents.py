# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Admin MCP tools for the agent-definition CRUD surface.

G11.1-T2 (#809) under Initiative #802 -- five ``meho_agents_*`` tools
that mirror the REST surface (``/api/v1/agents``) onto the MCP
transport:

* ``meho_agents_list`` -- list the operator's tenant's definitions.
  Role: ``operator``.
* ``meho_agents_show`` -- fetch one definition by name. Role:
  ``operator``.
* ``meho_agents_create`` -- create a definition. Role: ``tenant_admin``.
* ``meho_agents_edit`` -- partial update by name. Role: ``tenant_admin``.
* ``meho_agents_delete`` -- delete a definition by name. Role:
  ``tenant_admin``.

RBAC enforcement happens at two layers: the registry filter
(``required_role`` hides write tools from ``tools/list`` for non-admins)
and the dispatcher's call-time re-check. Reads require ``operator``;
writes require ``tenant_admin`` and a person login: an agent, service or
runner login gets ``human_principal_required``, the same as on REST.

In-process call into the service
================================

Each handler instantiates the stateless
:class:`~meho_backplane.agents.service.AgentDefinitionService` (which
opens its own session per method) and translates the result into the
MCP wire shape (the
:class:`~meho_backplane.agents.schemas.AgentDefinitionRead` Pydantic
model dumped to JSON). Service-level errors map to the MCP wire shape:

* :class:`~meho_backplane.agents.service.AgentDefinitionExistsError`
  (duplicate create) and a ``None`` / ``False`` absence on
  show / edit / delete both surface as
  :class:`~meho_backplane.mcp.server.McpInvalidParamsError` (JSON-RPC
  ``-32602``) -- the closest spec-blessed shape for "conflict" /
  "not found", matching :mod:`meho_backplane.mcp.tools.broadcast_overrides`.

Audit + broadcast inheritance
=============================

Each handler binds the same audit-side contextvars the REST handlers do
(``audit_op_id``, ``audit_op_class``, ``audit_agent_name`` on
mutations), so an MCP call produces an audit row + broadcast event
identical in shape to the REST call's row (modulo the ``method="MCP"``
distinction the chassis records).
"""

from __future__ import annotations

from typing import Any, Final

import structlog
from pydantic import ValidationError

from meho_backplane.agents.grant_sets import (
    AGENT_SETUP_PERSON_ONLY,
    STARTING_GRANTS_JSON_SCHEMA,
    StartingGrantsError,
    audit_fields,
)
from meho_backplane.agents.schemas import (
    AgentDefinitionCreate,
    AgentDefinitionRead,
    AgentDefinitionUpdate,
)
from meho_backplane.agents.service import (
    AgentDefinitionExistsError,
    AgentDefinitionService,
    AgentIdentityRefInvalidError,
    with_live_grants,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.input_refusal import refusal_text
from meho_backplane.mcp.human_only import ensure_human_mcp_caller, person_only_check
from meho_backplane.mcp.registry import ToolDefinition, ToolSurface, register_mcp_tool
from meho_backplane.mcp.server import McpInvalidParamsError

_log = structlog.get_logger(__name__)


#: Canonical operation identifiers bound into ``audit_op_id`` per tool.
#: Same identifiers the REST routes use so a row's op_id is transport-
#: independent -- ``meho audit query`` cannot tell whether a definition
#: was created via REST or MCP except by the ``method`` column.
_AGENT_OP_IDS: Final[dict[str, str]] = {
    "list": "agent.list",
    "show": "agent.show",
    "create": "agent.create",
    "edit": "agent.edit",
    "delete": "agent.delete",
}


def _row_to_dict(entry: AgentDefinitionRead) -> dict[str, Any]:
    """Serialise an :class:`AgentDefinitionRead` to the MCP wire dict."""
    return entry.model_dump(mode="json")


async def _saved_answer(operator: Operator, entry: AgentDefinitionRead) -> dict[str, Any]:
    """The create and edit answer: the row, and the live grants of its agent."""
    saved = await with_live_grants(operator.tenant_id, entry)
    return {
        "name": entry.name,
        "agent": _row_to_dict(entry),
        "live_grants": [grant.model_dump(mode="json") for grant in saved.live_grants],
        "live_grants_truncated": saved.live_grants_truncated,
    }


def _require_name(arguments: dict[str, Any]) -> str:
    """Extract a required string ``name`` argument or raise invalid-params."""
    name = arguments.get("name")
    if not isinstance(name, str) or not name:
        raise McpInvalidParamsError("name is required and must be a non-empty string")
    return name


# ---------------------------------------------------------------------------
# meho_agents_list
# ---------------------------------------------------------------------------


async def _list_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    structlog.contextvars.bind_contextvars(
        audit_op_id=_AGENT_OP_IDS["list"],
        audit_op_class="read",
    )
    service = AgentDefinitionService()
    agents = await service.list_(operator.tenant_id)
    return {"agents": [_row_to_dict(a) for a in agents]}


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_list",
        surface=ToolSurface.OPERATOR,
        description=(
            "List agent definitions for the operator's tenant. "
            "Operator-level read. Returns "
            "{agents: [definition, ...]} sorted by name."
        ),
        inputSchema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        op_class="read",
    ),
    handler=_list_handler,
)


# ---------------------------------------------------------------------------
# meho_agents_show
# ---------------------------------------------------------------------------


async def _show_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    name = _require_name(arguments)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_AGENT_OP_IDS["show"],
        audit_op_class="read",
    )
    service = AgentDefinitionService()
    entry = await service.get(operator.tenant_id, name)
    if entry is None:
        raise McpInvalidParamsError("agent_not_found")
    return {"agent": _row_to_dict(entry)}


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_show",
        surface=ToolSurface.OPERATOR,
        description=(
            "Fetch one agent definition by name for the operator's "
            "tenant. Operator-level read. Returns "
            "{agent: {...}}. A missing / cross-tenant name returns an "
            "error with detail 'agent_not_found' -- existence is not "
            "leaked across tenant boundaries."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Agent definition name.",
                },
            },
            "required": ["name"],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        op_class="read",
    ),
    handler=_show_handler,
)


# ---------------------------------------------------------------------------
# meho_agents_create
# ---------------------------------------------------------------------------


async def _create_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    # Re-validate through Pydantic so the same field constraints (name
    # pattern, turn-budget bounds, extra="forbid") run for MCP as for
    # REST. The inputSchema does first-pass shape checks; Pydantic runs
    # the typed-field validators.
    structlog.contextvars.bind_contextvars(
        audit_op_id=_AGENT_OP_IDS["create"], audit_op_class="write"
    )
    try:
        payload = AgentDefinitionCreate.model_validate(arguments)
    except ValidationError as exc:
        raise McpInvalidParamsError(f"invalid arguments: {refusal_text(exc)}") from exc
    structlog.contextvars.bind_contextvars(
        audit_agent_name=payload.name,
        **audit_fields(payload.starting_grants, agent=payload.identity_ref),
    )
    ensure_human_mcp_caller(operator, "meho_agents_create", AGENT_SETUP_PERSON_ONLY)
    service = AgentDefinitionService()
    try:
        entry = await service.create(
            tenant_id=operator.tenant_id,
            created_by_sub=operator.sub,
            payload=payload,
        )
    except AgentDefinitionExistsError as exc:
        raise McpInvalidParamsError("agent_already_exists") from exc
    except AgentIdentityRefInvalidError as exc:
        raise McpInvalidParamsError("identity_ref_unknown") from exc
    except StartingGrantsError as exc:
        raise McpInvalidParamsError(str(exc)) from exc
    return await _saved_answer(operator, entry)


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_create",
        surface=ToolSurface.OPERATOR,
        description=(
            "Create an agent definition for the operator's tenant. "
            "Tenant-admin only, person login only. Args: name (slug), "
            "identity_ref (must name a registered, non-revoked agent "
            "principal in the operator's tenant -- typically "
            "'agent:<principal-name>'), model_tier (standard|fast|deep), "
            "system_prompt, turn_budget (1-1000), optional toolset and "
            "output_schema objects, optional enabled (default true). A "
            "duplicate name returns an error with detail "
            "'agent_already_exists'; an unknown / cross-tenant / revoked "
            "identity_ref returns 'identity_ref_unknown'. "
            "Response: {name, agent: {...}}. "
            "starting_grants picks the first grants of that agent; it is "
            "required while the agent has no grant yet. The answer lists the "
            "agent's live grants in live_grants."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "pattern": r"^[A-Za-z0-9_\-\.]+$",
                    "description": "Agent name (slug; safe-URL alphabet).",
                },
                "identity_ref": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": "Reference to the agent principal.",
                },
                "model_tier": {
                    "type": "string",
                    "enum": ["standard", "fast", "deep"],
                    "description": "Logical model tier (resolved to a model at run time).",
                },
                "system_prompt": {
                    "type": "string",
                    "minLength": 1,
                    "description": "The agent's system prompt.",
                },
                "toolset": {
                    "type": "object",
                    "description": "Allowed meta-tools / connector-ops spec (resolved by T3).",
                },
                "turn_budget": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000,
                    "description": "Max model turns the runtime allows.",
                },
                "output_schema": {
                    "type": ["object", "null"],
                    "description": "Optional JSON Schema for structured output.",
                },
                "enabled": {
                    "type": "boolean",
                    "description": "Soft on/off switch (default true).",
                },
                "starting_grants": STARTING_GRANTS_JSON_SCHEMA,
            },
            "required": [
                "name",
                "identity_ref",
                "model_tier",
                "system_prompt",
                "turn_budget",
            ],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
        caller_check=person_only_check("meho_agents_create", AGENT_SETUP_PERSON_ONLY),
    ),
    handler=_create_handler,
)


# ---------------------------------------------------------------------------
# meho_agents_edit
# ---------------------------------------------------------------------------


async def _edit_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    name = _require_name(arguments)
    # The name is the path key, not an updatable field; strip it before
    # validating the update body so a stray ``name`` doesn't trip
    # extra="forbid".
    update_args = {k: v for k, v in arguments.items() if k != "name"}
    structlog.contextvars.bind_contextvars(
        audit_op_id=_AGENT_OP_IDS["edit"],
        audit_op_class="write",
        audit_agent_name=name,
    )
    try:
        payload = AgentDefinitionUpdate.model_validate(update_args)
    except ValidationError as exc:
        raise McpInvalidParamsError(f"invalid arguments: {refusal_text(exc)}") from exc
    if payload.identity_ref is not None:
        structlog.contextvars.bind_contextvars(
            **audit_fields(payload.starting_grants, agent=payload.identity_ref)
        )
    ensure_human_mcp_caller(operator, "meho_agents_edit", AGENT_SETUP_PERSON_ONLY)
    service = AgentDefinitionService()
    try:
        entry = await service.update(operator.tenant_id, name, payload, updated_by_sub=operator.sub)
    except AgentIdentityRefInvalidError as exc:
        raise McpInvalidParamsError("identity_ref_unknown") from exc
    except StartingGrantsError as exc:
        raise McpInvalidParamsError(str(exc)) from exc
    if entry is None:
        raise McpInvalidParamsError("agent_not_found")
    return await _saved_answer(operator, entry)


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_edit",
        surface=ToolSurface.OPERATOR,
        description=(
            "Apply a partial update to an agent definition by name. "
            "Tenant-admin only, person login only. Supply name plus any "
            "of identity_ref, model_tier, system_prompt, toolset, "
            "turn_budget, output_schema, enabled -- only supplied "
            "fields change. name itself is not renamable. A missing / "
            "cross-tenant name returns 'agent_not_found'; an "
            "identity_ref update that doesn't resolve to a registered, "
            "non-revoked tenant principal returns 'identity_ref_unknown' "
            "Response: {name, agent: {...}}. "
            "starting_grants picks the first grants of the agent a new "
            "identity_ref names; it is required while that agent has no grant yet. "
            "The answer lists the agent's live grants in live_grants."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Agent definition name (the key; not renamable).",
                },
                "identity_ref": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                },
                "model_tier": {
                    "type": "string",
                    "enum": ["standard", "fast", "deep"],
                },
                "system_prompt": {"type": "string", "minLength": 1},
                "toolset": {"type": "object"},
                "turn_budget": {"type": "integer", "minimum": 1, "maximum": 1000},
                "output_schema": {"type": ["object", "null"]},
                "enabled": {"type": "boolean"},
                "starting_grants": STARTING_GRANTS_JSON_SCHEMA,
            },
            "required": ["name"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
        caller_check=person_only_check("meho_agents_edit", AGENT_SETUP_PERSON_ONLY),
    ),
    handler=_edit_handler,
)


# ---------------------------------------------------------------------------
# meho_agents_delete
# ---------------------------------------------------------------------------


async def _delete_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    name = _require_name(arguments)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_AGENT_OP_IDS["delete"],
        audit_op_class="write",
        audit_agent_name=name,
    )
    ensure_human_mcp_caller(operator, "meho_agents_delete", AGENT_SETUP_PERSON_ONLY)
    service = AgentDefinitionService()
    deleted = await service.delete(operator.tenant_id, name)
    if not deleted:
        raise McpInvalidParamsError("agent_not_found")
    return {"removed": True}


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_delete",
        surface=ToolSurface.OPERATOR,
        description=(
            "Delete an agent definition by name for the operator's "
            "tenant. Tenant-admin only, person login only. Returns "
            "{removed: true} on success. A missing / cross-tenant name "
            "returns 'agent_not_found' -- existence is not leaked "
            "across tenant boundaries."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Agent definition name.",
                },
            },
            "required": ["name"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
        caller_check=person_only_check("meho_agents_delete", AGENT_SETUP_PERSON_ONLY),
    ),
    handler=_delete_handler,
)
