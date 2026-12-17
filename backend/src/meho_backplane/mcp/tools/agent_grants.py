# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Admin MCP tools for the agent permission grant surface.

G11.2-T6 (#819) under Initiative #803 — four ``meho_agents_grant_*``
tools that mirror the REST surface
(``/api/v1/agents/grants``) onto the MCP transport:

* ``meho_agents_grant_list`` — list grants in the operator's tenant.
  Role: ``tenant_admin``.
* ``meho_agents_grant_show`` — fetch one grant by id.
  Role: ``tenant_admin``.
* ``meho_agents_grant_create`` — create a grant (permanent or
  time-bounded). Role: ``tenant_admin``.
* ``meho_agents_grant_revoke`` — revoke (delete) a grant.
  Role: ``tenant_admin``.

The dedicated elevation verb — ``meho_agents_grant_elevate`` — has
**no MCP path under any claim set** (#3155, Initiative #3153):
granting a time-bounded privilege elevation is a human-only operator
action, so it is not agent-invocable. It stays on the REST / CLI /
console surfaces (``POST /api/v1/agents/grants/elevate``, ``meho agent
grant elevate``), which are untouched. The wire name is pinned in
:mod:`meho_backplane.mcp.human_only` so a ``tools/call`` on it returns
a remediation naming those paths.

RBAC enforcement
================

The registry filter (``required_role``) hides these tools from
``tools/list`` for non-admins. The service layer does not re-check
roles — it trusts the caller.

``meho_agents_grant_create`` also needs a person, as on REST: its handler
calls :func:`~meho_backplane.mcp.human_only.ensure_human_mcp_caller`
first, so an agent, service or runner login gets
``human_principal_required``.

In-process call pattern
=======================

Each handler instantiates the stateless
:class:`~meho_backplane.agents.grants.AgentGrantService` and
translates the result into the MCP wire shape. Error mapping mirrors
``meho_backplane.mcp.tools.agents``:
:exc:`~meho_backplane.agents.grants.GrantValidationError` maps to
:class:`~meho_backplane.mcp.server.McpInvalidParamsError`.

Audit + broadcast
=================

Each handler binds the same audit-side contextvars the REST handlers
do (``audit_op_id``, ``audit_op_class``, ``audit_agent_name`` on
mutations), so an MCP call produces an audit row identical in shape
to the REST call's row (modulo ``method="MCP"``).
"""

from __future__ import annotations

from typing import Any, Final
from uuid import UUID

import structlog
from pydantic import ValidationError

from meho_backplane.agents.grant_schemas import (
    AgentGrantCreate,
    AgentGrantRead,
    GrantPrincipalKind,
    GrantVerdict,
)
from meho_backplane.agents.grants import (
    AgentGrantService,
    GrantRevokeNeedsPersonError,
    GrantValidationError,
)
from meho_backplane.auth.operator import Operator, TenantRole, is_human_principal
from meho_backplane.input_refusal import refusal_text
from meho_backplane.mcp.human_only import ensure_human_mcp_caller
from meho_backplane.mcp.registry import ToolDefinition, ToolSurface, register_mcp_tool
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.operations.grant_touch import GrantTouchRequiredError, grant_touch_required

_log = structlog.get_logger(__name__)

_GRANT_OP_IDS: Final[dict[str, str]] = {
    "list": "agent.grant.list",
    "show": "agent.grant.show",
    "create": "agent.grant.create",
    "revoke": "agent.grant.revoke",
}


def _mirror_grant_id(payload: dict[str, Any]) -> dict[str, Any]:
    """Mirror the native ``id`` response key as ``grant_id``.

    The row model :class:`AgentGrantRead` is shared with the REST route
    ``GET /api/v1/agents/grants`` (#1612 kept shared models out of a
    rename's scope), so the MCP handlers mirror the id at the wire
    boundary instead: every grant row carries ``grant_id`` — the field
    ``meho_agents_grant_show`` / ``meho_agents_grant_revoke`` accept
    verbatim — alongside the model's native ``id``.
    """
    if "id" in payload:
        payload["grant_id"] = payload["id"]
    return payload


def _row_to_dict(entry: AgentGrantRead) -> dict[str, Any]:
    return _mirror_grant_id(entry.model_dump(mode="json"))


def _require_str(arguments: dict[str, Any], key: str) -> str:
    val = arguments.get(key)
    if not isinstance(val, str) or not val:
        raise McpInvalidParamsError(f"{key} is required and must be a non-empty string")
    return val


def _require_uuid(arguments: dict[str, Any], key: str) -> UUID:
    raw = _require_str(arguments, key)
    try:
        return UUID(raw)
    except ValueError:
        raise McpInvalidParamsError(f"{key} must be a valid UUID string") from None


# ---------------------------------------------------------------------------
# meho_agents_grant_list
# ---------------------------------------------------------------------------


async def _list_grants_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["list"],
        audit_op_class="read",
    )
    principal_sub: str | None = arguments.get("principal_sub") or None
    include_expired: bool = bool(arguments.get("include_expired", False))
    service = AgentGrantService()
    grants = await service.list_(
        operator.tenant_id,
        principal_sub=principal_sub,
        include_expired=include_expired,
    )
    return {"grants": [_row_to_dict(g) for g in grants]}


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_grant_list",
        surface=ToolSurface.OPERATOR,
        description=(
            "List agent permission grants for the operator's tenant. "
            "Returns {grants: [...]}; each row carries "
            "`grant_id` (accepted verbatim by meho_agents_grant_show / "
            ".revoke) alongside the model-native `id`. "
            "Optional principal_sub filters to one agent. "
            "include_expired=true includes past elevations."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "principal_sub": {
                    "type": "string",
                    "description": "Filter by agent principal JWT sub (optional).",
                },
                "include_expired": {
                    "type": "boolean",
                    "description": "Include expired elevations (default false).",
                    "default": False,
                },
            },
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="read",
    ),
    handler=_list_grants_handler,
)


# ---------------------------------------------------------------------------
# meho_agents_grant_show
# ---------------------------------------------------------------------------


async def _show_grant_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    grant_id = _require_uuid(arguments, "grant_id")
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["show"],
        audit_op_class="read",
    )
    service = AgentGrantService()
    entry = await service.get(operator.tenant_id, grant_id)
    if entry is None:
        raise McpInvalidParamsError(f"grant {grant_id!s} not found")
    return _row_to_dict(entry)


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_grant_show",
        surface=ToolSurface.OPERATOR,
        description=(
            "Fetch one agent permission grant by id. "
            "Returns the grant row (carrying both `grant_id` and the "
            "model-native `id`) or raises not-found."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "grant_id": {
                    "type": "string",
                    "description": "UUID of the grant to fetch.",
                },
            },
            "required": ["grant_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="read",
    ),
    handler=_show_grant_handler,
)


def _refuse_without_touch() -> None:
    """Refuse a grant create or revoke while ``APPROVAL_PRESENCE_TOUCH=required`` (#6220).

    A standing grant change then needs a passkey touch, which only the web
    console makes; MCP carries none.
    """
    if grant_touch_required():
        raise McpPermissionDeniedError(f"touch_required: {GrantTouchRequiredError()}")


# ---------------------------------------------------------------------------
# meho_agents_grant_create
# ---------------------------------------------------------------------------


async def _create_grant_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    ensure_human_mcp_caller(
        operator,
        "meho_agents_grant_create",
        "A person creates an agent grant in the operator console, or with the CLI: "
        "`meho agent grant create --principal <sub> --op <pattern> --verdict <v>`.",
    )
    _refuse_without_touch()
    try:
        payload = AgentGrantCreate.model_validate(arguments)
    except ValidationError as exc:
        raise McpInvalidParamsError(refusal_text(exc)) from exc
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["create"],
        audit_op_class="write",
        audit_agent_name=payload.principal_sub,
    )
    service = AgentGrantService()
    try:
        entry = await service.grant(operator.tenant_id, operator.sub, payload)
    except GrantValidationError as exc:
        raise McpInvalidParamsError(exc.message) from exc
    return _row_to_dict(entry)


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_grant_create",
        surface=ToolSurface.OPERATOR,
        description=(
            "Grant a permission to an agent principal. "
            "verdict: auto-execute | needs-approval | deny. "
            "expires_at (ISO-8601 UTC) makes the grant time-bounded. "
            "Omit expires_at for a permanent grant. The created row "
            "carries `grant_id` (accepted verbatim by "
            "meho_agents_grant_show / meho_agents_grant_revoke) alongside the native `id`. "
            "Enforcement scope: grants gate ONLY tokens carrying the "
            "principal_kind=agent claim (registered agent principals); "
            "human/service tokens are never gated by grants. principal_sub "
            "must name a registered, non-revoked agent principal "
            "(its agent:<name> handle) or creation is rejected — unless "
            "principal_kind='user-agent' is passed for a human user's sub."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "principal_sub": {
                    "type": "string",
                    "description": "JWT sub of the agent principal receiving the grant.",
                },
                "principal_kind": {
                    "type": "string",
                    "enum": [k.value for k in GrantPrincipalKind],
                    "default": GrantPrincipalKind.AGENT.value,
                    "description": (
                        "What principal_sub names. 'agent' (default): a "
                        "registered agent:<name> principal (creation rejected "
                        "if unregistered). 'user-agent': the sub of a human "
                        "user authenticating with principal_kind=agent through "
                        "a public client — skips the registry check."
                    ),
                },
                "op_pattern": {
                    "type": "string",
                    "description": "fnmatch glob matching operation IDs. '*' = all ops.",
                },
                "target_scope": {
                    "type": "string",
                    "description": ("Target UUID, '*', or omit for any target."),
                },
                "verdict": {
                    "type": "string",
                    "enum": [v.value for v in GrantVerdict],
                    "description": "Permission verdict for matching dispatches.",
                },
                "expires_at": {
                    "type": "string",
                    "format": "date-time",
                    "description": "UTC expiry for a time-bounded elevation (optional).",
                },
            },
            "required": ["principal_sub", "op_pattern", "verdict"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
    ),
    handler=_create_grant_handler,
)


# ---------------------------------------------------------------------------
# meho_agents_grant_revoke
# ---------------------------------------------------------------------------


async def _revoke_grant_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    grant_id = _require_uuid(arguments, "grant_id")
    _refuse_without_touch()
    structlog.contextvars.bind_contextvars(
        audit_op_id=_GRANT_OP_IDS["revoke"],
        audit_op_class="write",
    )
    service = AgentGrantService()
    try:
        deleted = await service.revoke(
            operator.tenant_id, grant_id, auto_execute_only=not is_human_principal(operator)
        )
    except GrantRevokeNeedsPersonError:
        # A deny or needs-approval row limits the agent; only a person removes it.
        ensure_human_mcp_caller(
            operator,
            "meho_agents_grant_revoke",
            "A machine login may remove only an auto-execute grant. A person removes a "
            "deny or needs-approval grant in the operator console, or with the CLI: "
            "`meho agent grant revoke <grant-id>`.",
        )
        raise
    if not deleted:
        raise McpInvalidParamsError(f"grant {grant_id!s} not found")
    return {"revoked": str(grant_id)}


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_grant_revoke",
        surface=ToolSurface.OPERATOR,
        description=(
            "Revoke (delete) a permission grant by id. Returns {revoked: <grant_id>} on success."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "grant_id": {
                    "type": "string",
                    "description": "UUID of the grant to revoke.",
                },
            },
            "required": ["grant_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
    ),
    handler=_revoke_grant_handler,
)
