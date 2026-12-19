# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MCP tools for the agent-principal lifecycle surface.

G11.2-T1 (#815) under Initiative #803. Three ``meho_agent_principals_*``
tools that mirror the REST surface (``/api/v1/agent-principals``):

* ``meho_agent_principals_list`` — list active agent principals for
  the operator's tenant. Role: ``operator``.
* ``meho_agent_principals_register`` — register a new agent principal
  (create Keycloak client + DB row). Role: ``tenant_admin``.
* ``meho_agent_principals_revoke`` — revoke an agent principal (kill
  switch). Role: ``tenant_admin``, and only a person.

RBAC is enforced at two layers: the registry filter hides write tools
from non-admins in ``tools/list``, and the dispatcher re-checks at
call time.
``meho_agent_principals_register`` and ``meho_agent_principals_revoke``
also need a person, as on REST: their handlers call
:func:`~meho_backplane.mcp.human_only.ensure_human_mcp_caller` first, so
an agent, service or runner login gets ``human_principal_required``.

Error mapping
-------------

* :class:`~meho_backplane.auth.agent_principals.AgentPrincipalExistsError`
  / :class:`~meho_backplane.auth.agent_principals.AgentPrincipalNotFoundError`
  → :class:`~meho_backplane.mcp.server.McpInvalidParamsError` (JSON-RPC
  ``-32602``).
* :class:`~meho_backplane.auth.keycloak_admin.KeycloakAdminNotConfiguredError`
  → :class:`~meho_backplane.mcp.server.McpInvalidParamsError` with a
  descriptive message so operators know to configure the admin URL.
* :class:`~meho_backplane.auth.keycloak_admin.KeycloakAdminError`
  → :class:`~meho_backplane.mcp.server.McpInvalidParamsError` with the
  error class name for operator diagnostics.
* :class:`~meho_backplane.scheduler.vault_credentials.SchedulerVaultBrokerError`
  (register only) → :class:`~meho_backplane.mcp.server.McpInvalidParamsError`
  naming the ``VAULT_SCHEDULER_TOKEN`` remediation, mirroring the REST/UI
  502 mapping. Without this the broker error bubbled to the dispatcher's
  catch-all and surfaced as an opaque ``-32603`` internal error. Which
  remediation is named comes from the broker's ``token_invalid``
  disposition (#2652): a dead token gets
  :data:`~meho_backplane.scheduler.vault_credentials.SCHEDULER_VAULT_TOKEN_INVALID_DETAIL`
  ("re-mint"), a live token denied by policy keeps
  :data:`~meho_backplane.scheduler.vault_credentials.SCHEDULER_VAULT_WRITE_DENIED_DETAIL`
  ("widen the policy").
"""

from __future__ import annotations

from typing import Any, Final

import structlog
from pydantic import ValidationError

from meho_backplane.agents.grant_sets import (
    STARTING_GRANTS_JSON_SCHEMA,
    StartingGrants,
    audit_fields,
)
from meho_backplane.auth.agent_principals import (
    AgentPrincipalCreate,
    AgentPrincipalExistsError,
    AgentPrincipalNotFoundError,
    AgentPrincipalRead,
    AgentPrincipalService,
)
from meho_backplane.auth.keycloak_admin import (
    KeycloakAdminError,
    KeycloakAdminNotConfiguredError,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.input_refusal import refusal_text
from meho_backplane.mcp.human_only import ensure_human_mcp_caller
from meho_backplane.mcp.registry import ToolDefinition, ToolSurface, register_mcp_tool
from meho_backplane.mcp.server import McpExecutionFailedError, McpInvalidParamsError
from meho_backplane.scheduler.vault_credentials import (
    SCHEDULER_VAULT_TOKEN_INVALID_DETAIL,
    SCHEDULER_VAULT_WRITE_DENIED_DETAIL,
    SchedulerVaultBrokerError,
)

_log = structlog.get_logger(__name__)

_OP_IDS: Final[dict[str, str]] = {
    "list": "agent_principal.list",
    "register": "agent_principal.register",
    "revoke": "agent_principal.revoke",
}


def _row_to_dict(entry: AgentPrincipalRead) -> dict[str, Any]:
    return entry.model_dump(mode="json")


def _require_name(arguments: dict[str, Any]) -> str:
    name = arguments.get("name")
    if not isinstance(name, str) or not name:
        raise McpInvalidParamsError("name is required and must be a non-empty string")
    return name


def _parse_starting_grants(raw: object) -> StartingGrants | None:
    if raw is None:
        return None
    try:
        return StartingGrants.model_validate(raw)
    except ValidationError as exc:
        raise McpInvalidParamsError(f"invalid starting_grants: {refusal_text(exc)}") from exc


# ---------------------------------------------------------------------------
# meho_agent_principals_list
# ---------------------------------------------------------------------------


async def _list_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    structlog.contextvars.bind_contextvars(
        audit_op_id=_OP_IDS["list"],
        audit_op_class="read",
    )
    include_revoked: bool = bool(arguments.get("include_revoked", False))
    service = AgentPrincipalService()
    principals = await service.list_(operator.tenant_id, include_revoked=include_revoked)
    return {"principals": [_row_to_dict(p) for p in principals]}


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agent_principals_list",
        surface=ToolSurface.OPERATOR,
        description=(
            "List agent principals registered for the operator's tenant. "
            "Returns {principals: [...]} sorted by name. "
            "Revoked principals are excluded by default; pass "
            "include_revoked=true to include them."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "include_revoked": {
                    "type": "boolean",
                    "description": "Include revoked principals (default false).",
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
# meho_agent_principals_register
# ---------------------------------------------------------------------------


def _register_caller_check(operator: Operator) -> None:
    """Refuse a machine login on the register tool.

    The dispatcher runs this before the input check (#5770), so a machine
    login gets the people-only answer on the first try, also when its call
    has no ``starting_grants``.
    """
    ensure_human_mcp_caller(
        operator,
        "meho_agent_principals_register",
        "A person registers an agent principal in the operator console, or with the "
        "CLI: `meho agent-principal register <name> --grants none` (or "
        "`--grants read-everything`, or `--grants read-targets --target <target>`).",
    )


async def _register_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    _register_caller_check(operator)
    name = _require_name(arguments)
    owner_sub: str | None = arguments.get("owner_sub") or None
    if owner_sub is not None and not isinstance(owner_sub, str):
        raise McpInvalidParamsError("owner_sub must be a string when provided")
    starting = _parse_starting_grants(arguments.get("starting_grants"))
    structlog.contextvars.bind_contextvars(
        audit_op_id=_OP_IDS["register"],
        audit_op_class="write",
        audit_agent_principal_name=name,
        **audit_fields(starting),
    )
    service = AgentPrincipalService()
    try:
        entry = await service.register(
            tenant_id=operator.tenant_id,
            created_by_sub=operator.sub,
            payload=AgentPrincipalCreate(name=name, owner_sub=owner_sub, starting_grants=starting),
        )
    except AgentPrincipalExistsError as exc:
        raise McpInvalidParamsError(
            f"agent principal {name!r} already exists for this tenant"
        ) from exc
    except KeycloakAdminNotConfiguredError as exc:
        raise McpExecutionFailedError(
            "Keycloak admin is not configured; "
            "set KEYCLOAK_ADMIN_URL, KEYCLOAK_ADMIN_CLIENT_ID, and "
            "KEYCLOAK_ADMIN_CLIENT_SECRET"
        ) from exc
    except KeycloakAdminError as exc:
        raise McpExecutionFailedError(f"Keycloak admin error: {type(exc).__name__}") from exc
    except SchedulerVaultBrokerError as exc:
        # ``VAULT_SCHEDULER_TOKEN`` is set but the Vault write failed
        # (unreachable / denied). The just-created Keycloak client is
        # already rolled back. Mirror the REST/UI 502 mapping so the MCP
        # caller gets an actionable ``-32602`` naming the cause, not the
        # opaque ``-32603`` a bubbled exception would produce. The broker
        # already ran ``lookup-self`` and told us *which* remediation
        # applies (#2652); neither message leaks the secret.
        raise McpExecutionFailedError(
            SCHEDULER_VAULT_TOKEN_INVALID_DETAIL
            if exc.token_invalid
            else SCHEDULER_VAULT_WRITE_DENIED_DETAIL
        ) from exc
    except ValueError as exc:
        raise McpInvalidParamsError(str(exc)) from exc
    return _row_to_dict(entry)


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agent_principals_register",
        surface=ToolSurface.OPERATOR,
        description=(
            "Register a new agent principal for the operator's tenant. "
            "Creates a Keycloak client tagged kind=agent "
            "and inserts a DB row. "
            "Returns the created principal record. "
            "409 when a principal with the same name already exists. "
            "Requires tenant_admin. "
            "starting_grants picks the agent's first grants; it is required."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    # Mirror :data:`meho_backplane.auth.agent_principals._NAME_PATTERN`
                    # at the schema layer so the documented alphabet is enforced
                    # before the service layer's regex check fires. Pairs
                    # ``meho_agent_principals_register.name`` with
                    # ``meho_agents_create.name`` (which already enforces the
                    # pattern), per RDC #789 N4 / G0.18-T5 #1358.
                    "pattern": r"^[A-Za-z0-9_\-\.]+$",
                    "description": (
                        "Agent identity name (letters, digits, hyphen, "
                        "underscore, dot). The Keycloak clientId will be "
                        "'agent:<name>'."
                    ),
                },
                "owner_sub": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": (
                        "OIDC sub of the principal who owns this agent "
                        "(kill-switch owner). Defaults to the caller's sub."
                    ),
                },
                "starting_grants": STARTING_GRANTS_JSON_SCHEMA,
            },
            "required": ["name", "starting_grants"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
        caller_check=_register_caller_check,
    ),
    handler=_register_handler,
)


# ---------------------------------------------------------------------------
# meho_agent_principals_revoke
# ---------------------------------------------------------------------------


def _revoke_caller_check(operator: Operator) -> None:
    """Refuse a machine login on the revoke tool, before the input check."""
    ensure_human_mcp_caller(
        operator,
        "meho_agent_principals_revoke",
        "A person revokes an agent principal in the operator console, or with the "
        "CLI: `meho agent-principal revoke <name>`.",
    )


async def _revoke_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    _revoke_caller_check(operator)
    name = _require_name(arguments)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_OP_IDS["revoke"],
        audit_op_class="write",
        audit_agent_principal_name=name,
    )
    service = AgentPrincipalService()
    try:
        entry = await service.revoke(operator.tenant_id, name)
    except AgentPrincipalNotFoundError as exc:
        raise McpInvalidParamsError(
            f"agent principal {name!r} not found or already revoked"
        ) from exc
    except KeycloakAdminNotConfiguredError as exc:
        raise McpExecutionFailedError(
            "Keycloak admin is not configured; "
            "set KEYCLOAK_ADMIN_URL, KEYCLOAK_ADMIN_CLIENT_ID, and "
            "KEYCLOAK_ADMIN_CLIENT_SECRET"
        ) from exc
    except KeycloakAdminError as exc:
        raise McpExecutionFailedError(f"Keycloak admin error: {type(exc).__name__}") from exc
    return _row_to_dict(entry)


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agent_principals_revoke",
        surface=ToolSurface.OPERATOR,
        description=(
            "Revoke an agent principal — kill switch. "
            "Disables the Keycloak client immediately (no new token grants) "
            "and marks the DB row revoked. "
            "In-flight tokens remain valid until their exp. "
            "Returns the updated principal record. "
            "Requires tenant_admin, and only a person may call it."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Name of the agent principal to revoke.",
                },
            },
            "required": ["name"],
            "additionalProperties": False,
        },
        required_role=TenantRole.TENANT_ADMIN,
        op_class="write",
        caller_check=_revoke_caller_check,
    ),
    handler=_revoke_handler,
)
