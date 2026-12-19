# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``meho_topology_refresh`` — on-demand target topology refresh for MCP agents.

Allows an operator or agent to refresh one target's live topology snapshot on
demand before reasoning over dependencies or blast radius, mirroring
``POST /api/v1/topology/refresh/{target_name}`` with identical RBAC, read-scope,
and audit semantics.
"""

from __future__ import annotations

from typing import Any, Final

import structlog
from fastapi import HTTPException

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.resolver import AmbiguousConnectorResolution, NoMatchingConnector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.mcp.registry import ToolDefinition, ToolSurface, register_mcp_tool
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.operations.live_read_gate import LiveReadDeniedError
from meho_backplane.settings import get_settings
from meho_backplane.targets.resolver import resolve_target
from meho_backplane.topology.refresh import refresh_target_topology

__all__ = ["_refresh_handler"]

_REFRESH_TOOL_NAME: Final[str] = "meho_topology_refresh"
_OP_REFRESH: Final[str] = "topology.refresh"


async def _refresh_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    """Run ``refresh_target_topology`` for the named target under *operator*."""
    if not get_settings().topology_estate_graph:
        raise McpPermissionDeniedError(
            "meho_topology_refresh is disabled (requires TOPOLOGY_ESTATE_GRAPH=true)"
        )
    raw_target = arguments.get("target")
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise McpInvalidParamsError("target is required and must be a non-empty target name")
    target_name = raw_target.strip()

    structlog.contextvars.bind_contextvars(
        audit_op_id=_OP_REFRESH,
        audit_op_class="read",
    )

    maker = get_sessionmaker()
    async with maker() as session:
        try:
            target = await resolve_target(session, operator.tenant_id, target_name)
        except HTTPException as exc:
            detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
            raise McpInvalidParamsError(detail) from exc

    try:
        result = await refresh_target_topology(target, operator)
    except LiveReadDeniedError as exc:
        raise McpPermissionDeniedError(exc.reason) from exc
    except NoMatchingConnector as exc:
        raise McpInvalidParamsError(
            f"no_matching_connector for product {target.product!r}: {exc}"
        ) from exc
    except AmbiguousConnectorResolution as exc:
        raise McpInvalidParamsError(
            f"ambiguous_connector for product {target.product!r}: {exc}"
        ) from exc

    return {
        "target": target.name,
        "product": target.product,
        **result.model_dump(mode="json"),
    }


register_mcp_tool(
    definition=ToolDefinition(
        feature="topology",
        name=_REFRESH_TOOL_NAME,
        surface=ToolSurface.OPERATOR,
        description=(
            "Refresh the live topology snapshot for one registered target on demand; "
            "listed only when `TOPOLOGY_ESTATE_GRAPH=true` (read-only discovery against "
            "the target's connector, followed by identity indexing and cross-layer "
            "auto-stitching). A discovery that cannot read a complete list fails the "
            "refresh and the graph keeps what it has. Use when the graph "
            "looks stale before running `query_topology` (`search`, `inspect`, "
            "`impact`). Returns added/updated/removed node & edge counts, duration_ms, "
            "and `no_populator_for_product` when the target's connector does not "
            "ship a topology populator."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": "Target name from `list_targets`.",
                },
            },
            "required": ["target"],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        visible_for_settings=lambda: get_settings().topology_estate_graph,
        op_class="read",
    ),
    handler=_refresh_handler,
)
