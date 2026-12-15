# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Stand-in operations and calls for the NUL character tests.

The unit suite (SQLite) and the PostgreSQL suite run the same calls with
these helpers: a read that runs at once and a change that waits for
approval, each sent by a person with a token.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Literal
from unittest.mock import AsyncMock

from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.mcp.handlers import handle_tools_call
from meho_backplane.operations import dispatch, register_typed_operation
from meho_backplane.operations.param_text_rule import NUL_CHARACTER_VALIDATOR
from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION

CONNECTOR_ID = "nultest-1.x"
READ_OP = "nultest.thing.read"
CHANGE_OP = "nultest.thing.change"
TOOL_ROW_PATH = "/mcp/tools/call/call_operation"

#: The params each handler run got, oldest first.
ran: list[dict[str, Any]] = []

_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "labels": {"type": "array", "items": {"type": "string"}},
        "spec": {"type": "object"},
    },
}


class _NulTestConnector(Connector):
    product = "nultest"
    version = "1.x"
    impl_id = "nultest"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    ran.append(params)
    return {"ok": True}


async def register_stand_in_ops() -> None:
    """Register the read (``safe``) and the change (``dangerous``, waits for approval)."""
    service = AsyncMock()
    service.encode_one.return_value = [0.0] * EMBEDDING_DIMENSION
    service.encode.return_value = [[0.0] * EMBEDDING_DIMENSION]
    service.dimension = EMBEDDING_DIMENSION
    register_connector_v2(product="nultest", version="", impl_id="", cls=_NulTestConnector)
    ops: tuple[tuple[str, Literal["safe", "dangerous"], bool], ...] = (
        (READ_OP, "safe", False),
        (CHANGE_OP, "dangerous", True),
    )
    for op_id, level, waits in ops:
        await register_typed_operation(
            product="nultest",
            version="1.x",
            impl_id="nultest",
            op_id=op_id,
            handler=_handler,
            summary="A stand-in operation.",
            description="Used by the NUL character tests.",
            parameter_schema=_SCHEMA,
            when_to_use=None,
            safety_level=level,
            requires_approval=waits,
            embedding_service=service,
        )


def person(tenant_id: uuid.UUID) -> Operator:
    """A person with the Operator role who calls with a token."""
    return Operator(
        sub="op-nul-test",
        name="Nul Test",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


async def call(operator: Operator, op_id: str, params: dict[str, Any]) -> OperationResult:
    return await dispatch(
        operator=operator, connector_id=CONNECTOR_ID, op_id=op_id, target=None, params=params
    )


async def call_tool(operator: Operator, op_id: str, params: dict[str, Any]) -> dict[str, Any]:
    """Send the call through the ``call_operation`` tool; return the operation result."""
    answer = await handle_tools_call(
        operator,
        {
            "name": "call_operation",
            "arguments": {"connector_id": CONNECTOR_ID, "op_id": op_id, "params": params},
        },
    )
    result: dict[str, Any] = json.loads(answer["content"][0]["text"])
    return result


async def approval_requests(tenant_id: uuid.UUID) -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        stmt = select(ApprovalRequest).where(ApprovalRequest.tenant_id == tenant_id)
        return list((await session.execute(stmt)).scalars().all())


async def tool_rows(tenant_id: uuid.UUID) -> list[AuditLog]:
    """The stored ``call_operation`` tool-call rows of the tenant, oldest first."""
    async with get_sessionmaker()() as session:
        stmt = (
            select(AuditLog)
            .where(AuditLog.tenant_id == tenant_id, AuditLog.path == TOOL_ROW_PATH)
            .order_by(AuditLog.occurred_at)
        )
        return list((await session.execute(stmt)).scalars().all())


def holds_nul(value: Any) -> bool:
    """Whether a NUL character is anywhere in *value* (JSON writes it as ``\\u0000``)."""
    return "\\u0000" in json.dumps(value, default=str)


def refused_paths(extras: dict[str, Any]) -> list[str]:
    """The paths of a bad-input answer; every entry must come from the NUL rule."""
    assert extras["error_code"] == "invalid_params"
    entries = extras["validation_errors"]
    assert {entry["validator"] for entry in entries} == {NUL_CHARACTER_VALIDATOR}
    return [entry["path"] for entry in entries]
