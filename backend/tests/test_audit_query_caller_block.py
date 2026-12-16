# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The row of an audit query has no ``caller`` block; every other row keeps it (#8031).

The writer of each row says whether it is an audit query, and the block
follows only that. A person's token (a personal agent) runs each case:

* REST: an audit query (``POST /api/v1/audit/query``) and the topology
  timeline have no block. A target list keeps it;
* MCP: the ``query_audit`` tool row has no block. The session's first
  row keeps it;
* an operation call and a stopped call of ``audit.loose_rows`` have no
  block;
* an approval row about ``audit.loose_rows`` and the reveal row of a secret
  keep the block. A row's op class no longer decides it;
* a second tenant: the same person's rows there follow the same rule, each
  in its own tenant.

``caller_kind`` stays written on every row. Fixture values are made up.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest
import structlog
from sqlalchemy import select

from meho_backplane.auth.caller_record import (
    apply_caller_block,
    bind_request_caller,
    bound_audit_query,
    reset_request_caller,
)
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.audit.ops import (
    AUDIT_INTEGRITY_CONNECTOR_ID,
    AUDIT_LOOSE_ROWS_OP_ID,
    register_audit_integrity_operations,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditEventClass, AuditLog, Tenant
from meho_backplane.operations import dispatch, dispatcher, reset_dispatcher_caches, shutdown_drain
from meho_backplane.operations.approval_queue import _write_audit_row
from meho_backplane.operations.op_class_of import is_audit_query_op
from tests._oidc_jwt_helpers import mint_token
from tests.test_audit_caller_kind import (
    _PERSON,
    _TENANT_A,
    _mcp,
    _one_row,
    _rows,
    _seed_tenant,
    _settings,
    _Tokens,
    tokens,
)
from tests.test_shutdown_drain import _block_body
from tests.test_ui_operations import _bff_env, _wait_for_the_answer

__all__ = ["_bff_env", "_wait_for_the_answer", "tokens"]

_TENANT_B = uuid.UUID("bbbbbbbb-8031-0000-0000-000000000002")
_BLOCK = {"azp": "meho-cli", "tool": None}


def _person(tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    """A person's checked token: a personal agent."""
    return Operator(
        sub=_PERSON,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        token_checked=True,
        azp="meho-cli",
    )


@pytest.fixture
def bound_person() -> Iterator[Operator]:
    """The person of the current request, as the token check binds it."""
    person = _person()
    bind_request_caller(person)
    yield person
    reset_request_caller()
    structlog.contextvars.clear_contextvars()


def _listener_row(payload: dict[str, Any], *, audit_query: bool) -> AuditLog:
    return AuditLog(
        event_class=AuditEventClass.LEGACY_REQUEST,
        audit_query=audit_query,
        operator_sub=_PERSON,
        payload=payload,
    )


# -- the statement, not the class, decides ------------------------------------


@pytest.mark.parametrize("op_class", ["read", "audit_query", "credential_read"])
@pytest.mark.usefixtures("bound_person")
def test_a_row_marked_as_an_audit_query_has_no_block_whatever_its_class(op_class: str) -> None:
    row = _listener_row({"op_class": op_class}, audit_query=True)

    assert row.caller_kind == "personal_agent"
    assert "caller" not in row.payload


@pytest.mark.parametrize("op_class", ["credential_read", "credential_mint", "audit_query", None])
@pytest.mark.usefixtures("bound_person")
def test_a_row_not_marked_keeps_its_block_whatever_its_class(op_class: str | None) -> None:
    """A reveal row (``credential_read``) keeps its block, as every other row."""
    row = _listener_row({"op_class": op_class}, audit_query=False)

    assert row.caller_kind == "personal_agent"
    assert row.payload["caller"] == _BLOCK


@pytest.mark.usefixtures("bound_person")
def test_a_row_built_without_the_statement_keeps_its_block() -> None:
    row = AuditLog(event_class="legacy_request", operator_sub=_PERSON, payload={})

    assert row.payload["caller"] == _BLOCK


@pytest.mark.parametrize(("audit_query", "has_block"), [(True, False), (False, True)])
def test_apply_caller_block_follows_the_statement(audit_query: bool, has_block: bool) -> None:
    payload: dict[str, Any] = {"caller": {"azp": "sent-another-way", "tool": None}}

    apply_caller_block(payload, _person(), audit_query=audit_query)

    assert ("caller" in payload) is has_block
    if has_block:
        assert payload["caller"] == _BLOCK


@pytest.mark.parametrize(
    ("bound", "said"),
    [(None, False), (True, True), (False, False), ("yes", False), (1, False)],
)
def test_only_a_bound_true_says_audit_query(bound: object, said: bool) -> None:
    structlog.contextvars.clear_contextvars()
    if bound is not None:
        structlog.contextvars.bind_contextvars(row_is_audit_query=bound)
    try:
        assert bound_audit_query() is said
    finally:
        structlog.contextvars.clear_contextvars()


@pytest.mark.parametrize(
    ("op_id", "said"),
    [
        (AUDIT_LOOSE_ROWS_OP_ID, True),
        ("meho_audit_replay", True),
        ("vault.kv.read", False),
        ("GET:/api/v1/audit", False),
        ("", False),
    ],
)
def test_an_operation_says_audit_query_from_its_op_id(op_id: str, said: bool) -> None:
    assert is_audit_query_op(op_id) is said


# -- REST and MCP --------------------------------------------------------------


def test_a_rest_audit_query_and_the_timeline_have_no_block(
    monkeypatch: pytest.MonkeyPatch, tokens: _Tokens
) -> None:
    _settings(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    token = tokens.token(_PERSON, azp="meho-cli")

    for method, path, body in [
        ("POST", "/api/v1/audit/query", {}),
        ("GET", "/api/v1/topology/timeline", None),
        ("GET", "/api/v1/targets", None),
    ]:
        answer = tokens.send(method, path, token, json=body)
        assert answer.status_code == 200, (path, answer.text)

    for path in ["/api/v1/audit/query", "/api/v1/topology/timeline"]:
        row = _one_row(path)
        assert (row.operator_sub, row.caller_kind) == (_PERSON, "personal_agent")
        assert "caller" not in row.payload, path
    assert _one_row("/api/v1/targets").payload["caller"] == _BLOCK


def _mcp_token(tokens: _Tokens, scopes: list[str] | None) -> str:
    return mint_token(
        tokens.key,
        sub=_PERSON,
        tenant_id=str(_TENANT_A),
        tenant_role=TenantRole.OPERATOR.value,
        audience=f"{_backplane_url()}/mcp",
        scopes=scopes,
        extra_claims={"azp": "meho-mcp-code", "sid": "made-up-sign-in-session"},
    )


def _query_audit_over_mcp(
    tokens: _Tokens, token: str, tool: str = "query_audit", arguments: object = None
) -> str:
    """Open a session, call *tool* (``query_audit``); return the answer text."""
    opened = _mcp(
        tokens,
        token,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "Example Tool", "version": "1.0"},
            },
        },
    )
    session = opened.headers["Mcp-Session-Id"]
    call = {"name": tool, "arguments": {"limit": 5} if arguments is None else arguments}
    answer = _mcp(
        tokens,
        token,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call},
        session=session,
    )
    return str(answer.text)


def test_the_mcp_audit_query_row_has_no_block_also_when_refused(
    monkeypatch: pytest.MonkeyPatch, tokens: _Tokens
) -> None:
    """``query_audit`` is an operator tool: without ``mcp:admin`` it is refused."""
    _settings(monkeypatch)
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    _seed_tenant(_TENANT_A, "tenant-a")

    _query_audit_over_mcp(tokens, _mcp_token(tokens, ["mcp:admin"]))
    _query_audit_over_mcp(tokens, _mcp_token(tokens, None))

    rows = _rows("/mcp/tools/call/query_audit")
    assert sorted(row.status_code for row in rows) == [200, 403]
    assert {row.caller_kind for row in rows} == {"personal_agent"}
    assert all("caller" not in row.payload for row in rows)
    for opened_row in _rows("/mcp/initialize"):
        assert opened_row.payload["caller"] == {"azp": "meho-mcp-code", "tool": "Example Tool"}


@pytest.mark.parametrize("tool", ["query_audit", "meho_audit_replay"])
def test_an_audit_query_tool_refused_for_arguments_not_an_object_has_no_block(
    monkeypatch: pytest.MonkeyPatch, tokens: _Tokens, tool: str
) -> None:
    """``"arguments": []`` is refused first; the row is still an audit query row."""
    _settings(monkeypatch)
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    _seed_tenant(_TENANT_A, "tenant-a")

    answer = _query_audit_over_mcp(tokens, _mcp_token(tokens, ["mcp:admin"]), tool, [])

    assert "'arguments' must be an object" in answer
    row = _one_row(f"/mcp/tools/call/{tool}")
    assert (row.status_code, row.caller_kind) == (400, "personal_agent")
    assert "caller" not in row.payload


@pytest.mark.parametrize(
    "tool", ["no_such_tool", "meho_approvals_approve", "list_operation_groups"]
)
def test_other_tools_refused_for_arguments_not_an_object_keep_the_block(
    monkeypatch: pytest.MonkeyPatch, tokens: _Tokens, tool: str
) -> None:
    """An unknown, a human-only and a plain tool are no audit query."""
    _settings(monkeypatch)
    monkeypatch.setenv("MCP_RESOURCE_URI", "")
    _seed_tenant(_TENANT_A, "tenant-a")

    answer = _query_audit_over_mcp(tokens, _mcp_token(tokens, ["mcp:admin"]), tool, [])

    assert "'arguments' must be an object" in answer
    row = _one_row(f"/mcp/tools/call/{tool}")
    assert (row.status_code, row.caller_kind) == (400, "personal_agent")
    assert row.payload["caller"] == {"azp": "meho-mcp-code", "tool": "Example Tool"}


def test_a_hidden_audit_query_tool_says_no_audit_query(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A tool the current settings hide is unknown to the session: no audit query."""
    from meho_backplane.mcp import handlers

    assert handlers._visible_tool_audit_query("query_audit", _person()) is True
    monkeypatch.setattr(handlers, "tool_visible_for_settings", lambda _defn: False)
    assert handlers._visible_tool_audit_query("query_audit", _person()) is False


def test_a_second_tenant_follows_the_same_rule_in_its_own_tenant(
    monkeypatch: pytest.MonkeyPatch, tokens: _Tokens
) -> None:
    _settings(monkeypatch)
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    token_a = tokens.token(_PERSON, azp="meho-cli")
    token_b = mint_token(
        tokens.key,
        sub=_PERSON,
        tenant_id=str(_TENANT_B),
        tenant_role=TenantRole.OPERATOR.value,
        extra_claims={"azp": "meho-cli", "sid": "made-up-sign-in-session"},
    )

    assert tokens.send("GET", "/api/v1/targets", token_a).status_code == 200
    assert tokens.send("POST", "/api/v1/audit/query", token_b, json={}).status_code == 200
    assert tokens.send("GET", "/api/v1/targets", token_b).status_code == 200

    rows = {(row.tenant_id, row.path): row for row in _rows() if row.path.startswith("/api")}
    assert set(rows) == {
        (_TENANT_A, "/api/v1/targets"),
        (_TENANT_B, "/api/v1/audit/query"),
        (_TENANT_B, "/api/v1/targets"),
    }
    assert rows[(_TENANT_A, "/api/v1/targets")].payload["caller"] == _BLOCK
    assert "caller" not in rows[(_TENANT_B, "/api/v1/audit/query")].payload
    assert rows[(_TENANT_B, "/api/v1/targets")].payload["caller"] == _BLOCK
    assert {row.caller_kind for row in rows.values()} == {"personal_agent"}


def _backplane_url() -> str:
    from tests.test_ui_operations import _BACKPLANE_URL

    return _BACKPLANE_URL


# -- operation calls, stopped calls and approval rows --------------------------


@pytest.fixture
async def loose_rows_op() -> AsyncIterator[None]:
    reset_dispatcher_caches()
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_audit_integrity_operations(embedding_service=service)
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=_TENANT_A, slug="tenant-a", name="Tenant A"))
    yield
    reset_dispatcher_caches()


async def _rows_at(path: str) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        query = select(AuditLog).where(AuditLog.path == path)
        return list((await session.execute(query)).scalars().all())


@pytest.mark.asyncio
@pytest.mark.usefixtures("loose_rows_op")
async def test_an_operation_call_of_an_audit_query_has_no_block() -> None:
    result = await dispatch(
        operator=_person(),
        connector_id=AUDIT_INTEGRITY_CONNECTOR_ID,
        op_id=AUDIT_LOOSE_ROWS_OP_ID,
        target=None,
        params={"limit": 1},
    )
    assert result.status == "ok", result.error

    (row,) = await _rows_at(AUDIT_LOOSE_ROWS_OP_ID)
    assert (row.operator_sub, row.caller_kind) == (_PERSON, "personal_agent")
    assert "caller" not in row.payload


@pytest.mark.asyncio
async def test_a_stopped_call_of_an_audit_query_has_no_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shutdown_drain.reset_drain_state()
    entered, _release = _block_body(monkeypatch)
    running = asyncio.create_task(
        dispatcher.dispatch(
            operator=_person(),
            connector_id=AUDIT_INTEGRITY_CONNECTOR_ID,
            op_id=AUDIT_LOOSE_ROWS_OP_ID,
            target=None,
            params={},
        )
    )
    try:
        await entered.wait()
        shutdown_drain.begin_drain()
        still_running = await shutdown_drain.wait_for_running_operations(time.monotonic() + 0.2)
        assert await shutdown_drain.record_unfinished_operations(still_running) == 1
    finally:
        running.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await running
        shutdown_drain.reset_drain_state()

    (row,) = await _rows_at(AUDIT_LOOSE_ROWS_OP_ID)
    assert row.payload["result_status"] == "unfinished"
    assert row.caller_kind == "personal_agent"
    assert "caller" not in row.payload


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "path"),
    [(AUDIT_LOOSE_ROWS_OP_ID, "approval.request"), ("vault.kv.read", "approval.reveal")],
)
async def test_an_approval_row_keeps_its_block_also_about_an_audit_query(
    op_id: str, path: str
) -> None:
    request = ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=_TENANT_A,
        principal_sub=_PERSON,
        op_id=op_id,
        connector_id=AUDIT_INTEGRITY_CONNECTOR_ID,
        created_at=datetime.now(UTC),
    )
    async with get_sessionmaker()() as session:
        await _write_audit_row(
            session,
            audit_id=uuid.uuid4(),
            event_class=AuditEventClass.POLICY_DECISION,
            operator=_person(),
            request=request,
            path=path,
            status_code=202,
            duration_ms=float(Decimal("0.0")),
        )
        await session.commit()

    (row,) = await _rows_at(path)
    assert row.caller_kind == "personal_agent"
    assert row.payload["caller"] == _BLOCK
