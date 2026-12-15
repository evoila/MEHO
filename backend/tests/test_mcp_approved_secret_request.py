# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""On MCP, ``call_operation`` with ``approval_request_id`` gives no secret value.

The input reads the state of the caller's own approval request, behind the
``MCP_OWN_REQUEST_STATUS`` switch (off by default). A request stored with
``reveal_secret`` runs only on its value page in the web console. So a call
that names such a request is refused with the fixed sentence and the
address of the web console. These tests check:

* with the status switch off, ``call_operation`` lists no such input, and a
  call that sends it is refused as bad input;
* with it on, the refusal is the answer in every state of the request (it
  waits, it is approved, the approval is used, it is rejected, expired or
  withdrawn), and it holds no value, no result and no state of the request;
* the call is refused also a second time; each try writes one audit row,
  nothing is used up, and the value page still gives the value;
* the install variable of the removed MCP fetch changes nothing, on or off;
* an approved request for a new credential is refused the same way;
* a wrong operation, another person and an agent are refused and do not use
  up the one-time permission;
* a person's ``reveal_secret: true`` on a plain read does not run: it is
  refused, and its HTTP answer does not say no-store, as the same call
  without ``reveal_secret``;
* a reveal call cannot run in the background: ``reveal_secret: true``
  with ``async: true`` is refused as bad input, and no run starts.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Iterator
from typing import Any
from uuid import UUID

import pytest
import structlog
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, OperationRun
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.operations import _validate, reset_dispatcher_caches
from meho_backplane.operations._secret_values import REVEAL_NOT_IN_BACKGROUND
from meho_backplane.operations.reveal_console_only import (
    AGENT_REVEAL_REFUSED_TEXT,
    REVEAL_RULE_TEXT,
    reveal_refusal_text,
)
from meho_backplane.settings import Settings, get_settings
from tests._reveal_fetch_helpers import (
    CONNECTOR_ID,
    MINT_OP,
    PLAIN_OP,
    READ_OP,
    SECRET_VALUE,
    approved_reveal,
    fetch_on_value_page,
    parked_reveal,
    register_mint_op,
    register_plain_read,
    register_vault_read,
)
from tests.mcp_test_fixtures import (
    build_operator,
    isolated_registry,  # noqa: F401 -- pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 -- pytest-discovered autouse fixture
)

#: The person who asked, on the default working surface (no ``mcp:admin``).
_REQUESTER = build_operator(TenantRole.OPERATOR, scopes=frozenset())

#: The install variable of the removed MCP fetch. MEHO no longer reads it.
#: The name is put together here, so a search for it finds no code.
_REMOVED_VARIABLE = "_".join(("MCP", "REVEAL", "FETCH"))


class _Caller:
    """The operator the MCP route sees; a test can switch it."""

    operator: Operator = _REQUESTER


def _switch(
    monkeypatch: pytest.MonkeyPatch, *, status: bool = True, removed: str | None = None
) -> None:
    """Set the status switch, and the removed variable when *removed* is given."""
    monkeypatch.setenv("MCP_OWN_REQUEST_STATUS", "true" if status else "false")
    if removed is not None:
        monkeypatch.setenv(_REMOVED_VARIABLE, removed)
    get_settings.cache_clear()


@pytest.fixture
def client() -> Iterator[TestClient]:
    _Caller.operator = _REQUESTER

    async def _fake_verify() -> Operator:
        op = _Caller.operator
        structlog.contextvars.bind_contextvars(operator_sub=op.sub, tenant_id=str(op.tenant_id))
        return op

    app.dependency_overrides[verify_mcp_jwt_and_bind] = _fake_verify
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)


@pytest.fixture
async def vault_read(client: TestClient) -> AsyncIterator[None]:
    """The ``vault.kv.read`` stand-in, registered after the app started."""
    clear_registry()
    reset_dispatcher_caches()
    await register_vault_read()
    await register_plain_read()
    await register_mint_op()
    yield
    clear_registry()
    reset_dispatcher_caches()


def _call(client: TestClient, request_id: UUID, **overrides: Any) -> Any:
    arguments = {
        "connector_id": CONNECTOR_ID,
        "op_id": READ_OP,
        "approval_request_id": str(request_id),
        **overrides,
    }
    return post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "call_operation", "arguments": arguments},
        },
    )


def _listed_call_operation(client: TestClient) -> dict[str, Any]:
    response = post_mcp(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert response.status_code == 200, response.text
    tools = {tool["name"]: tool for tool in response.json()["result"]["tools"]}
    return tools["call_operation"]


async def _value_still_there(request_id: UUID) -> None:
    """The refused calls did not use up the permission: the value page still gives the value."""
    result = await fetch_on_value_page(_REQUESTER, request_id)
    assert result.status == "ok", result.error
    assert result.result is not None
    assert result.result["data"]["password"] == SECRET_VALUE


async def _audit_outcomes(path: str, request_id: UUID) -> list[Any]:
    """The outcomes of the audit rows with *path* that name *request_id*."""
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog).where(AuditLog.path == path))).all()
    return [
        row.payload.get("outcome")
        for row in rows
        if str(row.payload.get("approval_request_id")) == str(request_id)
    ]


def _refusal(response: Any) -> dict[str, Any]:
    assert response.status_code == 200, response.text
    assert "pragma" not in response.headers
    assert response.headers.get("cache-control") != "no-store"
    assert SECRET_VALUE not in response.text
    result = response.json()["result"]
    assert result["isError"] is True
    structured: dict[str, Any] = result["structuredContent"]
    assert structured["status"] == "denied"
    return structured


def test_the_setting_of_the_removed_fetch_is_gone() -> None:
    assert _REMOVED_VARIABLE.lower() not in Settings.model_fields


#: Every state of a request stored with ``reveal_secret``.
_STATES = ["waiting", "approved", "used", "rejected", "expired", "withdrawn"]

#: Words that would tell the state of a request. The refusal holds none.
_STATE_WORDS = (
    "awaiting_approval",
    "approval_status",
    "result_state",
    "next_step",
    "secret_value_withheld",
    "executed",
    "rejected",
    "expired",
    "withdrawn",
)


async def _secret_request_in(state: str) -> UUID:
    """A request of ``_REQUESTER`` stored with ``reveal_secret``, in *state*."""
    if state == "waiting":
        return await parked_reveal(_REQUESTER)
    if state in ("approved", "used"):
        request_id = await approved_reveal(_REQUESTER)
        if state == "used":
            shown = await fetch_on_value_page(_REQUESTER, request_id)
            assert shown.status == "ok", shown.error
        return request_id
    request_id = await parked_reveal(_REQUESTER)
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        row.status = state
        await session.commit()
    return request_id


@pytest.mark.usefixtures("vault_read")
@pytest.mark.parametrize("state", _STATES)
async def test_a_secret_request_is_refused_in_every_state(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    _switch(monkeypatch)
    request_id = await _secret_request_in(state)

    response = _call(client, request_id)

    refused = _refusal(response)
    # The fixed sentence and the console address, and nothing of the request.
    assert refused["error"] == f"reveal_console_only: {reveal_refusal_text()}"
    assert refused["extras"] == {
        "error_code": "reveal_console_only",
        "approval_request_id": str(request_id),
    }
    assert refused.get("result") is None
    assert refused.get("handle") is None
    assert refused.get("audit_id") is None
    # ``data_notice`` is a fixed text of every answer; it is not about this request.
    about_the_request = json.dumps({k: v for k, v in refused.items() if k != "data_notice"})
    for word in _STATE_WORDS:
        assert word not in about_the_request, word
    # One row of the try, and no row of a read of the stored result.
    assert await _audit_outcomes("approval.status", request_id) == ["reveal_console_only"]
    assert await _audit_outcomes("approval.result", request_id) == []


@pytest.mark.usefixtures("vault_read")
@pytest.mark.parametrize("removed", [None, "true", "false"], ids=["unset", "on", "off"])
async def test_status_switch_off_lists_nothing_and_refuses_the_input(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, removed: str | None
) -> None:
    _switch(monkeypatch, status=False, removed=removed)
    listed = _listed_call_operation(client)
    assert "approval_request_id" not in str(listed)

    request_id = await approved_reveal(_REQUESTER)
    response = _call(client, request_id)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["error"]["code"] == -32602, body
    assert "approval_request_id" in body["error"]["message"]
    assert SECRET_VALUE not in response.text
    await _value_still_there(request_id)


@pytest.mark.usefixtures("vault_read")
@pytest.mark.parametrize("state", _STATES)
async def test_status_switch_off_refuses_the_input_in_every_state_and_reads_no_request(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """The tool has no such input, so the call is bad input before any request is read."""
    _switch(monkeypatch, status=False)
    request_id = await _secret_request_in(state)

    response = _call(client, request_id)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["error"]["code"] == -32602, body
    assert "approval_request_id" in body["error"]["message"]
    assert SECRET_VALUE not in response.text
    assert await _audit_outcomes("approval.status", request_id) == []
    assert await _audit_outcomes("approval.result", request_id) == []


@pytest.mark.usefixtures("vault_read")
@pytest.mark.parametrize("removed", [None, "true", "false"], ids=["unset", "on", "off"])
async def test_an_approved_secret_request_is_refused_and_uses_up_nothing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, removed: str | None
) -> None:
    _switch(monkeypatch, removed=removed)
    request_id = await approved_reveal(_REQUESTER)

    for _ in range(2):
        refused = _refusal(_call(client, request_id))
        assert refused["extras"]["error_code"] == "reveal_console_only"
        assert refused["extras"]["approval_request_id"] == str(request_id)
        assert refused["error"] == f"reveal_console_only: {reveal_refusal_text()}"
        assert refused.get("result") is None
    # One row per try, and no row of a read of the stored result.
    assert await _audit_outcomes("approval.status", request_id) == ["reveal_console_only"] * 2
    assert await _audit_outcomes("approval.result", request_id) == []
    assert await _audit_outcomes("approval.reveal", request_id) == []
    await _value_still_there(request_id)


@pytest.mark.usefixtures("vault_read")
async def test_the_tool_text_promises_no_value(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, removed="true")
    listed = _listed_call_operation(client)
    text = listed["inputSchema"]["properties"]["approval_request_id"]["description"]
    assert "MEHO runs nothing" in text
    assert "returns the value" not in str(listed)
    assert "minutes of the approval" not in str(listed)


@pytest.mark.usefixtures("vault_read")
async def test_an_approved_request_for_a_new_credential_shows_no_value(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An approved reveal of an operation that makes a new credential is refused too."""
    _switch(monkeypatch)
    # The stand-in takes no store place: the real operation's params check is not under test.
    monkeypatch.delitem(_validate._PARAMS_CHECKS, MINT_OP, raising=False)
    request_id = await approved_reveal(_REQUESTER, None)

    refused = _refusal(_call(client, request_id, op_id=MINT_OP))
    assert refused["extras"]["error_code"] == "reveal_console_only"


@pytest.mark.usefixtures("vault_read")
async def test_a_wrong_operation_is_refused_and_keeps_the_permission(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch)
    request_id = await approved_reveal(_REQUESTER)

    refused = _refusal(_call(client, request_id, op_id="vault.kv.list"))

    assert refused["extras"]["error_code"] == "request_wrong_operation"
    await _value_still_there(request_id)


@pytest.mark.usefixtures("vault_read")
@pytest.mark.parametrize(
    "extra",
    [{"params": {"path": "other"}}, {"target": "some-target"}, {"async": True}],
    ids=["params", "target", "async"],
)
async def test_extra_inputs_are_refused_as_bad_input(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, extra: dict[str, Any]
) -> None:
    _switch(monkeypatch)
    request_id = await approved_reveal(_REQUESTER)

    response = _call(client, request_id, **extra)

    body = response.json()
    assert body["error"]["code"] == -32602, body
    assert SECRET_VALUE not in response.text
    await _value_still_there(request_id)


@pytest.mark.usefixtures("vault_read")
async def test_another_person_gets_the_not_found_answer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch)
    request_id = await approved_reveal(_REQUESTER)
    _Caller.operator = _REQUESTER.model_copy(update={"sub": "someone-else"})

    refused = _refusal(_call(client, request_id))

    assert refused["extras"]["error_code"] == "approval_request_not_found"
    assert reveal_refusal_text() not in refused["error"]
    await _value_still_there(request_id)


@pytest.mark.usefixtures("vault_read")
async def test_an_agent_gets_the_agent_refusal(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch)
    request_id = await approved_reveal(_REQUESTER)
    _Caller.operator = _REQUESTER.model_copy(update={"principal_kind": PrincipalKind.AGENT})

    refused = _refusal(_call(client, request_id))

    assert refused["extras"]["error_code"] == "agent_reveal_refused"
    assert refused["error"] == f"agent_reveal_refused: {AGENT_REVEAL_REFUSED_TEXT}"
    await _value_still_there(request_id)


@pytest.mark.usefixtures("vault_read")
@pytest.mark.parametrize("removed", ["false", "true"], ids=["off", "on"])
@pytest.mark.parametrize("reveal", [True, False], ids=["reveal", "no-reveal"])
async def test_a_token_call_never_says_no_store(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, reveal: bool, removed: str
) -> None:
    _switch(monkeypatch, removed=removed)
    params: dict[str, Any] = {"reveal_secret": True} if reveal else {}
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "call_operation",
                "arguments": {"connector_id": CONNECTOR_ID, "op_id": PLAIN_OP, "params": params},
            },
        },
    )

    assert response.status_code == 200, response.text
    assert ("console_only" in response.text) is reveal
    assert SECRET_VALUE not in response.text
    assert response.headers.get("cache-control") != "no-store"
    assert "pragma" not in response.headers


@pytest.mark.usefixtures("vault_read")
async def test_a_reveal_call_cannot_run_in_the_background(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch)
    async with get_sessionmaker()() as session:
        before = await session.scalar(select(func.count()).select_from(OperationRun))
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "call_operation",
                "arguments": {
                    "connector_id": CONNECTOR_ID,
                    "op_id": PLAIN_OP,
                    "params": {"reveal_secret": True},
                    "async": True,
                },
            },
        },
    )

    body = response.json()
    assert body["error"]["code"] == -32602, body
    assert body["error"]["data"]["reason"] == "reveal_secret_with_async"
    assert body["error"]["message"] == REVEAL_NOT_IN_BACKGROUND
    assert REVEAL_RULE_TEXT in body["error"]["message"]
    assert SECRET_VALUE not in response.text
    async with get_sessionmaker()() as session:
        after = await session.scalar(select(func.count()).select_from(OperationRun))
    assert after == before
