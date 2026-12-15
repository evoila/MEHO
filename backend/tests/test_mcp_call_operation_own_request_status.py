# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An MCP caller reads the state of its own approval request (#6795).

``call_operation(connector_id, op_id, approval_request_id)`` answers with the
state of the caller's own request and runs nothing, behind the
``MCP_OWN_REQUEST_STATUS`` switch (off by default). These tests check:

* with the switch off, the input is not in the tool and a call with it is
  refused as bad input;
* each state gives its answer;
* another person, another tenant and an unknown id get the same answer;
* a wrong connector or operation, and extra inputs, are refused and nothing
  is read;
* under a hosted agent's connector list, a request outside the list is
  refused before any other check, and the answer names nothing outside it;
* a read writes one ``approval.result`` audit row and changes no request;
* a stored result stays inside the response size limit with the added fields;
* a request stored with ``reveal_secret`` is refused with the fixed sentence
  and the console address, and gets no state: one that is approved, one
  that still waits, and one that already ran on the value page;
* each refusal writes one audit row with its reason and no ``approval.result``
  row, and a stored result in the wrong shape gives a structured answer;
* the waiting answer has the ``audit_id`` and the note of the first answer.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Iterable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import structlog
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.connectors.schemas import (
    FetchMore,
    FetchMoreDrillIn,
    FetchMoreNativePagination,
    OperationResult,
    ResultHandle,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditLog
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.tools._call_operation_status import read_own_request_over_mcp
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._audit import agent_session_id_var
from meho_backplane.operations._target_connector_limit import connector_limit
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import create_pending_request
from meho_backplane.operations.composite import composite_dispatch_var, enforce_subop_policy
from meho_backplane.operations.delivery_budget import measure_delivered_wire_bytes
from meho_backplane.operations.deny_reasons import CONNECTOR_NOT_ALLOWED
from meho_backplane.operations.reveal_console_only import reveal_refusal_text
from meho_backplane.settings import get_settings
from meho_backplane.untrusted_text import with_data_notice
from tests._reveal_fetch_helpers import (
    CONNECTOR_ID as REVEAL_CONNECTOR,
)
from tests._reveal_fetch_helpers import (
    READ_OP as REVEAL_OP,
)
from tests._reveal_fetch_helpers import (
    SECRET_VALUE,
    approved_reveal,
    fetch_on_value_page,
    parked_reveal,
    register_vault_read,
)
from tests.mcp_test_fixtures import (
    build_operator,
    isolated_registry,  # noqa: F401 -- pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 -- pytest-discovered autouse fixture
)

_CONNECTOR = "demo-1.x"
_OP = "demo.vm.delete"
_REQUESTER = build_operator(TenantRole.OPERATOR, scopes=frozenset())
_NOT_FOUND = "approval_request_not_found"


class _Caller:
    operator: Operator = _REQUESTER


def _switch(monkeypatch: pytest.MonkeyPatch, *, status: bool) -> None:
    monkeypatch.setenv("MCP_OWN_REQUEST_STATUS", "true" if status else "false")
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


async def _park(
    owner: Operator = _REQUESTER, *, connector_id: str = _CONNECTOR, op_id: str = _OP
) -> uuid.UUID:
    params = {"vm": "vm-1"}
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=owner,
            connector_id=connector_id,
            op_id=op_id,
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
        await session.commit()
        return request.id


async def _set(request_id: uuid.UUID, **fields: Any) -> None:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        for name, value in fields.items():
            setattr(row, name, value)
        await session.commit()


async def _count(model: Any, *where: Any) -> int:
    async with get_sessionmaker()() as session:
        return int(await session.scalar(select(func.count()).select_from(model).where(*where)) or 0)


def _result_rows() -> Any:
    return _count(AuditLog, AuditLog.path == "approval.result")


def _call(client: TestClient, request_id: uuid.UUID | str, **overrides: Any) -> Any:
    arguments = {
        "connector_id": _CONNECTOR,
        "op_id": _OP,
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


def _answer(response: Any) -> dict[str, Any]:
    assert response.status_code == 200, response.text
    structured: dict[str, Any] = response.json()["result"]["structuredContent"]
    return structured


def _listed_call_operation(client: TestClient) -> dict[str, Any]:
    response = post_mcp(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = {tool["name"]: tool for tool in response.json()["result"]["tools"]}
    return tools["call_operation"]


async def test_switch_off_lists_nothing_and_refuses_the_input(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=False)
    assert "approval_request_id" not in str(_listed_call_operation(client))
    request_id = await _park()
    before = await _result_rows()

    response = _call(client, request_id)

    assert response.json()["error"]["code"] == -32602, response.text
    assert await _result_rows() == before


async def test_switch_on_lists_the_input_and_its_text(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    listed = _listed_call_operation(client)
    assert "approval_request_id" in listed["inputSchema"]["properties"]
    assert "see the state of that request" in listed["description"]


async def test_a_waiting_request_gets_the_awaiting_answer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    requests_before = await _count(ApprovalRequest)

    answer = _answer(_call(client, request_id))

    assert answer["status"] == "awaiting_approval"
    assert answer["extras"]["error_code"] == "awaiting_approval"
    assert answer["extras"]["approval_request_id"] == str(request_id)
    assert await _count(ApprovalRequest) == requests_before


@pytest.mark.parametrize(
    ("fields", "state"),
    [
        ({}, "not_started"),
        ({"resumed_at": datetime.now(UTC)}, "started"),
    ],
    ids=["not-started", "started"],
)
async def test_an_approved_request_that_has_not_finished_says_it_runs(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, fields: dict[str, Any], state: str
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    await _set(request_id, status=ApprovalRequestStatus.APPROVED.value, **fields)

    answer = _answer(_call(client, request_id))

    assert answer["status"] == "pending"
    assert answer["extras"]["result_state"] == state
    assert answer["extras"]["approval_status"] == "approved"
    assert "running" in answer["extras"]["next_step"]


@pytest.mark.parametrize(
    ("envelope", "state"),
    [
        (
            OperationResult(
                status="ok", op_id=_OP, result={"deleted": True}, duration_ms=1.0
            ).model_dump(mode="json"),
            "executed",
        ),
        (
            OperationResult(
                status="error", op_id=_OP, error="vendor said no", duration_ms=1.0
            ).model_dump(mode="json"),
            "failed",
        ),
        (
            OperationResult(
                status="error",
                op_id=_OP,
                error="the connection broke",
                duration_ms=1.0,
                extras={"execution_outcome": "uncertain", "retry": False},
            ).model_dump(mode="json"),
            "uncertain",
        ),
    ],
    ids=["executed", "failed", "uncertain"],
)
async def test_an_approved_request_that_ran_gives_the_stored_result(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, envelope: dict[str, Any], state: str
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    await _set(
        request_id,
        status=ApprovalRequestStatus.APPROVED.value,
        resumed_at=datetime.now(UTC),
        resume_result=envelope,
    )

    answer = _answer(_call(client, request_id))

    assert answer["status"] == envelope["status"]
    assert answer.get("result") == envelope.get("result")
    assert answer["extras"]["result_state"] == state
    assert answer["extras"]["approval_request_id"] == str(request_id)
    if state == "uncertain":
        assert answer["extras"]["retry"] is False


async def test_an_unknown_status_text_in_a_valid_stored_result_is_passed_on_as_stored(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    await _set(
        request_id,
        status=ApprovalRequestStatus.APPROVED.value,
        resumed_at=datetime.now(UTC),
        resume_result={"status": "weird", "op_id": _OP, "duration_ms": 1.0},
    )
    status_before = await _status_row_ids()

    answer = _answer(_call(client, request_id))

    assert answer["status"] == "weird"
    assert answer["extras"]["approval_status"] == "approved"
    assert answer["extras"]["result_state"] == "failed"
    assert await _status_row_ids() == status_before


def _readable_handle() -> ResultHandle:
    return ResultHandle(
        handle_id=uuid.uuid4(),
        summary_md="500 rows",
        schema_={"type": "array"},
        total_rows=500,
        ttl_seconds=3600,
        fetch_more=FetchMore(
            drill_in=FetchMoreDrillIn(
                available=True,
                rationale="Call result_query with the handle id.",
                mcp_tool="result_query",
            ),
            native_pagination=FetchMoreNativePagination(available=False, rationale="none"),
        ),
    )


@pytest.mark.parametrize(
    ("over", "handle", "delivery"),
    [
        (0, None, None),
        (1, None, "unavailable"),
        (1, _readable_handle(), "partial"),
    ],
    ids=["at-limit", "over-limit", "over-limit-with-handle"],
)
async def test_a_stored_result_stays_inside_the_response_size_limit(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    over: int,
    handle: ResultHandle | None,
    delivery: str | None,
) -> None:
    """The stored result fits alone. The fields the read adds decide if it still fits."""
    _switch(monkeypatch, status=True)
    request_id = await _park()
    audit_id = uuid.uuid4()
    stored = OperationResult(
        status="ok",
        op_id=_OP,
        result={"blob": "x" * 4000},
        duration_ms=12.5,
        audit_id=audit_id,
        handle=handle,
    ).model_dump(mode="json")
    added = {
        "approval_request_id": str(request_id),
        "approval_status": "approved",
        "result_state": "executed",
    }
    full_answer = with_data_notice({**stored, "extras": added})
    # The limit is the size of the full answer, or one byte less.
    limit = measure_delivered_wire_bytes(full_answer) - over
    assert measure_delivered_wire_bytes(stored) <= limit
    monkeypatch.setenv("RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", str(limit))
    get_settings.cache_clear()
    await _set(
        request_id,
        status=ApprovalRequestStatus.APPROVED.value,
        resumed_at=datetime.now(UTC),
        resume_result=stored,
    )
    rows_before = await _result_rows()

    answer = _answer(_call(client, request_id))

    assert measure_delivered_wire_bytes(answer) <= limit
    assert answer["status"] == "ok"
    assert answer["audit_id"] == str(audit_id)
    assert answer["delivery"] == delivery
    assert answer["data_notice"] == full_answer["data_notice"]
    if delivery is None:
        assert answer["result"] == stored["result"]
        assert answer["extras"] == added
    else:
        assert answer["result"] is None
        assert answer["extras"]["retry"] is False
        assert answer["extras"]["delivery_max_bytes"] == limit
        assert answer["handle"] == stored["handle"]
    assert await _result_rows() == rows_before + 1


@pytest.mark.parametrize("state", ["rejected", "expired", "withdrawn"])
async def test_a_request_that_did_not_run_is_denied_and_says_to_ask_again(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    await _set(request_id, status=state)

    answer = _answer(_call(client, request_id))

    assert answer["status"] == "denied"
    assert answer["extras"]["error_code"] == f"approval_request_{state}"
    assert "Ask again" in answer["error"]


@pytest.mark.parametrize(
    "overrides",
    [{}, {"connector_id": "other-1.x"}, {"op_id": "demo.vm.list"}],
    ids=["right-operation", "wrong-connector", "wrong-operation"],
)
async def test_another_person_another_tenant_and_unknown_id_get_the_same_answer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str]
) -> None:
    """The owner and tenant check runs first, so a wrong operation names nothing."""
    _switch(monkeypatch, status=True)
    request_id = await _park()
    other_tenant = uuid.UUID("00000000-0000-0000-0000-000000006795")
    unknown = uuid.UUID("00000000-0000-0000-0000-000000006796")
    cases = [
        (_REQUESTER.model_copy(update={"sub": "someone-else"}), request_id),
        (_REQUESTER.model_copy(update={"tenant_id": other_tenant}), request_id),
        (_REQUESTER, unknown),
    ]
    before = await _result_rows()
    answers = []
    for caller, asked in cases:
        _Caller.operator = caller
        answer = _answer(_call(client, asked, **overrides))
        assert answer["status"] == "denied"
        assert answer["extras"]["error_code"] == _NOT_FOUND
        answer["extras"] = {k: v for k, v in answer["extras"].items() if k != "approval_request_id"}
        answers.append(answer)
    assert answers[0] == answers[1] == answers[2]
    assert await _result_rows() == before


@pytest.mark.parametrize(
    "overrides",
    [{"connector_id": "other-1.x"}, {"op_id": "demo.vm.list"}],
    ids=["connector", "operation"],
)
async def test_a_wrong_connector_or_operation_is_refused_and_nothing_is_read(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str]
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    before = await _result_rows()

    answer = _answer(_call(client, request_id, **overrides))

    assert answer["status"] == "denied"
    assert answer["extras"]["error_code"] == "request_wrong_operation"
    assert await _result_rows() == before


_IN_LIST = "other-1.x"


def _arguments(request_id: uuid.UUID, **overrides: str) -> dict[str, Any]:
    return {
        "connector_id": _CONNECTOR,
        "op_id": _OP,
        "approval_request_id": str(request_id),
        **overrides,
    }


@pytest.mark.parametrize(
    ("allowed", "overrides"),
    [
        (frozenset({_IN_LIST}), {}),
        (frozenset(), {}),
        (frozenset({_IN_LIST}), {"connector_id": _IN_LIST}),
        (frozenset({_IN_LIST}), {"op_id": "demo.vm.list"}),
    ],
    ids=["right-operation", "empty-list", "wrong-connector", "wrong-operation"],
)
@pytest.mark.usefixtures("client")
async def test_a_request_outside_the_connector_list_is_refused_and_names_nothing(
    monkeypatch: pytest.MonkeyPatch, allowed: frozenset[str], overrides: dict[str, str]
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    before = await _result_rows()

    with connector_limit(allowed):
        answer = await read_own_request_over_mcp(_REQUESTER, _arguments(request_id, **overrides))

    assert answer["status"] == "denied"
    assert answer["extras"]["error_code"] == CONNECTOR_NOT_ALLOWED
    # Only the op_id field may hold what the caller sent.
    text = json.dumps({k: v for k, v in answer.items() if k != "op_id"})
    assert _CONNECTOR not in text
    assert _OP not in text
    assert await _result_rows() == before


@pytest.mark.usefixtures("client")
async def test_a_request_inside_the_connector_list_reads_its_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    before = await _result_rows()

    with connector_limit(frozenset({_CONNECTOR, _IN_LIST})):
        answer = await read_own_request_over_mcp(_REQUESTER, _arguments(request_id))

    assert answer["status"] == "awaiting_approval"
    assert answer["extras"]["approval_request_id"] == str(request_id)
    assert await _result_rows() == before + 1


@pytest.mark.parametrize(
    "extra",
    [{"params": {"vm": "vm-2"}}, {"target": "some-target"}, {"async": True}],
    ids=["params", "target", "async"],
)
async def test_extra_inputs_are_refused_as_bad_input(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, extra: dict[str, Any]
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    before = await _result_rows()

    body = _call(client, request_id, **extra).json()

    assert body["error"]["code"] == -32602, body
    assert body["error"]["data"]["reason"] == "own_request_status_extra_inputs"
    assert await _result_rows() == before


async def test_a_bad_request_id_is_refused_as_bad_input(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    assert _call(client, "not-a-uuid").json()["error"]["code"] == -32602


async def test_a_read_writes_one_audit_row_and_changes_nothing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    rows_before = await _result_rows()
    requests_before = await _count(ApprovalRequest)

    _answer(_call(client, request_id))

    assert await _result_rows() == rows_before + 1
    assert await _count(ApprovalRequest) == requests_before
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    assert row.status == ApprovalRequestStatus.PENDING.value
    assert row.resumed_at is None
    assert row.resume_result is None


@pytest.fixture
async def vault_read(client: TestClient) -> AsyncIterator[None]:
    clear_registry()
    reset_dispatcher_caches()
    await register_vault_read()
    yield
    clear_registry()
    reset_dispatcher_caches()


@pytest.mark.usefixtures("vault_read")
async def test_an_approved_secret_reveal_is_refused_and_gets_no_state(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The call is refused (``reveal_console_only``), not answered with the request state."""
    _switch(monkeypatch, status=True)
    request_id = await approved_reveal(_REQUESTER)
    before = await _result_rows()

    response = _call(client, request_id, connector_id=REVEAL_CONNECTOR, op_id=REVEAL_OP)

    answer = _answer(response)
    assert answer["status"] == "denied"
    assert answer["extras"]["error_code"] == "reveal_console_only"
    assert reveal_refusal_text() in answer["error"]
    assert "result_state" not in answer["extras"]
    assert "next_step" not in answer["extras"]
    assert SECRET_VALUE not in response.text
    assert response.headers.get("cache-control") != "no-store"
    # One refusal row, and no row of a read of the stored result.
    assert len(await _refusal_rows("reveal_console_only")) == 1
    assert await _result_rows() == before


def _is_the_refusal_with_no_state(response: Any, request_id: uuid.UUID) -> None:
    answer = _answer(response)
    assert answer["status"] == "denied", answer
    assert answer["error"] == f"reveal_console_only: {reveal_refusal_text()}"
    assert answer["extras"] == {
        "error_code": "reveal_console_only",
        "approval_request_id": str(request_id),
    }
    assert answer.get("result") is None
    assert SECRET_VALUE not in response.text
    assert response.headers.get("cache-control") != "no-store"


@pytest.mark.usefixtures("vault_read")
async def test_a_secret_reveal_that_ran_on_the_value_page_is_refused_and_gets_no_state(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await approved_reveal(_REQUESTER)
    shown = await fetch_on_value_page(_REQUESTER, request_id)
    assert shown.status == "ok", shown.error
    before = await _result_rows()

    response = _call(client, request_id, connector_id=REVEAL_CONNECTOR, op_id=REVEAL_OP)

    _is_the_refusal_with_no_state(response, request_id)
    assert "executed" not in response.text
    assert "secret_value_withheld" not in response.text
    assert await _result_rows() == before


@pytest.mark.usefixtures("vault_read")
async def test_a_secret_reveal_that_still_waits_is_refused_and_gets_no_state(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await parked_reveal(_REQUESTER)

    response = _call(client, request_id, connector_id=REVEAL_CONNECTOR, op_id=REVEAL_OP)

    _is_the_refusal_with_no_state(response, request_id)
    assert "awaiting_approval" not in response.text


async def _status_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = await session.scalars(select(AuditLog).where(AuditLog.path == "approval.status"))
        return list(rows)


async def _refusal_rows(outcome: str) -> list[AuditLog]:
    return [row for row in await _status_rows() if row.payload.get("outcome") == outcome]


async def _audit_row_ids() -> set[uuid.UUID]:
    async with get_sessionmaker()() as session:
        return set(await session.scalars(select(AuditLog.id)))


async def _status_row_ids() -> set[uuid.UUID]:
    return {row.id for row in await _status_rows()}


async def _the_one_new_status_row(before: set[uuid.UUID], outcome: str) -> AuditLog:
    """The one ``approval.status`` row the call added, whatever its outcome, checked."""
    added = [row for row in await _status_rows() if row.id not in before]
    assert len(added) == 1, [row.payload.get("outcome") for row in added]
    (row,) = added
    assert row.payload["outcome"] == outcome
    return row


async def test_an_unknown_id_writes_one_audit_row_of_the_caller_linked_to_no_request(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    unknown = uuid.UUID("00000000-0000-0000-0000-000000006817")
    before = await _count(AuditLog)
    status_before = await _status_row_ids()
    results_before = await _result_rows()

    answer = _answer(_call(client, unknown))

    assert answer["extras"]["error_code"] == _NOT_FOUND
    row = await _the_one_new_status_row(status_before, _NOT_FOUND)
    assert row.operator_sub == _REQUESTER.sub
    assert row.tenant_id == _REQUESTER.tenant_id
    assert row.status_code == 404
    assert "approval_request_id" not in row.payload
    assert await _result_rows() == results_before
    # One row of this refusal, and the general MCP call row.
    assert await _count(AuditLog) <= before + 2


async def test_a_request_of_someone_else_gets_no_row_in_its_own_history(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    request_row_id = uuid.uuid4()
    await _set(request_id, request_audit_id=request_row_id)
    _Caller.operator = _REQUESTER.model_copy(update={"sub": "someone-else"})
    status_before = await _status_row_ids()
    all_before = await _audit_row_ids()

    _answer(_call(client, request_id))

    row = await _the_one_new_status_row(status_before, _NOT_FOUND)
    assert row.operator_sub == "someone-else"
    assert row.parent_audit_id is None
    async with get_sessionmaker()() as session:
        written = (await session.scalars(select(AuditLog))).all()
    assert [
        r.id for r in written if r.id not in all_before and r.parent_audit_id == request_row_id
    ] == []
    assert [key for key, value in row.payload.items() if value == str(request_id)] == [
        "asked_request_id"
    ]
    assert "approval_request_id" not in row.payload
    assert await _result_rows() == 0


async def test_a_caller_of_another_tenant_gets_one_not_found_row_in_its_own_tenant(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    await _set(request_id, request_audit_id=uuid.uuid4())
    other_tenant = uuid.UUID("00000000-0000-0000-0000-000000006892")
    caller = _REQUESTER.model_copy(update={"tenant_id": other_tenant, "sub": "caller-elsewhere"})
    _Caller.operator = caller
    status_before = await _status_row_ids()
    all_before = await _audit_row_ids()

    answer = _answer(_call(client, request_id))

    assert answer["extras"]["error_code"] == _NOT_FOUND
    row = await _the_one_new_status_row(status_before, _NOT_FOUND)
    assert row.tenant_id == other_tenant
    assert row.operator_sub == "caller-elsewhere"
    assert row.parent_audit_id is None
    async with get_sessionmaker()() as session:
        written = (await session.scalars(select(AuditLog))).all()
    assert [
        (r.path, r.tenant_id)
        for r in written
        if r.id not in all_before and r.tenant_id == _REQUESTER.tenant_id
    ] == []


@pytest.mark.parametrize(
    ("overrides", "outcome"),
    [
        ({"connector_id": "other-1.x"}, "request_wrong_operation"),
        ({"op_id": "demo.vm.list"}, "request_wrong_operation"),
    ],
    ids=["wrong-connector", "wrong-operation"],
)
async def test_a_wrong_operation_writes_one_audit_row_on_the_request(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str], outcome: str
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    status_before = await _status_row_ids()
    results_before = await _result_rows()

    answer = _answer(_call(client, request_id, **overrides))

    assert answer["extras"]["error_code"] == outcome
    row = await _the_one_new_status_row(status_before, outcome)
    assert row.payload["approval_request_id"] == str(request_id)
    assert row.status_code == 409
    assert await _result_rows() == results_before


@pytest.mark.usefixtures("client")
async def test_a_request_outside_the_connector_list_writes_one_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    status_before = await _status_row_ids()
    results_before = await _result_rows()

    with connector_limit(frozenset({_IN_LIST})):
        answer = await read_own_request_over_mcp(_REQUESTER, _arguments(request_id))

    assert answer["extras"]["error_code"] == CONNECTOR_NOT_ALLOWED
    row = await _the_one_new_status_row(status_before, CONNECTOR_NOT_ALLOWED)
    assert row.payload["approval_request_id"] == str(request_id)
    assert row.status_code == 409
    assert await _result_rows() == results_before


@pytest.mark.usefixtures("client")
async def test_a_refusal_row_names_the_session_of_the_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The request was made in one session and is read from another."""
    _switch(monkeypatch, status=True)
    first_session = uuid.uuid4()
    read_session = uuid.uuid4()
    token = agent_session_id_var.set(first_session)
    try:
        request_id = await _park()
    finally:
        agent_session_id_var.reset(token)
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
    assert request is not None
    assert request.agent_session_id == first_session
    status_before = await _status_row_ids()

    token = agent_session_id_var.set(read_session)
    try:
        answer = await read_own_request_over_mcp(
            _REQUESTER, _arguments(request_id, op_id="demo.vm.list")
        )
    finally:
        agent_session_id_var.reset(token)

    assert answer["extras"]["error_code"] == "request_wrong_operation"
    row = await _the_one_new_status_row(status_before, "request_wrong_operation")
    assert row.agent_session_id == read_session
    assert row.parent_audit_id == request.request_audit_id


class _OtherConnector:
    """Made-up connector class that the stored target picks."""

    impl_id = "stray"
    version = "9"
    product = "stray"


@pytest.mark.usefixtures("client")
async def test_a_target_that_picks_a_connector_outside_the_list_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The request's connector is in the list, but its stored target picks another."""
    _switch(monkeypatch, status=True)
    request_id = await _park()
    await _set(request_id, target_id=uuid.uuid4())

    async def _target(*_args: Any, **_kwargs: Any) -> object:
        return object()

    async def _picked(*_args: Any, **_kwargs: Any) -> type[_OtherConnector]:
        return _OtherConnector

    monkeypatch.setattr("meho_backplane.targets.resolver.resolve_target_by_id", _target)
    monkeypatch.setattr(
        "meho_backplane.operations._target_connector_limit._picked_connector_class", _picked
    )

    with connector_limit(frozenset({_CONNECTOR})):
        answer = await read_own_request_over_mcp(_REQUESTER, _arguments(request_id))

    assert answer["extras"]["error_code"] == CONNECTOR_NOT_ALLOWED
    assert len(await _refusal_rows(CONNECTOR_NOT_ALLOWED)) == 1
    assert "stray" not in json.dumps(answer)


async def test_a_request_of_a_step_is_read_with_the_op_id_of_the_step(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step of a multi-step operation that waits stores its own op_id, not the operation's."""
    _switch(monkeypatch, status=True)
    parent_op, step_op = "demo.vm.bulk_delete", "demo.vm.delete_step"
    token = composite_dispatch_var.set((parent_op, {"vms": ["vm-1"]}))
    try:
        waiting = await enforce_subop_policy(
            operator=_REQUESTER,
            connector_id=_CONNECTOR,
            op_id=step_op,
            safety_level="dangerous",
            requires_approval=True,
            target=None,
            params={"vm": "vm-1"},
        )
    finally:
        composite_dispatch_var.reset(token)
    assert waiting is not None
    assert waiting.status == "awaiting_approval"
    request_id = uuid.UUID(waiting.extras["approval_request_id"])
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
    assert request is not None
    assert request.resume_parent is not None
    assert request.resume_parent["op_id"] == parent_op

    refused = _answer(_call(client, request_id, op_id=parent_op))
    read = _answer(_call(client, request_id, op_id=step_op))

    assert refused["extras"]["error_code"] == "request_wrong_operation"
    assert step_op in refused["error"]
    assert read["status"] == "awaiting_approval"
    assert read["extras"]["approval_request_id"] == str(request_id)


@pytest.mark.parametrize(
    "stored",
    [
        {"result": {"a": 1}},
        {"status": "ok"},
        {"op_id": _OP},
        ["not", "an", "envelope"],
        {"status": "ok", "op_id": _OP, "duration_ms": 1.0, "extras": ["not", "a", "map"]},
    ],
    ids=["no-status-no-op", "no-op", "no-status", "not-an-object", "extras-a-list"],
)
async def test_a_stored_result_in_the_wrong_shape_gives_a_structured_answer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, stored: Any
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    await _set(
        request_id,
        status=ApprovalRequestStatus.APPROVED.value,
        resumed_at=datetime.now(UTC),
        resume_result=stored,
    )
    status_before = await _status_row_ids()

    response = _call(client, request_id)

    answer = _answer(response)
    assert answer["status"] == "error"
    assert answer["extras"]["error_code"] == "approval_result_unreadable"
    assert answer["extras"]["approval_request_id"] == str(request_id)
    assert answer["extras"]["approval_status"] == "approved"
    assert answer["extras"]["result_state"] == "uncertain"
    assert answer["extras"]["retry"] is False
    assert "may have run" in answer["error"]
    assert "Do not send this call again" in answer["error"]
    assert "console" in answer["error"]
    row = await _the_one_new_status_row(status_before, "approval_result_unreadable")
    assert row.payload["approval_request_id"] == str(request_id)


async def test_a_waiting_answer_has_the_audit_id_of_the_first_call(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    audit_id = uuid.uuid4()
    await _set(request_id, request_audit_id=audit_id)

    answer = _answer(_call(client, request_id))

    assert answer["audit_id"] == str(audit_id)


async def test_a_waiting_change_of_rights_with_one_admin_has_the_note(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A member add in MEHO's own login realm, asked by the only admin of the tenant."""
    from meho_backplane.operations import grant_approval

    _switch(monkeypatch, status=True)
    member_add = "keycloak.group.member.add"
    monkeypatch.setitem(
        grant_approval._GRANT_OPS,
        member_add,
        grant_approval._GrantOp(("user_id",), ("group_id",)),
    )
    request_id = await _park(connector_id="keycloak-admin-26.x", op_id=member_add)
    await _set(
        request_id,
        rights_change=True,
        proposed_effect={"op_id": member_add, "preview": {"grant": {"login_realm": True}}},
    )

    async def _only_one(
        tenant_id: uuid.UUID,
        requester_sub: str,
        *,
        login_realm: bool,
        asker_never_approves: bool = False,
        also_refused: Iterable[str] = (),
    ) -> str | None:
        return "You are the only admin." if login_realm else None

    monkeypatch.setattr("meho_backplane.operations.approval_queue.only_admin_note", _only_one)

    answer = _answer(
        _call(client, request_id, connector_id="keycloak-admin-26.x", op_id=member_add)
    )

    assert answer["extras"]["approval_note"] == "You are the only admin."
    assert "You are the only admin." in answer["error"]


async def _request_columns(request_id: uuid.UUID) -> dict[str, Any]:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return {
            column.name: getattr(row, column.name) for column in ApprovalRequest.__table__.columns
        }


async def _fail_the_write(*_args: Any, **_kwargs: Any) -> None:
    raise RuntimeError("audit write failed")


_STORED_OK = OperationResult(
    status="ok", op_id=_OP, result={"stored-marker": "kept"}, duration_ms=1.0
).model_dump(mode="json")


@pytest.mark.parametrize(
    ("target", "caller_sub", "overrides", "stored"),
    [
        (
            "meho_backplane.mcp.tools._call_operation_status.write_mcp_audit_row",
            "someone-else",
            {},
            None,
        ),
        (
            "meho_backplane.mcp.tools._call_operation_status._write_audit_row",
            None,
            {"op_id": "demo.vm.list"},
            None,
        ),
        (
            "meho_backplane.mcp.tools._call_operation_status._write_audit_row",
            None,
            {},
            {"result": {"stored-marker": "kept"}},
        ),
        (
            "meho_backplane.operations.approval_queue._write_audit_row",
            None,
            {},
            _STORED_OK,
        ),
    ],
    ids=["not-found-row", "refusal-row", "unreadable-result-row", "result-row"],
)
async def test_a_failed_audit_write_ends_the_call_with_an_internal_error_and_sends_nothing(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    caller_sub: str | None,
    overrides: dict[str, str],
    stored: Any,
) -> None:
    _switch(monkeypatch, status=True)
    request_id = await _park()
    if stored is not None:
        await _set(
            request_id,
            status=ApprovalRequestStatus.APPROVED.value,
            resumed_at=datetime.now(UTC),
            resume_result=stored,
        )
    if caller_sub is not None:
        _Caller.operator = _REQUESTER.model_copy(update={"sub": caller_sub})
    columns_before = await _request_columns(request_id)
    monkeypatch.setattr(target, _fail_the_write)

    response = _call(client, request_id, **overrides)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["error"]["code"] == -32603, body
    assert "result" not in body
    assert "demo.vm.delete" not in response.text
    for text in ("awaiting_approval", "pending", "approved", "stored-marker", "executed"):
        assert text not in response.text
    assert await _request_columns(request_id) == columns_before
