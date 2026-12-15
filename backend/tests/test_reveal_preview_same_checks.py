# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The preview of a ``reveal_secret`` call and the call give one answer, check by check.

A call runs a row of checks before its policy gate: a blocked login, a pod
that stops, the op and the target, the params, the audit row, the per-minute
limit, the limit on calls at the same time, and the refusal of a reveal that
does not come from a console value page. The preview of such a call runs the
same checks in the same order. The per-minute limit counts it as one request,
as it counts the call. It takes no slot: it only reads the count of calls at
the same time.

One generated test proves it. Each case puts MEHO into a state, or sends an
input, where the call stops at one of these checks. The test sends the
preview and the call with the same input, through REST and through MCP, for
a person's token, an agent and a service login. It fails when the two give
another status or another code. No check is replaced: the states are real
(a real block, the real stop signal, real counters in an in-memory Valkey).
Over MCP it also checks each preview against the output schema that
``tools/list`` sends for the preview tool.

A preview from the Operations page of the web console is not refused for the
reveal. When an earlier check stops it, it still says the level and the wait
of the call.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from typing import Any, Final

import jsonschema
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from meho_backplane import op_classes
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import block_principal, reset_block_cache
from meho_backplane.connectors.vault.ops_kv_read_hidden import READ_HIDDEN_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, Tenant
from meho_backplane.operations import (
    dispatch_limits,
    register_typed_operation,
    reset_dispatcher_caches,
    shutdown_drain,
)
from meho_backplane.operations.audit_row_precheck import INDEX_TEXT_MAX_BYTES
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.settings import get_settings
from tests._reveal_fetch_helpers import (
    CONNECTOR_ID,
    PLAIN_OP,
    READ_OP,
    SECRET_VALUE,
    _embedding_service,
    _plain_handler,
)
from tests._runner_enroll_fakes import FakeValkey
from tests.mcp_test_fixtures import post_mcp
from tests.test_reveal_preview_same_refusal import (
    _DOORS,
    _KINDS,
    _PERSON,
    _REQUEST_KEYS,
    _as,
    _Caller,
    _send,
    client,
    isolated_registry,
    reads,
    required_settings_env,
)

__all__ = ["client", "isolated_registry", "reads", "required_settings_env"]

#: An operation with eleven number params. Eleven wrong values are eleven errors.
_WIDE_OP: Final[str] = "vault.app.wide"
_ELEVEN_WRONG: Final[dict[str, Any]] = {f"n{index:02d}": "not a number" for index in range(11)}
#: The lowest size limit of a call's answer that MEHO starts with.
_SMALLEST_ANSWER_LIMIT: Final[int] = 2048
_LONG_OP: Final[str] = "vault." + "x" * _SMALLEST_ANSWER_LIMIT
_PER_MINUTE: Final[int] = 5

#: Each case: the op, its params beside the flag, and the answer both must
#: give: the status of the preview and the code in ``extras.error_code``.
_CASES: Final[dict[str, tuple[str, dict[str, Any], tuple[str, str]]]] = {
    "reveal-refused": (PLAIN_OP, {}, ("error", "denied")),
    "blocked-login": (PLAIN_OP, {}, ("error", "principal_blocked")),
    "pod-stops": (PLAIN_OP, {}, ("error", "meho_shutting_down")),
    "answer-cannot-be-delivered": (_LONG_OP, {}, ("error", "receipt_too_large")),
    "eleven-wrong-params": (_WIDE_OP, _ELEVEN_WRONG, ("error", "invalid_params")),
    "op-forbids-the-flag": (READ_HIDDEN_OP_ID, {"path": "app/db"}, ("error", "invalid_params")),
    "audit-row-cannot-be-stored": (PLAIN_OP, {}, ("error", "audit_row_invalid")),
    "over-the-per-minute-limit": (PLAIN_OP, {}, ("rate_limited", "rate_limited")),
    "over-the-limit-with-wrong-params": (READ_OP, {}, ("error", "invalid_params")),
    "all-slots-taken": (PLAIN_OP, {}, ("rate_limited", "rate_limited")),
}


class _Valkey(FakeValkey):
    """The in-memory Valkey, with the one more command the slot counter uses."""

    async def decr(self, name: str) -> int:
        return self.add(name, -1)


@pytest.fixture
def valkey(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Valkey]:
    """The store of the two limits. The limits themselves are the real ones."""
    store = _Valkey()
    monkeypatch.setattr(dispatch_limits, "get_broadcast_client", lambda: store)
    yield store
    shutdown_drain.reset_drain_state()
    reset_block_cache()
    get_settings.cache_clear()


async def _register(op_id: str, properties: dict[str, Any]) -> None:
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=op_id,
        handler=_plain_handler,
        summary="Read the app config.",
        description="Read the app config.",
        parameter_schema={
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        },
        when_to_use=None,
        embedding_service=_embedding_service(),
    )


def _set_limits(monkeypatch: pytest.MonkeyPatch, **env: int) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, str(value))
    get_settings.cache_clear()


async def _block(operator: Operator) -> None:
    """Block the login of *operator* in its tenant, as a tenant admin does."""
    admin = operator.model_copy(
        update={
            "sub": "admin-person",
            "tenant_role": TenantRole.TENANT_ADMIN,
            "principal_kind": PrincipalKind.USER,
        }
    )
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=operator.tenant_id, slug="block-test", name="Block Test"))
    await block_principal(admin, operator.sub, "left the team")
    reset_block_cache()


def _use_up_the_minute(store: _Valkey, operator: Operator) -> None:
    """Fill the per-minute counter of *operator*, in this minute and the next one."""
    minute = int(time.time()) // dispatch_limits.DISPATCH_RATE_LIMIT_WINDOW_SECONDS
    for bucket in (minute, minute + 1):
        key = dispatch_limits._rate_window_key(operator.tenant_id, operator.sub, bucket)
        store.store[key] = _PER_MINUTE


async def _prepare(
    case: str, operator: Operator, store: _Valkey, monkeypatch: pytest.MonkeyPatch
) -> Operator:
    """Put MEHO into the state of *case*; return the caller of the case."""
    await _register(_WIDE_OP, {name: {"type": "integer"} for name in _ELEVEN_WRONG})
    await _register(READ_HIDDEN_OP_ID, {"path": {"type": "string"}})
    if case == "blocked-login":
        await _block(operator)
    elif case == "pod-stops":
        shutdown_drain.begin_drain()
    elif case == "answer-cannot-be-delivered":
        _set_limits(monkeypatch, RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES=_SMALLEST_ANSWER_LIMIT)
    elif case == "audit-row-cannot-be-stored":
        operator = operator.model_copy(update={"sub": "t" * (INDEX_TEXT_MAX_BYTES + 1)})
    elif case.startswith("over-the"):
        _set_limits(monkeypatch, DISPATCH_RATE_LIMIT_PER_MINUTE=_PER_MINUTE)
        _use_up_the_minute(store, operator)
    elif case == "all-slots-taken":
        _set_limits(monkeypatch, DISPATCH_MAX_CONCURRENT_OPS=1)
        retry, key = await dispatch_limits.acquire_dispatch_slot(
            operator.tenant_id, operator.sub, 1, 60
        )
        assert (retry, store.store[str(key)]) == (None, 1)
    return operator


def _answer(envelope: dict[str, Any]) -> tuple[str, str | None, str | None]:
    """The status, the error code and the reason code of a preview or a call.

    A preview has no status ``denied``: it reads ``error`` there, and the
    code says what refused the call.
    """
    extras = envelope.get("extras") or {}
    status = "error" if envelope["status"] == "denied" else envelope["status"]
    return status, extras.get("error_code"), extras.get("reason_code")


def _steady(envelope: dict[str, Any]) -> dict[str, Any]:
    """The ``extras`` without the seconds to wait, which change while the test runs."""
    return {key: value for key, value in envelope["extras"].items() if key != "retry_after_seconds"}


async def _audit_rows(op_id: str) -> int:
    """How many audit rows the operation *op_id* has."""
    async with get_sessionmaker()() as session:
        query = select(func.count()).select_from(AuditLog).where(AuditLog.path == op_id)
        return int(await session.scalar(query) or 0)


async def _approval_requests() -> int:
    async with get_sessionmaker()() as session:
        return int(await session.scalar(select(func.count()).select_from(ApprovalRequest)) or 0)


def _limit_counters(store: _Valkey) -> dict[str, Any]:
    return {key: value for key, value in store.store.items() if ":dispatch:" in key}


def _per_minute_count(store: _Valkey) -> int:
    """The sum of the per-minute counters: the requests the limit counted."""
    counters = _limit_counters(store).items()
    return sum(int(value) for key, value in counters if key.startswith("meho:ratelimit:"))


def _slot_counters(store: _Valkey) -> dict[str, Any]:
    """The counters of the limit on calls at the same time: the slots taken."""
    counters = _limit_counters(store).items()
    return {key: value for key, value in counters if key.startswith("meho:concurrency:")}


def _listed_preview_schema(client: TestClient) -> dict[str, Any]:
    """The output schema of the preview tool, as ``tools/list`` sends it to the caller."""
    response = post_mcp(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert response.status_code == 200, response.text
    tools = {tool["name"]: tool for tool in response.json()["result"]["tools"]}
    schema: dict[str, Any] = tools["preview_operation"]["outputSchema"]
    return schema


@_DOORS
@_KINDS
@pytest.mark.parametrize("case", list(_CASES))
@pytest.mark.usefixtures("reads")
async def test_the_preview_and_the_call_give_one_answer(
    client: TestClient,
    valkey: _Valkey,
    monkeypatch: pytest.MonkeyPatch,
    door: str,
    kind: PrincipalKind,
    case: str,
) -> None:
    op_id, params, expected = _CASES[case]
    _Caller.operator = _as(kind)
    # What a client checks the answer of the preview tool against.
    listed_schema = _listed_preview_schema(client) if door == "mcp" else None
    _Caller.operator = await _prepare(case, _as(kind), valkey, monkeypatch)
    sent = {**params, "reveal_secret": True}
    counted = _per_minute_count(valkey)
    slots = _slot_counters(valkey)

    preview = _send(client, door, "preview", op_id, sent)

    if listed_schema is not None:
        jsonschema.validate(
            instance=preview,
            schema=listed_schema,
            cls=jsonschema.Draft202012Validator,
            format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
        )
    # A preview writes nothing and takes no slot. When it reaches the
    # per-minute limit, the limit counts it as one request, as it counts the
    # call. Only this case turns the limit on and gets past the params check.
    # It shows no request and no value.
    assert await _audit_rows(op_id) == 0
    assert await _approval_requests() == 0
    assert _per_minute_count(valkey) == counted + (case == "over-the-per-minute-limit")
    assert _slot_counters(valkey) == slots
    assert _REQUEST_KEYS.isdisjoint(preview)
    assert SECRET_VALUE not in str(preview)

    call = _send(client, door, "call", op_id, sent)

    assert _answer(preview) == _answer(call), (preview, call)
    assert _answer(preview)[:2] == expected, preview
    assert _steady(preview) == _steady(call)
    assert await _approval_requests() == 0
    if expected[1] == "invalid_params":
        assert preview["error"] == call["error"]
    if case == "eleven-wrong-params":
        # The call shows ten errors and counts the rest. So does the preview.
        assert len(preview["extras"]["validation_errors"]) == 10
        assert preview["extras"]["validation_errors_suppressed"] == 1
    if case == "all-slots-taken":
        assert preview["extras"]["kind"] == call["extras"]["kind"] == "concurrency"
    if case == "over-the-per-minute-limit":
        # The preview and the call are each counted as one request.
        assert preview["extras"]["kind"] == call["extras"]["kind"] == "rate"
        assert _per_minute_count(valkey) == counted + 2
    if case == "reveal-refused":
        agent = kind is PrincipalKind.AGENT
        assert _answer(call)[2] == ("agent_reveal_refused" if agent else "reveal_console_only")


#: An operation with a number param and a param that makes each call wait when it is set.
_WAIT_OP: Final[str] = "vault.app.restart"

#: Each case: the op, the wrong params that stop the call first, and the same
#: params repaired. The repaired call with ``reveal_secret`` waits for approval.
_PAGE_CASES: Final[dict[str, tuple[str, dict[str, Any], dict[str, Any]]]] = {
    "the-reveal-makes-the-call-wait": (READ_OP, {}, {"path": "app/db"}),
    "a-param-makes-the-call-wait": (
        _WAIT_OP,
        {"force": True, "count": "not a number"},
        {"force": True, "count": 1},
    ),
}


async def _store_as_a_plain_read(op_id: str) -> None:
    """Store the row of *op_id* at the level of a plain read: ``safe``, no approval.

    A call without ``reveal_secret`` then runs at once. Only the rule of a
    reveal makes the call with the flag wait.
    """
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == op_id)
            .values(safety_level="safe", requires_approval=False)
        )
    reset_dispatcher_caches()


@pytest.mark.parametrize("case", list(_PAGE_CASES))
@pytest.mark.usefixtures("reads")
async def test_a_stopped_preview_from_the_operations_page_says_that_the_call_waits(
    valkey: _Valkey, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Wrong params stop a reveal on the Operations page. Its preview says that the call waits.

    The page's reveal is not refused. The preview shows the params error of
    the call, and beside it the level and the wait the call gets once the
    params are right: the same fields the preview of the repaired call shows.
    Without the flag, or without the marked param, the same call runs at once.
    """
    op_id, wrong, repaired = _PAGE_CASES[case]
    await _register(_WAIT_OP, {"force": {"type": "boolean"}, "count": {"type": "integer"}})
    monkeypatch.setitem(op_classes._WAIT_WHEN_SET, _WAIT_OP, frozenset({"force"}))
    await _store_as_a_plain_read(READ_OP)
    in_console = _PERSON.model_copy(update={"web_session": True})
    plain = {key: value for key, value in repaired.items() if key != "force"}
    runs_at_once = await preview_operation(
        in_console, {"connector_id": CONNECTOR_ID, "op_id": op_id, "params": plain}
    )
    assert runs_at_once["requires_approval"] is False, runs_at_once
    assert runs_at_once["policy_verdict"] == "auto-execute"

    def _arguments(params: dict[str, Any]) -> dict[str, Any]:
        return {
            "connector_id": CONNECTOR_ID,
            "op_id": op_id,
            "params": {**params, "reveal_secret": True},
        }

    preview = await preview_operation(in_console, _arguments(wrong), console_value_page=True)
    call = await call_operation(in_console, _arguments(wrong), console_value_page=True)

    assert (preview["status"], call["status"]) == ("error", "error"), (preview, call)
    assert preview["extras"]["error_code"] == call["extras"]["error_code"] == "invalid_params"
    assert preview["extras"]["validation_errors"] == call["extras"]["validation_errors"]
    assert preview["requires_approval"] is True
    assert preview["policy_verdict"] == "needs-approval"

    good = await preview_operation(in_console, _arguments(repaired), console_value_page=True)
    waited = await call_operation(in_console, _arguments(repaired), console_value_page=True)

    assert waited["status"] == "awaiting_approval", waited
    for field in ("safety_level", "requires_approval", "policy_verdict", "policy_reason"):
        assert preview[field] == good[field], field
    assert SECRET_VALUE not in str(preview)


#: Where a preview with ``reveal_secret`` comes from: REST, MCP, or the
#: Operations page of the web console.
_WHERE: Final[list[str]] = ["rest", "mcp", "console-page"]


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.usefixtures("reads")
async def test_the_per_minute_limit_counts_a_preview_with_reveal_secret_as_one_request(
    client: TestClient, valkey: _Valkey, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """Each preview with the flag is one request for the limit, and takes no slot.

    With a limit of five, five previews are counted one by one. The sixth is
    over the limit and answers ``rate_limited``, as the call would.
    """
    _set_limits(
        monkeypatch, DISPATCH_RATE_LIMIT_PER_MINUTE=_PER_MINUTE, DISPATCH_MAX_CONCURRENT_OPS=1
    )
    in_console = _PERSON.model_copy(update={"web_session": True})
    _Caller.operator = _PERSON
    sent = {"reveal_secret": True}

    async def _preview() -> dict[str, Any]:
        if where == "console-page":
            arguments = {"connector_id": CONNECTOR_ID, "op_id": PLAIN_OP, "params": sent}
            return await preview_operation(in_console, arguments, console_value_page=True)
        answer: dict[str, Any] = _send(client, where, "preview", PLAIN_OP, sent)
        return answer

    # The six previews fall into one minute of the counter.
    window = dispatch_limits.DISPATCH_RATE_LIMIT_WINDOW_SECONDS
    while int(time.time()) % window > window - 5:
        await asyncio.sleep(0.5)
    counts = []
    for _ in range(_PER_MINUTE):
        preview = await _preview()
        assert preview["status"] != "rate_limited", preview
        counts.append(_per_minute_count(valkey))
    over = await _preview()

    assert counts == list(range(1, _PER_MINUTE + 1))
    assert (over["status"], over["extras"]["error_code"]) == ("rate_limited", "rate_limited")
    assert over["extras"]["kind"] == "rate"
    assert _per_minute_count(valkey) == _PER_MINUTE + 1
    assert _slot_counters(valkey) == {}
