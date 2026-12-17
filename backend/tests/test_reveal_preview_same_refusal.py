# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A preview of a call with ``reveal_secret: true`` answers as the call does.

The call returns secret values only from a value page of the web console and
refuses every other such call. These tests check that the preview of such a
call carries the same refusal: the same text, the same reason code. They
check it on REST and MCP, for a person's token, an agent and a service
login, on an operation that runs at once and on one that would wait for
approval. They also check that wrong parameters come first, as in the call;
``tests/test_reveal_preview_same_checks.py`` goes through every check of the
call before the policy gate. A preview from the Operations page of the web
console, and a preview without ``reveal_secret``, are not refused. A preview
writes no audit row and makes no approval request. An MCP preview whose
policy check finds the block list unreadable answers as the call:
``principal_block_check_unavailable``, with ``not_started``.
"""

from __future__ import annotations

import importlib
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, Final

import pytest
import structlog
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import PrincipalBlockUnavailableError
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor
from meho_backplane.main import app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.tools import _operation_recall
from meho_backplane.mcp.tools._operation_recall import with_recall
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._principal_block_gate import UNAVAILABLE_ERROR_CODE
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.operations.reveal_console_only import (
    AGENT_REVEAL_REFUSED_TEXT,
    reveal_refusal_text,
)
from meho_backplane.recall import RECALL_KEY
from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION
from meho_backplane.settings import get_settings
from tests._reveal_fetch_helpers import (
    CONNECTOR_ID,
    PLAIN_OP,
    READ_OP,
    SECRET_VALUE,
    register_plain_read,
    register_vault_read,
)
from tests.mcp_test_fixtures import (
    build_operator,
    isolated_registry,
    post_mcp,
    required_settings_env,
)

__all__ = ["isolated_registry", "required_settings_env"]

#: A person on the default working surface.
_PERSON = build_operator(TenantRole.OPERATOR, scopes=frozenset())

#: The three kinds of caller outside the console.
_KINDS = pytest.mark.parametrize(
    "kind",
    [PrincipalKind.USER, PrincipalKind.AGENT, PrincipalKind.SERVICE],
    ids=["person-token", "agent", "service"],
)

#: An operation that runs at once, and one that would wait for approval.
_OPS = pytest.mark.parametrize(
    ("op_id", "params"),
    [(PLAIN_OP, {}), (READ_OP, {"path": "app/db"})],
    ids=["runs-at-once", "would-wait"],
)

_DOORS = pytest.mark.parametrize("door", ["rest", "mcp"])

#: The keys of a preview that shows a request or a plan. A refused preview has none.
_REQUEST_KEYS: Final[frozenset[str]] = frozenset(
    {"method", "resolved_path", "query", "redacted_body", "preview_hash", "proposed_effect"}
)


class _Caller:
    """The operator both routes see; a test switches it."""

    operator: Operator = _PERSON


@pytest.fixture
def client() -> Iterator[TestClient]:
    _Caller.operator = _PERSON

    async def _caller() -> Operator:
        op = _Caller.operator
        structlog.contextvars.bind_contextvars(operator_sub=op.sub, tenant_id=str(op.tenant_id))
        return op

    app.dependency_overrides[verify_jwt_and_bind] = _caller
    app.dependency_overrides[verify_mcp_jwt_and_bind] = _caller
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(verify_jwt_and_bind, None)
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)


@pytest.fixture
async def reads(client: TestClient) -> AsyncIterator[None]:
    """The two stand-in operations, registered after the app started."""
    clear_registry()
    reset_dispatcher_caches()
    await register_vault_read()
    await register_plain_read()
    yield
    clear_registry()
    reset_dispatcher_caches()


def _as(kind: PrincipalKind) -> Operator:
    return _PERSON.model_copy(
        update={"principal_kind": kind, "sub": f"{kind.value}-caller", "scopes": frozenset()}
    )


def _send(client: TestClient, door: str, what: str, op_id: str, params: dict[str, Any]) -> Any:
    """Send the preview (*what* ``preview``) or the call (``call``) through *door*."""
    arguments = {"connector_id": CONNECTOR_ID, "op_id": op_id, "params": params}
    if door == "rest":
        response = client.post(f"/api/v1/operations/{what}", json=arguments)
        assert response.status_code == 200, response.text
        return response.json()
    response = post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": f"{what}_operation", "arguments": arguments},
        },
    )
    assert response.status_code == 200, response.text
    return response.json()["result"]["structuredContent"]


async def _audit_rows() -> list[AuditLog]:
    """The audit rows of the two stand-in operations."""
    async with get_sessionmaker()() as session:
        query = select(AuditLog).where(AuditLog.path.in_([PLAIN_OP, READ_OP]))
        return list((await session.scalars(query)).all())


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.scalars(select(ApprovalRequest))).all())


def _refusal(*, agent: bool) -> tuple[str, str]:
    """The reason code and the text of the refusal of the call."""
    if agent:
        return "agent_reveal_refused", AGENT_REVEAL_REFUSED_TEXT
    return "reveal_console_only", reveal_refusal_text()


def _level(preview: dict[str, Any]) -> str:
    return str(preview["safety_level"])


def _assert_refused_preview(preview: dict[str, Any], *, agent: bool) -> None:
    """*preview* carries the refusal of the call, and no request, plan or value."""
    code, text = _refusal(agent=agent)
    assert preview["status"] == "error", preview
    assert preview["error"] == f"denied: {text}"
    assert preview["extras"] == {"error_code": "denied", "reason_code": code, "reason": text}
    assert preview["policy_verdict"] == "deny"
    # A refused call does not wait, and the two fields agree (#8170).
    assert preview["requires_approval"] is False
    assert preview["policy_reason"] == text
    assert _REQUEST_KEYS.isdisjoint(preview)
    assert SECRET_VALUE not in str(preview)


@_DOORS
@_KINDS
@_OPS
@pytest.mark.usefixtures("reads")
async def test_a_preview_gets_the_refusal_of_the_call(
    client: TestClient, door: str, kind: PrincipalKind, op_id: str, params: dict[str, Any]
) -> None:
    _Caller.operator = _as(kind)
    sent = {**params, "reveal_secret": True}

    preview = _send(client, door, "preview", op_id, sent)

    _assert_refused_preview(preview, agent=kind is PrincipalKind.AGENT)
    # The level is the one of the operation, as a preview without the flag shows it.
    plain = _send(client, door, "preview", op_id, params)
    assert _level(preview) == _level(plain)
    # A preview writes nothing.
    assert await _audit_rows() == []
    assert await _requests() == []

    call = _send(client, door, "call", op_id, sent)

    assert call["status"] == "denied", call
    assert (preview["error"], preview["extras"]) == (call["error"], call["extras"])


@_DOORS
@_KINDS
@pytest.mark.parametrize(
    ("op_id", "params", "field"),
    [(READ_OP, {}, "path"), (PLAIN_OP, {"not_a_param": 1}, "not_a_param")],
    ids=["missing-param", "unknown-param"],
)
@pytest.mark.usefixtures("reads")
async def test_wrong_params_come_first_in_the_preview_and_in_the_call(
    client: TestClient,
    door: str,
    kind: PrincipalKind,
    op_id: str,
    params: dict[str, Any],
    field: str,
) -> None:
    """The call checks the params before it refuses the reveal. The preview does too."""
    _Caller.operator = _as(kind)
    sent = {**params, "reveal_secret": True}

    preview = _send(client, door, "preview", op_id, sent)
    call = _send(client, door, "call", op_id, sent)

    assert (preview["status"], call["status"]) == ("error", "error")
    assert preview["extras"]["error_code"] == call["extras"]["error_code"] == "invalid_params"
    for answer in (preview, call):
        assert field in str(answer["extras"]["validation_errors"])
        assert "reason_code" not in answer["extras"]
        assert "reveal_secret" not in str(answer["extras"]["validation_errors"])
    # The call with good params is refused, and the preview says so.
    assert preview["policy_verdict"] == "deny"
    assert await _requests() == []


@pytest.mark.parametrize(
    "caller",
    ["copied-console-caller", "hosted-agent-run-on-a-value-page", "service-on-a-value-page"],
)
@pytest.mark.usefixtures("reads")
async def test_a_copied_or_acting_caller_gets_the_refusal_in_the_preview(caller: str) -> None:
    """Without the page's mark, or with an agent that acts, the preview is refused as the call."""
    in_console = _PERSON.model_copy(update={"web_session": True})
    arguments = {"connector_id": CONNECTOR_ID, "op_id": PLAIN_OP, "params": {"reveal_secret": True}}

    if caller == "copied-console-caller":
        preview = await preview_operation(in_console.model_copy(), arguments)
        call = await call_operation(in_console.model_copy(), arguments)
    elif caller == "hosted-agent-run-on-a-value-page":
        with actor_delegation("agent:planner"):
            preview = await preview_operation(in_console, arguments, console_value_page=True)
            call = await call_operation(in_console, arguments, console_value_page=True)
    else:
        service = in_console.model_copy(update={"principal_kind": PrincipalKind.SERVICE})
        preview = await preview_operation(service, arguments, console_value_page=True)
        call = await call_operation(service, arguments, console_value_page=True)

    _assert_refused_preview(preview, agent=caller == "hosted-agent-run-on-a-value-page")
    assert call["status"] == "denied", call
    assert (preview["error"], preview["extras"]) == (call["error"], call["extras"])


@pytest.mark.usefixtures("reads")
async def test_a_preview_from_the_operations_page_answers_as_its_call() -> None:
    """A signed-in person on the page: the reveal runs or waits, and the preview says so."""
    in_console = _PERSON.model_copy(update={"web_session": True})

    def _arguments(op_id: str, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "connector_id": CONNECTOR_ID,
            "op_id": op_id,
            "params": {**params, "reveal_secret": True},
        }

    runs = await preview_operation(in_console, _arguments(PLAIN_OP, {}), console_value_page=True)
    waits = await preview_operation(
        in_console, _arguments(READ_OP, {"path": "app/db"}), console_value_page=True
    )

    assert runs["policy_verdict"] == "auto-execute", runs
    assert waits["policy_verdict"] == "needs-approval", waits
    for preview in (runs, waits):
        assert "reason_code" not in (preview.get("extras") or {})
        assert reveal_refusal_text() not in str(preview)

    ran = await call_operation(in_console, _arguments(PLAIN_OP, {}), console_value_page=True)
    waited = await call_operation(
        in_console, _arguments(READ_OP, {"path": "app/db"}), console_value_page=True
    )

    assert ran["status"] == "ok", ran
    assert waited["status"] == "awaiting_approval", waited


@_KINDS
@_OPS
@pytest.mark.parametrize("flag", [{}, {"reveal_secret": False}], ids=["no-flag", "flag-false"])
@pytest.mark.usefixtures("reads")
async def test_a_preview_without_reveal_secret_is_not_refused(
    kind: PrincipalKind, op_id: str, params: dict[str, Any], flag: dict[str, Any]
) -> None:
    arguments = {"connector_id": CONNECTOR_ID, "op_id": op_id, "params": {**params, **flag}}
    plain = {"connector_id": CONNECTOR_ID, "op_id": op_id, "params": params}

    preview = await preview_operation(_as(kind), arguments)

    # Both stand-ins are reads with no request to show: the preview says so, with the gate's answer.
    assert preview["status"] == "unavailable", preview
    assert preview["extras"]["error_code"] == "preview_unavailable"
    assert "reason_code" not in preview["extras"]
    assert preview["policy_reason"] != reveal_refusal_text()
    assert preview["policy_reason"] != AGENT_REVEAL_REFUSED_TEXT
    assert preview == await preview_operation(_as(kind), plain)


#: An imported operation whose stored schema does not forbid an undeclared param.
_IMPORTED_OP: Final[str] = "GET:/app/items"


async def _register_imported_op() -> None:
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=_IMPORTED_OP,
                source_kind="ingested",
                method="GET",
                path="/app/items",
                summary="List the app items.",
                description="List the app items.",
                tags=[],
                parameter_schema={
                    "type": "object",
                    "properties": {"limit": {"type": "integer", "x-meho-param-loc": "query"}},
                },
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=[0.0] * EMBEDDING_DIMENSION,
                created_at=now,
                updated_at=now,
            )
        )


@pytest.mark.usefixtures("reads")
async def test_an_undeclared_param_of_an_imported_operation_comes_first_in_both() -> None:
    """The call refuses a param the imported operation does not declare. So does this preview."""
    await _register_imported_op()
    target = SimpleNamespace(
        id=uuid.uuid4(),
        name="vault-target",
        product="vault",
        fingerprint=SimpleNamespace(version="1.x"),
        preferred_impl_id="vault",
    )
    sent: dict[str, Any] = {
        "operator": _PERSON,
        "connector_id": CONNECTOR_ID,
        "op_id": _IMPORTED_OP,
        "target": target,
    }

    preview = await preview_dispatch(**sent, params={"not_declared": 1, "reveal_secret": True})
    call = await dispatch(**sent, params={"not_declared": 1, "reveal_secret": True})
    refused = await preview_dispatch(**sent, params={"limit": 1, "reveal_secret": True})

    assert preview["extras"]["error_code"] == "invalid_params", preview
    assert call.extras["error_code"] == "invalid_params", call
    assert "not_declared" in str(preview["extras"]["validation_errors"])
    _assert_refused_preview(refused, agent=False)


@pytest.mark.usefixtures("reads")
async def test_the_refused_preview_gets_no_team_knowledge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """As for the call: ``reveal_console_only`` gets no block, the agent's refusal keeps it."""

    async def _target(*_args: Any, **_kwargs: Any) -> tuple[object, None]:
        return object(), None

    async def _recall(*_args: Any, **_kwargs: Any) -> tuple[dict[str, Any], list[Any]]:
        return {"status": "none", "note": "Nothing is known about this target."}, []

    async def _shown(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setenv("TEAM_KNOWLEDGE_RECALL", "true")
    get_settings.cache_clear()
    monkeypatch.setattr(_operation_recall, "_resolve_target_or_error", _target)
    monkeypatch.setattr(_operation_recall, "recall_for_target", _recall)
    monkeypatch.setattr(_operation_recall, "record_shown", _shown)
    arguments = {"connector_id": CONNECTOR_ID, "op_id": PLAIN_OP, "params": {"reveal_secret": True}}
    # The block is for a preview that names a target that resolves.
    named = {**arguments, "target": "app-1"}
    try:
        person = await preview_operation(_PERSON, arguments)
        agent = await preview_operation(_as(PrincipalKind.AGENT), arguments)
        with_person = await with_recall(_PERSON, named, person)
        with_agent = await with_recall(_as(PrincipalKind.AGENT), named, agent)
    finally:
        get_settings.cache_clear()

    assert person["extras"]["reason_code"] == "reveal_console_only"
    assert RECALL_KEY not in with_person
    assert agent["extras"]["reason_code"] == "agent_reveal_refused"
    assert RECALL_KEY in with_agent


@pytest.mark.usefixtures("reads")
async def test_an_mcp_preview_whose_check_cannot_read_the_block_list_answers_unavailable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = importlib.import_module("meho_backplane.operations.decide_call")

    async def _decide(facts: Any) -> Any:
        raise PrincipalBlockUnavailableError("OperationalError")

    monkeypatch.setattr(module, "decide_call", _decide)

    preview = _send(client, "mcp", "preview", PLAIN_OP, {})

    assert preview["status"] == "error", preview
    assert preview["extras"]["error_code"] == UNAVAILABLE_ERROR_CODE
    assert preview["extras"]["execution_outcome"] == "not_started"
    assert await _audit_rows() == []
    assert await _requests() == []
