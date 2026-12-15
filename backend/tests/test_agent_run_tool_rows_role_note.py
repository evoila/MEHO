# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The tool rows of a hosted agent run carry no platform admin role note.

A platform admin starts a hosted agent run over REST. The agent acts with
its own narrowed login: the ``operator`` role at most
(:func:`~meho_backplane.auth.delegation.delegated_operator`). So the audit
rows of the run's tool calls carry no ``tenant_role_source`` note, though
the person's own request has it bound.

Each case goes through the real app with a signed made-up token, starts the
run with ``POST /api/v1/agents/<name>/run`` or its event stream, and reads
the stored audit rows. The model calls ``meho_status`` once, so the run has
one tool row, and the tool answer shows the role the run acts with.

* Two logins: a platform admin without a role group in the tenant, and one
  whose role group there is Operators.
* Both audit modes: request audit rows on and off
  (``AUDIT_WRAPPER_ROWS_RETIRED``).
* Control: the row of the person's own request carries the note, for both
  logins.

A streamed run runs inside the caller's own context. Each step of the run
runs without the note, but the caller has it at every event. Three more
tests drive :meth:`~meho_backplane.agent.invocation.AgentInvoker.stream_events`
as the event stream route does and check that the caller has the note at
each event and after the stream: when the caller closes the stream after its
first event (a lost client), when the run ends with an error, and after the
last event. One more test sends the stream through the real app and lets the
first frame fail to send: the stored request row keeps the note and names
the person, not the agent. The 8 run cases check that the tool row names the
agent as actor, with the caller kind ``service_agent``. The last
test gives the invoker a runtime whose event stream fails at its start: the
heartbeat stops and the stored run is ``failed``.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from pydantic_ai.messages import (
    ModelMessage,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel
from sqlalchemy import select
from starlette.requests import ClientDisconnect

from meho_backplane.agent.invocation import AgentInvoker, reset_agent_invoker_for_testing
from meho_backplane.agent.run import AgentRunEvent, AgentRunEventKind, PydanticAgentRun
from meho_backplane.auth.current_tenant import (
    bind_tenant_role_source,
    select_current_tenant,
    tenant_role_source_from_context,
)
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, RoleGroup, TenantMembership, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentRun, AgentRunStatus, AuditLog
from meho_backplane.main import app
from meho_backplane.settings import get_settings
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._vault_fakes import install_fake_vault
from tests.test_agent_invocation import _TENANT_A, _TENANT_B, _seed_definition

_AGENT = "reader"
_SUB = "person-platform-admin"
_NOTE = "tenant_role_source"
_TOOL_PATH = "/agent/tools/call/meho_status"

#: The person's only role group is in tenant B, so in tenant A the role
#: comes from the platform admin group.
_NO_GROUP = f"{_TENANT_B}:tenant-b:Admins"
#: The person's role group in tenant A is Operators.
_OPERATORS_GROUP = f"{_TENANT_A}:tenant-a:Operators"

_DOORS = {
    "run": f"/api/v1/agents/{_AGENT}/run",
    "events": f"/api/v1/agents/{_AGENT}/run/events",
}


@pytest.fixture(params=["false", "true"], ids=["request-rows-on", "request-rows-off"])
def _env(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("REQUEST_USAGE_RETENTION_DAYS", "30")
    monkeypatch.setenv("AUDIT_WRAPPER_ROWS_RETIRED", request.param)
    install_fake_vault(monkeypatch)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_agent_invoker_for_testing(None)


def _model(answers: list[Any]) -> FunctionModel:
    """Call ``meho_status`` once, keep its answer in *answers*, then finish."""
    steps = [ToolCallPart("meho_status", {})]

    def fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        for message in messages:
            for part in message.parts:
                if isinstance(part, ToolReturnPart) and part.tool_name == "meho_status":
                    answers.append(part.content)
        if steps:
            return ModelResponse(parts=[steps.pop(0)])
        return ModelResponse(parts=[TextPart("done")])

    return FunctionModel(fn)


def _acting_role(answer: Any) -> str:
    body = json.loads(answer) if isinstance(answer, str) else answer
    return str(body["operator"]["tenant_role"])


async def _rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(AuditLog))).scalars())


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("door", sorted(_DOORS))
@pytest.mark.parametrize("group", [_NO_GROUP, _OPERATORS_GROUP], ids=["no-group", "operators"])
async def test_tool_rows_of_a_run_carry_no_platform_admin_note(door: str, group: str) -> None:
    await _seed_definition(name=_AGENT)
    answers: list[Any] = []
    reset_agent_invoker_for_testing(
        AgentInvoker(runtime=PydanticAgentRun(model_factory=lambda: _model(answers)))
    )
    key = make_rsa_keypair("kid-role-note")
    login = mint_token(key, sub=_SUB, platform_admin=True, extra_claims={"meho_tenants": [group]})
    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        response = TestClient(app).post(
            _DOORS[door],
            json={"input": "go"},
            headers={"Authorization": f"Bearer {login}", "Meho-Tenant": str(_TENANT_A)},
        )
    assert response.status_code == 200, response.text

    rows = await _rows()
    tool_rows = [row for row in rows if row.path == _TOOL_PATH]
    assert len(tool_rows) == 1, [row.path for row in rows]
    assert tool_rows[0].operator_sub == _SUB
    assert tool_rows[0].actor_sub == f"agent:{_AGENT}"
    assert tool_rows[0].caller_kind == "service_agent"
    assert _NOTE not in (tool_rows[0].payload or {})
    assert [_acting_role(answer) for answer in answers] == ["operator"]

    request_rows = [row for row in rows if row.path == _DOORS[door]]
    assert request_rows, [row.path for row in rows]
    assert all((row.payload or {}).get(_NOTE) == "platform_admin" for row in request_rows)


_BOUND = {_NOTE: "platform_admin"}


def _failing_model() -> FunctionModel:
    """A model that fails at its first turn, so the run ends with an error."""

    def fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        raise RuntimeError("the model is not reachable")

    return FunctionModel(fn)


async def _stream_with_note(
    model: FunctionModel, runtime: type[PydanticAgentRun] = PydanticAgentRun
) -> AsyncIterator[tuple[Any, AgentRunEvent]]:
    """Bind the note as the REST bind step does, then open the run's event stream."""
    await _seed_definition(name=_AGENT)
    person = Operator(
        sub=_SUB,
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_B,
        tenant_role=TenantRole.TENANT_ADMIN,
        platform_admin=True,
        tenants=(TenantMembership(tenant_id=_TENANT_B, name="tenant-b", group=RoleGroup.ADMINS),),
    )
    person = await select_current_tenant(person, str(_TENANT_A))
    bind_tenant_role_source(person)
    assert tenant_role_source_from_context() == _BOUND
    invoker = AgentInvoker(runtime=runtime(model_factory=lambda: model))
    return invoker.stream_events(person, _AGENT, "go")


@pytest.mark.usefixtures("_env")
async def test_caller_has_the_note_while_paused_and_after_an_early_close() -> None:
    stream = await _stream_with_note(_model([]))
    await anext(stream)
    assert tenant_role_source_from_context() == _BOUND
    await stream.aclose()
    assert tenant_role_source_from_context() == _BOUND


@pytest.mark.usefixtures("_env")
async def test_caller_has_the_note_at_each_event_and_after_a_run_error() -> None:
    stream = await _stream_with_note(_failing_model())
    seen = [(event.kind, tenant_role_source_from_context()) async for _run_id, event in stream]
    assert seen[-1][0] is AgentRunEventKind.ERROR
    assert all(note == _BOUND for _kind, note in seen)
    assert tenant_role_source_from_context() == _BOUND


@pytest.mark.usefixtures("_env")
async def test_caller_has_the_note_at_each_event_and_after_the_last_event() -> None:
    stream = await _stream_with_note(_model([]))
    seen = [(event.kind, tenant_role_source_from_context()) async for _run_id, event in stream]
    assert seen[-1][0] is AgentRunEventKind.FINAL
    assert all(note == _BOUND for _kind, note in seen)
    assert tenant_role_source_from_context() == _BOUND


@pytest.mark.usefixtures("_env")
async def test_request_row_keeps_the_note_when_the_first_frame_cannot_be_sent() -> None:
    """The client goes away while the first event of the stream is sent.

    The real app gets the request as an ASGI server with spec version 2.4
    gives it, and the server's send fails on the first body frame. The
    request runs in a task of its own, as a server runs it, and the test
    waits for that task to end before it reads the rows. The stored audit
    row of the person's request carries the note and names the person: no
    agent as actor, and the caller kind of a person's REST login.
    """
    await _seed_definition(name=_AGENT)
    reset_agent_invoker_for_testing(
        AgentInvoker(runtime=PydanticAgentRun(model_factory=lambda: _model([])))
    )
    key = make_rsa_keypair("kid-role-note-send")
    login = mint_token(
        key, sub=_SUB, platform_admin=True, extra_claims={"meho_tenants": [_NO_GROUP]}
    )
    path = _DOORS["events"]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [
            (b"host", b"testserver"),
            (b"authorization", f"Bearer {login}".encode()),
            (b"meho-tenant", str(_TENANT_A).encode()),
            (b"content-type", b"application/json"),
        ],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 443),
        "state": {},
    }
    messages = [{"type": "http.request", "body": b'{"input": "go"}', "more_body": False}]

    async def receive() -> dict[str, Any]:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body" and message.get("body"):
            raise OSError("the client went away")

    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        request = asyncio.create_task(app(scope, receive, send))
        with pytest.raises(ClientDisconnect):
            await request

    request_rows = [row for row in await _rows() if row.path == path]
    assert request_rows
    assert all((row.payload or {}).get(_NOTE) == "platform_admin" for row in request_rows)
    # The row names the person who asked over REST, not the agent.
    assert [(row.actor_sub, row.caller_kind) for row in request_rows] == [
        (None, "personal_agent")
    ] * len(request_rows)


class _RuntimeFailsAtStart(PydanticAgentRun):
    """A runtime whose event stream fails before it gives its iterator."""

    def stream_events(self, *args: Any, **kwargs: Any) -> AsyncIterator[AgentRunEvent]:
        raise RuntimeError("the runtime did not start")


@pytest.mark.usefixtures("_env")
async def test_a_stream_that_fails_at_its_start_stops_the_heartbeat_and_fails_the_run() -> None:
    stream = await _stream_with_note(_model([]), runtime=_RuntimeFailsAtStart)
    with pytest.raises(RuntimeError, match="the runtime did not start"):
        await anext(stream)

    heartbeats = [
        task
        for task in asyncio.all_tasks()
        if task.get_name().startswith("agent-heartbeat-") and not task.done()
    ]
    assert heartbeats == []
    async with get_sessionmaker()() as session:
        runs = list((await session.execute(select(AgentRun))).scalars())
    assert [run.status for run in runs] == [AgentRunStatus.FAILED.value]
    assert runs[0].error == "the runtime did not start"
    assert tenant_role_source_from_context() == _BOUND
