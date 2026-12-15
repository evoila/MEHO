# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A hosted agent run ends at once when the client of its event stream goes away.

``POST /api/v1/agents/<name>/run/events`` runs the agent inside the request
and sends one frame per event. When the client goes away, MEHO closes the
stream itself, in the request: every generator of the stream is closed, the
heartbeat task of the run is done, and the run row has its end state when
the request ends.

The end state of a run that lost its client is ``cancelled``, with the
reason in ``error``. A run that had already given its last event keeps the
outcome of that event: ``succeeded`` or ``failed``.

Each request goes through the real app, as an ASGI server gives it. A
server tells MEHO in one of two ways that the client went away, and the
tests cover both:

* ``send-fails``: the server's ``send`` fails on a frame (ASGI spec 2.4).
* ``disconnect-message``: the server takes the frame and then gives the
  ``http.disconnect`` message (ASGI spec 2.3).
* ``disconnect-during-send``: the same message, but it comes while the
  server still holds the frame, so the ``send`` has not returned.

One more test starts the app under uvicorn and closes a real connection
after the first frame.

No test forces a garbage collection, and none sleeps for a fixed time.
"""

from __future__ import annotations

import asyncio
import contextlib
import sys
from collections.abc import AsyncGenerator, Iterator
from decimal import Decimal
from typing import Any

import pytest
import respx
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from sqlalchemy import select
from starlette.requests import ClientDisconnect

from meho_backplane.agent.invocation import AgentInvoker, reset_agent_invoker_for_testing
from meho_backplane.agent.run import AgentRunEventKind, PydanticAgentRun
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentRun, AgentRunStatus, AgentRunTrigger, AuditLog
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
from tests.mcp_live_server import live_server
from tests.test_agent_invocation import (
    _TENANT_A,
    _composing_invoker_with,
    _make_operator,
    _parent_invokes_child_once,
    _seed_definition,
)

_AGENT = "reader"
_SUB = "person-operator"
_PATH = f"/api/v1/agents/{_AGENT}/run/events"
_GROUP = f"{_TENANT_A}:tenant-a:Operators"

#: What a client reads in ``error`` when it asks for the run later.
_CLIENT_GONE = "the client of the event stream went away before the run ended"

_SEND_FAILS = "send-fails"
_DISCONNECT_MESSAGE = "disconnect-message"
_DISCONNECT_DURING_SEND = "disconnect-during-send"
_SPEC_VERSION = {_SEND_FAILS: "2.4", _DISCONNECT_MESSAGE: "2.3", _DISCONNECT_DURING_SEND: "2.3"}
_ALL_WAYS = sorted(_SPEC_VERSION)


@pytest.fixture
def _env(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("REQUEST_USAGE_RETENTION_DAYS", "30")
    monkeypatch.setenv("AUDIT_WRAPPER_ROWS_RETIRED", getattr(request, "param", "false"))
    install_fake_vault(monkeypatch)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_agent_invoker_for_testing(None)


def _model(*, waits_at_second_call: bool = False) -> FunctionModel:
    """Call ``meho_status`` once, then finish.

    With *waits_at_second_call* the second model call never answers, so the
    run cannot end before the client is lost.
    """
    steps = [ToolCallPart("meho_status", {})]

    async def fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if steps:
            return ModelResponse(parts=[steps.pop(0)])
        if waits_at_second_call:
            await asyncio.Event().wait()
        return ModelResponse(parts=[TextPart("done")])

    return FunctionModel(fn)


def _failing_model() -> FunctionModel:
    """A model that fails at its first call, so the run ends with an error event."""

    def fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        raise RuntimeError("the model is not reachable")

    return FunctionModel(fn)


class _Server:
    """The server side of one request: it takes the frames and can lose the client.

    *lost_at* is the number of the frame at which the client goes away
    (``1`` is the first frame), or the text that this frame holds. ``None``
    is a client that stays to the end.
    """

    def __init__(self, how: str = _SEND_FAILS, *, lost_at: int | str | None = None) -> None:
        self.how = how
        self.lost_at = lost_at
        self.frames: list[str] = []
        self.status: int | None = None
        self._body: list[dict[str, Any]] = [
            {"type": "http.request", "body": b'{"input": "go"}', "more_body": False}
        ]
        self._gone = asyncio.Event()

    def _loses_the_client(self, frame: str) -> bool:
        if isinstance(self.lost_at, str):
            return self.lost_at in frame
        return self.lost_at == len(self.frames) + 1

    async def receive(self) -> dict[str, Any]:
        if self._body:
            return self._body.pop(0)
        await self._gone.wait()
        return {"type": "http.disconnect"}

    async def send(self, message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
            return
        if self._gone.is_set() or not message.get("body"):
            return
        frame = message["body"].decode()
        lost = self._loses_the_client(frame)
        if lost and self.how == _SEND_FAILS:
            self._gone.set()
            raise OSError("the client went away")
        self.frames.append(frame)
        if lost:
            self._gone.set()
            if self.how == _DISCONNECT_DURING_SEND:
                await asyncio.Event().wait()


def _scope(login: str, spec_version: str) -> dict[str, Any]:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": spec_version},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": _PATH,
        "raw_path": _PATH.encode(),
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


async def _request(server: _Server, invoker: AgentInvoker) -> None:
    """Run one event stream request to its end, in a task of its own."""
    reset_agent_invoker_for_testing(invoker)
    # Each request signs with a key of its own.
    clear_jwks_cache()
    key = make_rsa_keypair("kid-lost-client")
    login = mint_token(key, sub=_SUB, extra_claims={"meho_tenants": [_GROUP]})
    scope = _scope(login, _SPEC_VERSION[server.how])
    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        request = asyncio.create_task(app(scope, server.receive, server.send))
        async with asyncio.timeout(60):
            with contextlib.suppress(ClientDisconnect):
                await request
    assert server.status == 200


def _invoker(model: FunctionModel) -> AgentInvoker:
    return AgentInvoker(runtime=PydanticAgentRun(model_factory=lambda: model))


@contextlib.contextmanager
def _started_generators() -> Iterator[list[AsyncGenerator[Any, Any]]]:
    """Collect every async generator of MEHO's own code that starts inside the block.

    The list keeps each generator alive, so the garbage collector closes
    none of them: a generator in the list is closed only when MEHO closed it.
    """
    started: list[AsyncGenerator[Any, Any]] = []
    hooks = sys.get_asyncgen_hooks()

    def first_step(generator: AsyncGenerator[Any, Any]) -> None:
        if "meho_backplane" in generator.ag_code.co_filename:
            started.append(generator)
        if hooks.firstiter is not None:
            hooks.firstiter(generator)

    sys.set_asyncgen_hooks(firstiter=first_step)
    try:
        yield started
    finally:
        sys.set_asyncgen_hooks(firstiter=hooks.firstiter)


def _open(generators: list[AsyncGenerator[Any, Any]]) -> list[str]:
    return [generator.__qualname__ for generator in generators if generator.ag_frame is not None]


def _live_heartbeats() -> list[str]:
    return [
        task.get_name()
        for task in asyncio.all_tasks()
        if task.get_name().startswith("agent-heartbeat-") and not task.done()
    ]


async def _runs() -> list[AgentRun]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AgentRun).order_by(AgentRun.created_at))).scalars()
        return list(rows)


async def _request_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog).where(AuditLog.path == _PATH))).scalars()
        return list(rows)


def _assert_cancelled_for_a_lost_client(run: AgentRun) -> None:
    assert run.status == AgentRunStatus.CANCELLED.value
    assert run.error == _CLIENT_GONE
    assert run.output is None
    assert run.ended_at is not None
    assert (run.lease_owner, run.lease_expires_at) == (None, None)
    # A cancelled run with a cost is not counted as a run in progress.
    assert run.cost is not None


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("how", _ALL_WAYS)
@pytest.mark.parametrize("lost_at", [1, 3], ids=["first-frame", "third-frame"])
async def test_run_of_a_lost_client_is_cancelled_when_the_request_ends(
    how: str, lost_at: int
) -> None:
    await _seed_definition(name=_AGENT)
    server = _Server(how, lost_at=lost_at)

    await _request(server, _invoker(_model(waits_at_second_call=True)))

    runs = await _runs()
    assert len(runs) == 1
    _assert_cancelled_for_a_lost_client(runs[0])
    assert _live_heartbeats() == []
    assert len(server.frames) == (lost_at - 1 if how == _SEND_FAILS else lost_at)


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("how", _ALL_WAYS)
async def test_no_generator_of_the_stream_is_open_when_the_request_of_a_lost_client_ends(
    how: str,
) -> None:
    await _seed_definition(name=_AGENT)
    server = _Server(how, lost_at=1)

    with _started_generators() as generators:
        await _request(server, _invoker(_model(waits_at_second_call=True)))
        names = {generator.__qualname__ for generator in generators}
        still_open = _open(generators)

    # The route's frame generator, the invoker's two, and the runtime's.
    assert {
        "_events_generator",
        "AgentInvoker.stream_events",
        "AgentInvoker._stream_delegated_run",
        "PydanticAgentRun.stream_events",
    } <= names
    assert still_open == []


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("_env", ["false", "true"], indirect=True, ids=["rows-on", "rows-off"])
@pytest.mark.parametrize("how", _ALL_WAYS)
async def test_request_row_of_a_lost_client_has_the_fields_of_a_client_that_stays(
    how: str,
) -> None:
    await _seed_definition(name=_AGENT)

    await _request(_Server(how), _invoker(_model()))
    stays = await _request_rows()
    await _request(_Server(how, lost_at=1), _invoker(_model(waits_at_second_call=True)))
    lost = [row for row in await _request_rows() if row.id not in {r.id for r in stays}]

    assert len(stays) == 1
    assert len(lost) == 1
    differ_by_request = {"id", "occurred_at", "request_id", "duration_ms"}
    columns = [c.name for c in AuditLog.__table__.columns if c.name not in differ_by_request]
    for column in columns:
        if column in {"payload", "raw_payload"}:
            continue
        assert getattr(lost[0], column) == getattr(stays[0], column), column
    assert lost[0].operator_sub == _SUB
    assert lost[0].status_code == 200
    assert (lost[0].actor_sub, lost[0].caller_kind) == (None, "personal_agent")
    assert sorted(lost[0].payload or {}) == sorted(stays[0].payload or {})
    assert (lost[0].payload or {})["op_id"] == "agent.run_events"


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("how", [_SEND_FAILS, _DISCONNECT_MESSAGE], ids=["spec-2.4", "spec-2.3"])
async def test_run_whose_client_stays_ends_as_succeeded(how: str) -> None:
    await _seed_definition(name=_AGENT)
    server = _Server(how)

    with _started_generators() as generators:
        await _request(server, _invoker(_model()))
        still_open = _open(generators)

    runs = await _runs()
    assert [(run.status, run.error, run.output) for run in runs] == [
        (AgentRunStatus.SUCCEEDED.value, None, {"text": "done"})
    ]
    assert "event: final" in server.frames[-1]
    assert _live_heartbeats() == []
    assert still_open == []


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("how", _ALL_WAYS)
async def test_run_keeps_succeeded_when_the_client_is_lost_at_the_last_frame(how: str) -> None:
    """The run gave its last event before the client went away: its outcome stands."""
    await _seed_definition(name=_AGENT)

    await _request(_Server(how, lost_at="event: final"), _invoker(_model()))

    runs = await _runs()
    assert [(run.status, run.error, run.output) for run in runs] == [
        (AgentRunStatus.SUCCEEDED.value, None, {"text": "done"})
    ]
    assert _live_heartbeats() == []


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("how", _ALL_WAYS)
async def test_run_keeps_failed_when_the_client_is_lost_at_the_error_frame(how: str) -> None:
    await _seed_definition(name=_AGENT)

    await _request(_Server(how, lost_at="event: error"), _invoker(_failing_model()))

    runs = await _runs()
    assert [run.status for run in runs] == [AgentRunStatus.FAILED.value]
    assert "the model is not reachable" in (runs[0].error or "")
    assert _live_heartbeats() == []


@pytest.mark.usefixtures("_env")
async def test_stream_that_its_caller_closes_early_ends_the_run_as_cancelled() -> None:
    """The invoker's stream, driven as the route drives it, is closed after one event."""
    await _seed_definition(name=_AGENT)
    invoker = _invoker(_model(waits_at_second_call=True))

    with _started_generators() as generators:
        stream = invoker.stream_events(_make_operator(), _AGENT, "go")
        await anext(stream)
        await stream.aclose()
        names = {generator.__qualname__ for generator in generators}
        still_open = _open(generators)

    assert "PydanticAgentRun.stream_events" in names
    assert still_open == []
    runs = await _runs()
    assert len(runs) == 1
    _assert_cancelled_for_a_lost_client(runs[0])
    assert _live_heartbeats() == []


@pytest.mark.usefixtures("_env")
async def test_stream_whose_task_is_cancelled_ends_the_run_as_cancelled() -> None:
    """The task that reads the stream is cancelled while the run waits for the model."""
    await _seed_definition(name=_AGENT)
    invoker = _invoker(_model(waits_at_second_call=True))
    kinds: list[AgentRunEventKind] = []

    async def read() -> None:
        async for _run_id, event in invoker.stream_events(_make_operator(), _AGENT, "go"):
            kinds.append(event.kind)
            if event.kind is AgentRunEventKind.TOOL_RESULT:
                reader.cancel()

    reader = asyncio.create_task(read())
    with pytest.raises(asyncio.CancelledError):
        async with asyncio.timeout(60):
            await reader

    assert AgentRunEventKind.FINAL not in kinds
    runs = await _runs()
    assert len(runs) == 1
    _assert_cancelled_for_a_lost_client(runs[0])
    assert _live_heartbeats() == []


@pytest.mark.usefixtures("_env")
@pytest.mark.parametrize("how", _ALL_WAYS)
async def test_run_that_started_another_agent_is_cancelled_for_a_lost_client(how: str) -> None:
    """The client goes away right after the frame with the other agent's answer.

    The run of the other agent had ended by then, so it keeps ``succeeded``.
    The run that started it is ``cancelled``.
    """
    await _seed_definition(
        name=_AGENT, toolset={"meta_tools": ["invoke_agent"]}, system_prompt="You are the PARENT."
    )
    await _seed_definition(
        name="child", toolset={"meta_tools": []}, system_prompt="You are the CHILD-AGENT."
    )
    invoker = _composing_invoker_with(
        _parent_invokes_child_once("child", child_marker="CHILD-AGENT")
    )

    with _started_generators() as generators:
        await _request(_Server(how, lost_at="event: tool_result"), invoker)
        still_open = _open(generators)

    assert still_open == []
    runs = await _runs()
    by_trigger = {run.trigger: run for run in runs}
    assert len(runs) == 2
    child = by_trigger[AgentRunTrigger.AGENT_INVOKED.value]
    parent = next(run for run in runs if run.id == child.parent_run_id)
    assert (child.status, child.output) == (AgentRunStatus.SUCCEEDED.value, {"text": "child done"})
    _assert_cancelled_for_a_lost_client(parent)
    assert _live_heartbeats() == []


@pytest.mark.usefixtures("_env")
async def test_run_that_a_person_stopped_keeps_its_state_when_the_client_then_goes_away() -> None:
    await _seed_definition(name=_AGENT)
    person = _make_operator()
    invoker = _invoker(_model(waits_at_second_call=True))

    stream = invoker.stream_events(person, _AGENT, "go")
    run_id, _event = await anext(stream)
    await invoker.cancel(person, run_id)
    await stream.aclose()

    runs = await _runs()
    assert [(run.status, run.error) for run in runs] == [(AgentRunStatus.CANCELLED.value, None)]
    assert runs[0].cost == Decimal(0)
    assert _live_heartbeats() == []


@pytest.mark.usefixtures("_env")
async def test_run_is_cancelled_when_a_real_connection_is_closed() -> None:
    """The app runs under uvicorn, and the client closes its connection after one frame."""
    await _seed_definition(name=_AGENT)
    reset_agent_invoker_for_testing(_invoker(_model(waits_at_second_call=True)))
    key = make_rsa_keypair("kid-lost-connection")
    login = mint_token(key, sub=_SUB, extra_claims={"meho_tenants": [_GROUP]})
    body = b'{"input": "go"}'
    with respx.mock as mock:
        mock.route(host="127.0.0.1").pass_through()
        mock_discovery_and_jwks(mock, public_jwks(key))
        async with live_server(lifespan=False) as server, asyncio.timeout(60):
            host, port = server.base_url.removeprefix("http://").split(":")
            reader, writer = await asyncio.open_connection(host, int(port))
            writer.write(
                f"POST {_PATH} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {login}\r\n"
                f"Meho-Tenant: {_TENANT_A}\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            await writer.drain()
            head = await reader.readuntil(b"event: ")
            assert head.startswith(b"HTTP/1.1 200")
            writer.close()
            await writer.wait_closed()
            # Wait for the run to leave ``running``: a state, not a fixed time.
            while not (runs := await _runs()) or runs[0].status == AgentRunStatus.RUNNING.value:
                await asyncio.sleep(0.02)

    assert len(runs) == 1
    _assert_cancelled_for_a_lost_client(runs[0])
    assert _live_heartbeats() == []
