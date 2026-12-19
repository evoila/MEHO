# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A client that goes away while an SSE event is sent ends the run as cancelled.

``POST /api/v1/agents/{name}/run/events`` streams a run's events. When the
client goes away while a frame is sent, Starlette stops reading the event
stream but does not close it. The route closes it in the request's own task,
so the run ends ``cancelled`` with its cost, and its session record ends too,
before the request returns. Left to the garbage collector, the close ran in
another task and the run stayed open until the reaper took it.

The tests drive the real app as an ASGI server does, for both ways a server
reports the disconnect: a send that fails (spec version 2.4), and a
disconnect message while a send waits (spec version 2.3, as uvicorn's HTTP
servers report).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from typing import Any
from uuid import UUID

import pytest
import respx
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from sqlalchemy import select
from starlette.requests import ClientDisconnect

from meho_backplane.agent.invocation import AgentInvoker, reset_agent_invoker_for_testing
from meho_backplane.agent.run import PydanticAgentRun
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentDefinition, AgentRun, AgentRunStatus, Tenant
from meho_backplane.main import app
from meho_backplane.session_store.models import AgentSessionRecord
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._vault_fakes import install_fake_vault

_TENANT_A = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_PATH = "/api/v1/agents/triage/run/events"

Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    install_fake_vault(monkeypatch)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_agent_invoker_for_testing(None)


def _answer(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    return ModelResponse(parts=[TextPart("the answer")])


async def _seed(tenant_id: UUID) -> None:
    """Both tenants, and a ``triage`` agent in *tenant_id*."""
    async with get_sessionmaker()() as session:
        for tid, slug in ((_TENANT_A, "tenant-a"), (_TENANT_B, "tenant-b")):
            if await session.get(Tenant, tid) is None:
                session.add(Tenant(id=tid, slug=slug, name=f"Tenant {slug}"))
        await session.flush()
        session.add(
            AgentDefinition(
                tenant_id=tenant_id,
                name="triage",
                identity_ref="agent:triage",
                model_tier="standard",
                system_prompt="You triage incidents.",
                toolset={},
                turn_budget=5,
                output_schema=None,
                enabled=True,
                created_by_sub="seed-admin",
            )
        )
        await session.commit()


def _scope(token: str, spec_version: str) -> dict[str, Any]:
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
            (b"authorization", f"Bearer {token}".encode()),
            (b"content-type", b"application/json"),
        ],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 443),
        "state": {},
    }


async def _runs() -> list[AgentRun]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(AgentRun))).scalars())


async def _assert_one_cancelled_run(tenant_id: UUID) -> None:
    """One run in *tenant_id*: cancelled, charged, its session record ended."""
    (run,) = await _runs()
    assert run.tenant_id == tenant_id
    assert run.status == AgentRunStatus.CANCELLED.value
    assert run.error is not None
    assert "stream closed before the run ended" in run.error
    # A cost is stored, so the spend limit does not count it as still running.
    assert run.cost is not None
    async with get_sessionmaker()() as session:
        record = await session.get(AgentSessionRecord, run.id)
    assert record is not None
    assert record.state == "unfinished"
    assert record.outcome == "cancelled"


async def _call(token: str, spec_version: str, receive: Receive, send: Send) -> None:
    """Run one request through the real app in a task of its own, as a server does."""
    reset_agent_invoker_for_testing(
        AgentInvoker(runtime=PydanticAgentRun(model_factory=lambda: FunctionModel(_answer)))
    )
    request = asyncio.create_task(app(_scope(token, spec_version), receive, send))
    await asyncio.wait_for(request, timeout=30)


async def test_send_that_fails_on_the_first_event_ends_the_run_cancelled() -> None:
    """Spec 2.4: the server's send fails on the first event frame."""
    await _seed(_TENANT_A)
    key = make_rsa_keypair("kid-sse-send-fails")
    token = mint_token(key, sub="op-user", tenant_role="operator", tenant_id=str(_TENANT_A))
    messages = [{"type": "http.request", "body": b'{"input": "go"}', "more_body": False}]

    async def receive() -> dict[str, Any]:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body" and message.get("body"):
            raise OSError("the client went away")

    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        with pytest.raises(ClientDisconnect):
            await _call(token, "2.4", receive, send)

    await _assert_one_cancelled_run(_TENANT_A)


async def test_disconnect_while_an_event_is_sent_ends_the_run_cancelled() -> None:
    """Spec 2.3: the client goes away while the first event frame is sent.

    The send waits and never ends; the server then reports the disconnect,
    and Starlette cancels the send. The run of tenant B's person ends
    cancelled in tenant B.
    """
    await _seed(_TENANT_B)
    key = make_rsa_keypair("kid-sse-send-waits")
    token = mint_token(key, sub="op-user-b", tenant_role="operator", tenant_id=str(_TENANT_B))
    messages = [{"type": "http.request", "body": b'{"input": "go"}', "more_body": False}]
    gone = asyncio.Event()

    async def receive() -> dict[str, Any]:
        if messages:
            return messages.pop(0)
        await gone.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body" and message.get("body"):
            gone.set()
            await asyncio.Event().wait()

    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        await _call(token, "2.3", receive, send)

    await _assert_one_cancelled_run(_TENANT_B)


async def test_stream_read_to_the_end_still_succeeds() -> None:
    """The close after a full stream changes nothing: the run succeeds."""
    await _seed(_TENANT_A)
    key = make_rsa_keypair("kid-sse-full")
    token = mint_token(key, sub="op-user", tenant_role="operator", tenant_id=str(_TENANT_A))
    messages = [{"type": "http.request", "body": b'{"input": "go"}', "more_body": False}]
    frames: list[bytes] = []

    async def receive() -> dict[str, Any]:
        if messages:
            return messages.pop(0)
        await asyncio.Event().wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body":
            frames.append(message.get("body", b""))

    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        await _call(token, "2.3", receive, send)

    assert b"event: final" in b"".join(frames)
    (run,) = await _runs()
    assert run.status == AgentRunStatus.SUCCEEDED.value
