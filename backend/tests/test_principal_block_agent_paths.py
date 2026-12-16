# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A block of an agent by its name holds on the operation call and on agent runs.

Each test uses the real app, signed stand-in tokens, the real block route
and the real call route ``POST /api/v1/operations/call``. What these tests
check:

* An operation call of a blocked agent gets 403 and runs nothing: a safe
  read, a caution update, and the agent's call of its own request again.
* After an unblock by the name, the token in use runs a safe read.
* A scheduled run of the agent is refused at its sign-in.
* An operation call of a runbook step of the agent is refused by the
  dispatcher.
* A hosted agent run of the agent stops at its next tool call and model
  request.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from fastapi import HTTPException
from httpx import ASGITransport
from pydantic import SecretStr

from meho_backplane.agent.invocation import AgentInvoker
from meho_backplane.agent.principal_block_gate import PrincipalBlockedRunError, _stop_if_blocked
from meho_backplane.auth.jwt import clear_jwks_cache, verify_jwt
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.auth.principal_block import reset_block_cache
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.main import app
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.settings import get_settings

from . import _agent_block_paths as p
from ._agent_grants import give_read_everything
from ._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mock_discovery_and_jwks,
    public_jwks,
)

pytestmark = pytest.mark.asyncio

_ADMIN = "admin-person"


def _clear() -> None:
    for clear in (get_settings.cache_clear, clear_jwks_cache, reset_block_cache, clear_registry):
        clear()
    reset_dispatcher_caches()
    p.ran.clear()


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    _clear()
    yield
    _clear()


@pytest.fixture
async def world() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    key = make_rsa_keypair("kid-agent-paths")
    await p.seed()
    # An agent with no grant is refused. With this grant a safe call runs
    # and a caution call waits for a person.
    await give_read_everything(p.TENANT_A, p.AGENT)
    await p.register_ops()
    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


async def _blocked_by_name(ac: httpx.AsyncClient, key: Any) -> None:
    created = await p.block(ac, p.person_token(key, _ADMIN))
    assert created.status_code == 201, created.text


async def _agent_operator(key: Any) -> Operator:
    """The operator MEHO reads from the agent's token, before the block."""
    operator = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    assert (operator.principal_kind, operator.client_id) == (PrincipalKind.AGENT, p.AGENT)
    return operator


@pytest.mark.parametrize(
    "op_id",
    [pytest.param(p.READ_OP, id="row-2-safe"), pytest.param(p.UPDATE_OP, id="row-3-caution")],
)
async def test_operation_call_of_the_blocked_agent_gets_403_and_runs_nothing(
    world: tuple[httpx.AsyncClient, Any], op_id: str
) -> None:
    ac, key = world
    old = p.agent_token(key)
    await _blocked_by_name(ac, key)

    refused = await p.call(ac, old, op_id)

    assert p.is_blocked(refused), refused.text
    assert p.ran == []


async def test_agent_sending_its_own_waiting_request_again_gets_403(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    """Row 12."""
    ac, key = world
    token = p.agent_token(key)
    asked = await p.call(ac, token, p.UPDATE_OP)
    assert asked.status_code == 200, asked.text
    assert asked.json()["status"] == "awaiting_approval", asked.text
    await _blocked_by_name(ac, key)

    again = await p.call(ac, token, p.UPDATE_OP)

    assert p.is_blocked(again), again.text
    assert p.ran == []


async def test_unblock_by_name_lets_the_token_in_use_run_a_safe_operation(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    """Row 19."""
    ac, key = world
    old = p.agent_token(key)
    await _blocked_by_name(ac, key)
    assert p.is_blocked(await p.call(ac, old))
    removed = await p.unblock(ac, p.person_token(key, _ADMIN))
    assert removed.status_code == 200, removed.text

    ran = await p.call(ac, old)

    assert ran.status_code == 200, ran.text
    assert ran.json()["status"] == "ok", ran.text
    assert p.ran == [(p.READ_OP, {"name": "one"})]


async def test_scheduled_run_of_the_blocked_agent_is_refused_at_its_sign_in(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Row 24: a scheduled run signs in with the agent's own token."""
    ac, key = world
    monkeypatch.setattr(
        "meho_backplane.agent.invocation.get_client_credentials_token",
        AsyncMock(return_value=p.agent_token(key)),
    )
    await _blocked_by_name(ac, key)

    with pytest.raises(HTTPException) as refused:
        await AgentInvoker()._authenticate_scheduled_agent(
            "nightly",
            agent_client_id=p.AGENT,
            agent_client_secret=SecretStr("made-up-secret"),
            settings=get_settings(),
        )

    assert refused.value.status_code == 403
    assert "principal_blocked" in str(refused.value.detail)


async def test_runbook_step_call_of_the_blocked_agent_is_refused_by_the_dispatcher(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    """Row 25: a runbook step runs its operation through the dispatcher."""
    ac, key = world
    agent = await _agent_operator(key)
    await _blocked_by_name(ac, key)

    result = await dispatch(
        operator=agent, connector_id=p.CONNECTOR_ID, op_id=p.READ_OP, target=None, params={}
    )

    assert result.status == "denied", result
    assert result.extras["error_code"] == "principal_blocked"
    assert p.ran == []


async def test_hosted_agent_run_stops_at_its_next_tool_call_and_model_request(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = world
    agent = await _agent_operator(key)
    await _stop_if_blocked(agent, "call_operation")
    await _blocked_by_name(ac, key)

    for step in ("call_operation", "model_request"):
        with pytest.raises(PrincipalBlockedRunError) as refused:
            await _stop_if_blocked(agent, step)
        assert refused.value.status_code == 403
        assert "This login is blocked in MEHO. Ask an admin." in str(refused.value)
