# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A block of an agent's name holds on a hosted run that a person started.

On such a run the person stays the login (``sub``) and the hosted agent is
the bound actor (``actor_delegation``). An admin blocks the agent by its
name (``agent:<name>``). What these tests check:

* the run stops at its next tool call and model request;
* an operation call of the run is refused and runs nothing;
* a request the run asked for is not approved, and an approved one does
  not run;
* the person's own work, with no agent acting, is not refused;
* a block in tenant B does not stop the run in tenant A;
* a block list that cannot be read stops the run (fail closed).

The tests use the real app, signed stand-in tokens, the real block route
and the real dispatcher (the helpers of ``test_principal_block_agent_paths.py``).
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest

from meho_backplane.agent.principal_block_gate import PrincipalBlockedRunError, _stop_if_blocked
from meho_backplane.auth.delegation import actor_delegation, delegated_operator
from meho_backplane.auth.jwt import verify_jwt
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import PrincipalBlockUnavailableError, reset_block_cache
from meho_backplane.auth.principal_block_agents import acting_agent_name
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, PrincipalBlock
from meho_backplane.operations import dispatch
from meho_backplane.operations.approval_queue import (
    ApprovalAskerBlockedError,
    approve_request,
    asker_agent_name,
    resume_dispatch_after_approval,
)

from . import _agent_block_paths as p
from .test_principal_block_agent_paths import _env, world

__all__ = ["_env", "world"]

pytestmark = pytest.mark.asyncio

_ADMIN = "admin-person"
_PERSON = "delegating-person"
_BLOCKED_TEXT = "This login is blocked in MEHO. Ask an admin."


async def _person(key: Any, tenant: uuid.UUID = p.TENANT_A) -> Operator:
    """The operator of a hosted run a person started, as the run narrows it."""
    token = p.person_token(key, _PERSON, tenant=tenant, role=TenantRole.OPERATOR)
    operator = await verify_jwt(authorization=f"Bearer {token}")
    assert operator.principal_kind is PrincipalKind.USER
    return delegated_operator(operator)


async def _block(ac: httpx.AsyncClient, key: Any, sub: str = p.AGENT) -> None:
    created = await p.block(ac, p.person_token(key, _ADMIN), sub)
    assert created.status_code == 201, created.text


def _reviewer() -> Operator:
    return Operator(
        sub="reviewer-person",
        name="Reviewer",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=p.TENANT_A,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        web_session=True,
        token_checked=True,
    )


async def _call(person: Operator, op_id: str) -> Any:
    with actor_delegation(p.AGENT):
        return await dispatch(
            operator=person,
            connector_id=p.CONNECTOR_ID,
            op_id=op_id,
            target=None,
            params={"name": "one"},
        )


async def _stored(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    return row


# ---------------------------------------------------------------------------
# Which agent name a check compares
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("actor", "expected"),
    [
        pytest.param(None, None, id="person-on-their-own"),
        pytest.param("agent:helper", "agent:helper", id="person-with-acting-agent"),
        pytest.param("helper", None, id="actor-not-an-agent-name"),
        pytest.param("Agent:helper", None, id="actor-wrong-letter-case"),
    ],
)
async def test_acting_agent_name_of_a_person(
    world: tuple[httpx.AsyncClient, Any], actor: str | None, expected: str | None
) -> None:
    _, key = world
    person = await _person(key)
    if actor is None:
        assert acting_agent_name(person) is None
        return
    with actor_delegation(actor):
        assert acting_agent_name(person) == expected


async def test_acting_agent_name_of_an_agent_token_is_its_own_name(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    _, key = world
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    with actor_delegation("agent:someone-else"):
        assert acting_agent_name(agent) == p.AGENT


# ---------------------------------------------------------------------------
# The hosted run
# ---------------------------------------------------------------------------


async def test_the_run_a_person_started_stops_when_its_agent_is_blocked(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = world
    person = await _person(key)
    with actor_delegation(p.AGENT):
        await _stop_if_blocked(person, "call_operation")
    await _block(ac, key)

    for step in ("call_operation", "model_request"):
        with actor_delegation(p.AGENT), pytest.raises(PrincipalBlockedRunError) as refused:
            await _stop_if_blocked(person, step)
        assert refused.value.status_code == 403
        assert _BLOCKED_TEXT in str(refused.value)


async def test_the_persons_own_work_is_not_refused_by_the_agents_block(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = world
    person = await _person(key)
    await _block(ac, key)

    await _stop_if_blocked(person, "call_operation")
    result = await dispatch(
        operator=person, connector_id=p.CONNECTOR_ID, op_id=p.READ_OP, target=None, params={}
    )

    assert result.extras.get("error_code") != "principal_blocked", result


async def test_a_block_of_another_agent_does_not_stop_the_run(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = world
    other_short = f"other-{uuid.uuid4().hex[:8]}"
    async with get_sessionmaker()() as session:
        session.add(p.agent_row(p.TENANT_A, other_short))
        await session.commit()
    await _block(ac, key, f"agent:{other_short}")

    with actor_delegation(p.AGENT):
        await _stop_if_blocked(await _person(key), "call_operation")


async def test_a_block_in_tenant_b_does_not_stop_the_run_in_tenant_a(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    _, key = world
    # The route refuses a tenant admin of B a block of tenant A's agent name,
    # so the row is stored as a block of B left behind.
    async with get_sessionmaker()() as session:
        session.add(
            PrincipalBlock(
                sub=p.AGENT,
                scope=str(p.TENANT_B),
                tenant_id=p.TENANT_B,
                reason="stop it",
                blocked_by_sub="admin-b",
            )
        )
        await session.commit()
    reset_block_cache()

    person_a, person_b = await _person(key), await _person(key, p.TENANT_B)

    with actor_delegation(p.AGENT):
        await _stop_if_blocked(person_a, "call_operation")
        with pytest.raises(PrincipalBlockedRunError):
            await _stop_if_blocked(person_b, "call_operation")


async def test_the_run_stops_when_the_block_list_cannot_be_read(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, key = world
    person = await _person(key)

    async def _unreadable(_max_age: float) -> Any:
        raise PrincipalBlockUnavailableError("made-up read error")

    monkeypatch.setattr("meho_backplane.auth.principal_block._entries", _unreadable)

    with actor_delegation(p.AGENT), pytest.raises(PrincipalBlockedRunError) as refused:
        await _stop_if_blocked(person, "model_request")
    assert refused.value.status_code == 503


# ---------------------------------------------------------------------------
# Operation calls of the run
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "op_id",
    [pytest.param(p.READ_OP, id="safe"), pytest.param(p.UPDATE_OP, id="caution")],
)
async def test_an_operation_call_of_the_run_is_refused_and_runs_nothing(
    world: tuple[httpx.AsyncClient, Any], op_id: str
) -> None:
    ac, key = world
    person = await _person(key)
    await _block(ac, key)

    result = await _call(person, op_id)

    assert result.status == "denied", result
    assert result.extras["error_code"] == "principal_blocked"
    assert p.ran == []


# ---------------------------------------------------------------------------
# A request the run asked for
# ---------------------------------------------------------------------------


async def _ask(key: Any) -> uuid.UUID:
    asked = await _call(await _person(key), p.UPDATE_OP)
    assert asked.status == "awaiting_approval", asked
    request = await _stored(uuid.UUID(str(asked.extras["approval_request_id"])))
    assert request.principal_sub == _PERSON
    assert request.principal_act == p.AGENT
    assert asker_agent_name(request) == p.AGENT
    return request.id


async def test_a_request_the_run_asked_for_is_not_approved_while_its_agent_is_blocked(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = world
    request_id = await _ask(key)
    await _block(ac, key)

    async with get_sessionmaker()() as session:
        with pytest.raises(ApprovalAskerBlockedError):
            await approve_request(session, request_id, operator=_reviewer(), params=None)
        await session.rollback()

    assert (await _stored(request_id)).status == "pending"
    assert p.ran == []


async def test_an_approved_request_of_the_run_does_not_run_once_its_agent_is_blocked(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = world
    request_id = await _ask(key)
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=_reviewer(), params=None)
        await session.commit()
    await _block(ac, key)

    result = await resume_dispatch_after_approval(
        operator=_reviewer(), request=request, params=None
    )

    assert result.status != "ok", result
    assert p.ran == []
    assert (await _stored(request_id)).resumed_at is not None


async def test_a_person_request_with_no_acting_agent_has_no_agent_name(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    _, key = world
    asked = await dispatch(
        operator=await _person(key),
        connector_id=p.CONNECTOR_ID,
        op_id=p.UPDATE_OP,
        target=None,
        params={"name": "one"},
    )
    assert asked.status == "awaiting_approval", asked
    request = await _stored(uuid.UUID(str(asked.extras["approval_request_id"])))

    assert request.principal_act is None
    assert asker_agent_name(request) is None
