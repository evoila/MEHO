# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A block of an agent's name holds after the start too.

An admin blocks an agent by its name (``agent:<name>``). The checks after
the start compare that name as well as the login id:

* the approved run of the agent's request runs nothing;
* the next step of the agent's running multi-step operation is not sent;
* the check while a call runs (``raise_if_send_refused``) refuses.

The controls: an agent that is not blocked, and a block of another agent's
name, change nothing; a block of the login id refuses as before.

The tests use the real app, signed stand-in tokens, the real block route
and the real call route (the helpers of
``test_principal_block_agent_paths.py``). A person approves through the
approval service that the console and the REST route call.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import (
    PrincipalBlockedStepError,
    raise_if_send_refused,
    reset_block_cache,
)
from meho_backplane.auth.principal_block_run import tracking_run
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import DispatchChild, register_composite_operation
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.governed_subops import register_governed_subops

from . import _agent_block_paths as p
from .test_principal_block_agent_paths import _env, world

__all__ = ["_env", "world"]

_OTHER_SHORT = f"other-{uuid.uuid4().hex[:8]}"
_OTHER = f"agent:{_OTHER_SHORT}"
_TWO_READS = "vault.sample.two_reads"
_ADMIN = "admin-person"

#: The block of each case: who is blocked, and whether the agent's work stops.
_BLOCKS = [
    pytest.param(p.AGENT, True, id="the-agent-name"),
    pytest.param(p.AGENT_SUB, True, id="the-login-id"),
    pytest.param(_OTHER, False, id="another-agent-name"),
    pytest.param(None, False, id="no-block"),
]

#: The steps the multi-step operation sent.
_STEPS: list[str] = []
#: What the multi-step operation blocks between its two steps.
_BLOCK_BETWEEN: list[str] = []


async def _block(ac: httpx.AsyncClient, key: Any, sub: str | None) -> None:
    if sub is None:
        return
    if sub == _OTHER:
        async with get_sessionmaker()() as session:
            session.add(p.agent_row(p.TENANT_A, _OTHER_SHORT))
            await session.commit()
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


async def _approve_and_run(request_id: uuid.UUID) -> Any:
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=_reviewer(), params=None)
        await session.commit()
    return await resume_dispatch_after_approval(operator=_reviewer(), request=request, params=None)


async def _stored(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    return row


@pytest.mark.parametrize(("blocked", "stops"), _BLOCKS)
async def test_the_approved_run_of_an_agent_blocked_by_name_runs_nothing(
    world: tuple[httpx.AsyncClient, Any], blocked: str | None, stops: bool
) -> None:
    ac, key = world
    asked = await p.call(ac, p.agent_token(key), p.UPDATE_OP)
    assert asked.json()["status"] == "awaiting_approval", asked.text
    request_id = uuid.UUID(asked.json()["extras"]["approval_request_id"])
    await _block(ac, key, blocked)

    result = await _approve_and_run(request_id)

    stored = await _stored(request_id)
    if stops:
        assert (result.status, (result.extras or {}).get("error_code")) == (
            "denied",
            "principal_blocked",
        ), result
        assert p.ran == []
        # The request is used: its run is refused, and the refusal is its stored result.
        assert stored.resumed_at is not None
        assert (stored.resume_result or {})["extras"]["error_code"] == "principal_blocked"
    else:
        assert result.status == "ok", result
        assert p.ran == [(p.UPDATE_OP, {"name": "one"})]


async def _step(operator: Any, target: Any, name: str) -> Any:
    async def _send() -> dict[str, Any]:
        _STEPS.append(name)
        return {"done": True}

    sent = await run_governed_subop(
        operator=operator,
        connector_id=p.CONNECTOR_ID,
        op_id=p.READ_OP,
        safety_level="safe",
        requires_approval=False,
        target=target,
        params={"name": name},
        call=_send,
    )
    return sent.stopped


async def two_reads(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: DispatchChild
) -> Any:
    """Send a step, let the admin block, then send the next step."""
    del params, dispatch_child
    stopped = await _step(operator, target, "first")
    if stopped is not None:
        return stopped
    for hook in _BLOCK_BETWEEN:
        await _between(hook)
    stopped = await _step(operator, target, "second")
    return {"done": True} if stopped is None else stopped


async def _between(sub: str) -> None:
    from meho_backplane.auth.principal_block import block_principal

    admin = _reviewer().model_copy(update={"sub": _ADMIN})
    await block_principal(admin, sub, "stop it")


async def _register_two_reads() -> None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.0] * 384
    embedding.encode.return_value = [[0.0] * 384]
    embedding.dimension = 384
    await register_composite_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_TWO_READS,
        handler=two_reads,
        summary="Two reads.",
        description="Two reads, one after the other.",
        parameter_schema={"type": "object", "properties": {"name": {"type": "string"}}},
        when_to_use=None,
        safety_level="safe",
        requires_approval=False,
        embedding_service=embedding,
        effect="read",
        credential="none",
        caller_address=False,
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        changes_rights=False,
    )
    register_governed_subops(
        composite_op_id=_TWO_READS, connector_id=p.CONNECTOR_ID, sub_op_ids=(p.READ_OP,)
    )


@pytest.mark.parametrize(("blocked", "stops"), _BLOCKS)
async def test_the_next_step_after_a_block_by_name_is_not_sent(
    world: tuple[httpx.AsyncClient, Any], blocked: str | None, stops: bool
) -> None:
    ac, key = world
    await _register_two_reads()
    if blocked == _OTHER:
        async with get_sessionmaker()() as session:
            session.add(p.agent_row(p.TENANT_A, _OTHER_SHORT))
            await session.commit()
    _STEPS.clear()
    _BLOCK_BETWEEN.clear()
    if blocked is not None:
        _BLOCK_BETWEEN.append(blocked)
    asked = await p.call(ac, p.agent_token(key), _TWO_READS)
    assert asked.json()["status"] == "awaiting_approval", asked.text

    result = await _approve_and_run(uuid.UUID(asked.json()["extras"]["approval_request_id"]))

    if stops:
        assert _STEPS == ["first"]
        assert result.status == "denied", result
    else:
        assert _STEPS == ["first", "second"]
        assert result.status == "ok", result


@pytest.mark.parametrize(("blocked", "stops"), _BLOCKS)
async def test_the_check_while_a_call_runs_reads_the_agent_name(
    world: tuple[httpx.AsyncClient, Any], blocked: str | None, stops: bool
) -> None:
    ac, key = world
    await _block(ac, key, blocked)
    reset_block_cache()

    with tracking_run(is_step=False, login=(p.AGENT_SUB, p.TENANT_A), agent_name=p.AGENT):
        if stops:
            with pytest.raises(PrincipalBlockedStepError):
                await raise_if_send_refused()
        else:
            await raise_if_send_refused()
