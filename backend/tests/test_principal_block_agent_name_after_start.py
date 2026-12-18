# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A block of an agent's name holds after the start too.

An admin blocks an agent by its name (``agent:<name>``). The checks after
the start compare that name as well as the login id:

* the approve of the agent's request is refused and stores nothing, on the
  service path, on both REST doors and in the console; the request waits,
  and a run by the agent after the unblock runs nothing;
* a block that comes after the approve refuses the run, also at the stop
  signal of the pod, and that refusal is final: a run or a re-run after
  the unblock runs nothing;
* the next step of the agent's running multi-step operation is not sent;
* the check while a call runs (``raise_if_send_refused``) refuses;
* the agent's own wait for the approval stops before the next step;
* the agent's open announcement stream ends.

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
from fastapi import HTTPException
from sqlalchemy import select

from meho_backplane.agent.approval_wait import resume_or_surface_awaiting_approval
from meho_backplane.api.v1.feed import token_liveness
from meho_backplane.auth.jwt import verify_jwt
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import (
    PrincipalBlockedStepError,
    raise_if_send_refused,
    reset_block_cache,
    unblock_principal,
)
from meho_backplane.auth.principal_block_run import tracking_run
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, PrincipalBlock
from meho_backplane.operations import (
    DispatchChild,
    approval_queue,
    register_composite_operation,
    register_typed_operation,
    shutdown_drain,
)
from meho_backplane.operations._secret_values import register_caller_only_fields
from meho_backplane.operations.approval_queue import (
    ApprovalAskerBlockedError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.governed_subops import register_governed_subops
from meho_backplane.ui.routes.approvals.routes import _commit_decision

from . import _agent_block_paths as p
from ._block_order import _block_written_after_the_end_step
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

    if stops:
        with pytest.raises(ApprovalAskerBlockedError):
            await _approve_and_run(request_id)
        assert p.ran == []
        # Nothing is stored: the request waits for a person's decision.
        await _assert_waits_unapproved(request_id)
    else:
        result = await _approve_and_run(request_id)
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
        assert (result.extras or {}).get("error_code") == "principal_blocked", result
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


#: A call whose answer has a field only the caller gets: an approve runs
#: nothing, and the one who asked runs it once (as ``secret.handoff.export``).
_HANDOFF_OP = "vault.sample.handoff"

#: The two blocks that stop the agent.
_STOPPING = [
    pytest.param(p.AGENT, id="the-agent-name"),
    pytest.param(p.AGENT_SUB, id="the-login-id"),
]


def _admin() -> Operator:
    return _reviewer().model_copy(update={"sub": _ADMIN})


async def _unblock(sub: str) -> None:
    admin = _admin()
    await unblock_principal(admin, sub, reason="the agent may work")
    reset_block_cache()


async def _rows(request_id: uuid.UUID, path: str) -> list[dict[str, Any]]:
    """The payloads of the audit rows of *request_id* with *path*."""
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog).where(AuditLog.path == path))).all()
    return [
        dict(row.payload or {})
        for row in rows
        if (row.payload or {}).get("approval_request_id") == str(request_id)
    ]


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_a_refusal_for_a_block_is_final_after_the_unblock(
    world: tuple[httpx.AsyncClient, Any], blocked: str
) -> None:
    ac, key = world
    asked = await p.call(ac, p.agent_token(key), p.UPDATE_OP)
    request_id = uuid.UUID(asked.json()["extras"]["approval_request_id"])
    approved = await _approve(request_id)
    # The block comes after the approve is stored.
    await _block_written_after_the_end_step(_admin(), blocked)
    refused = await resume_dispatch_after_approval(
        operator=_reviewer(), request=approved, params=None
    )
    assert (refused.extras or {}).get("error_code") == "principal_blocked", refused
    await _unblock(blocked)

    rerun = await ac.post(
        f"/api/v1/approvals/{request_id}/rerun", json={}, headers=p.auth(p.agent_token(key))
    )

    assert rerun.status_code == 409, rerun.text
    assert "asker_blocked" in rerun.text
    assert p.ran == []
    stored = await _stored(request_id)
    assert (stored.resume_result or {})["extras"]["error_code"] == "principal_blocked"
    assert stored.rerun_count == 0
    assert [row.get("refusal") for row in await _rows(request_id, "approval.rerun")] == [
        "asker_blocked"
    ]


async def _handoff(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    p.ran.append((_HANDOFF_OP, dict(params)))
    return {"handoff": "h-madeup", "status": "made"}


async def _ask_handoff(ac: httpx.AsyncClient, key: Any) -> uuid.UUID:
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_HANDOFF_OP,
        handler=_handoff,
        summary="Sample handoff.",
        description="Sample handoff.",
        parameter_schema={"type": "object", "properties": {"name": {"type": "string"}}},
        when_to_use=None,
        safety_level="caution",
        embedding_service=p._embedding(),
    )
    register_caller_only_fields(_HANDOFF_OP, ("handoff",))
    asked = await p.call(ac, p.agent_token(key), _HANDOFF_OP)
    assert asked.json()["status"] == "awaiting_approval", asked.text
    return uuid.UUID(asked.json()["extras"]["approval_request_id"])


async def _approve(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=_reviewer(), params=None)
        await session.commit()
    return request


async def _run_handoff(ac: httpx.AsyncClient, key: Any, request_id: uuid.UUID) -> httpx.Response:
    body = {
        "connector_id": p.CONNECTOR_ID,
        "op_id": _HANDOFF_OP,
        "params": {"name": "one"},
        "run_approved_request": str(request_id),
    }
    return await ac.post(p.CALL_ROUTE, json=body, headers=p.auth(p.agent_token(key)))


async def _assert_waits_unapproved(request_id: uuid.UUID) -> None:
    """The request is pending and holds no decision and no run result."""
    stored = await _stored(request_id)
    assert stored.status == "pending"
    assert stored.decided_at is None
    assert stored.resumed_at is None


async def _assert_not_run_after_the_unblock(
    ac: httpx.AsyncClient, key: Any, request_id: uuid.UUID, blocked: str
) -> None:
    """After the unblock, the agent's run of the request that waits runs nothing."""
    await _unblock(blocked)
    ran = await _run_handoff(ac, key, request_id)
    assert ran.json()["status"] != "ok", ran.text
    assert p.ran == []
    await _assert_waits_unapproved(request_id)


async def _console_approve(request_id: uuid.UUID) -> ApprovalRequest:
    """The approve of the web console, with the session's own sign-in."""
    return await _commit_decision(
        operator=_reviewer(), request_id=request_id, decision="approved", reason="checked"
    )


async def _assert_refused_for_good(
    ac: httpx.AsyncClient, key: Any, request_id: uuid.UUID, blocked: str
) -> None:
    """The stored refusal and its audit row; after the unblock the agent's run runs nothing."""
    stored = await _stored(request_id)
    assert stored.resumed_at is not None
    assert (stored.resume_result or {})["extras"]["error_code"] == "principal_blocked"
    assert [row.get("result_status") for row in await _rows(request_id, "approval.resume")] == [
        "principal_blocked"
    ]
    await _unblock(blocked)
    ran = await _run_handoff(ac, key, request_id)
    assert ran.json()["status"] == "denied", ran.text
    rerun = await ac.post(
        f"/api/v1/approvals/{request_id}/rerun", json={}, headers=p.auth(p.agent_token(key))
    )
    assert rerun.status_code == 409, rerun.text
    assert "asker_blocked" in rerun.text
    assert [row.get("refusal") for row in await _rows(request_id, "approval.rerun")] == [
        "asker_blocked"
    ]
    assert p.ran == []


@pytest.mark.parametrize(("blocked", "stops"), _BLOCKS)
async def test_the_approve_of_a_waiting_request_of_a_blocked_agent_is_refused(
    world: tuple[httpx.AsyncClient, Any], blocked: str | None, stops: bool
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _block(ac, key, blocked)

    if stops:
        assert blocked is not None
        with pytest.raises(ApprovalAskerBlockedError):
            await _approve(request_id)
        await _assert_not_run_after_the_unblock(ac, key, request_id, blocked)
    else:
        result = await resume_dispatch_after_approval(
            operator=_reviewer(), request=await _approve(request_id), params=None
        )
        assert result.status == "waiting_for_requester", result
        assert (await _stored(request_id)).resumed_at is None
        ran = await _run_handoff(ac, key, request_id)
        assert ran.json()["status"] == "ok", ran.text
        assert p.ran == [(_HANDOFF_OP, {"name": "one"})]


@pytest.mark.parametrize(("blocked", "stops"), _BLOCKS)
async def test_the_console_approve_of_a_waiting_request_of_a_blocked_agent_is_refused(
    world: tuple[httpx.AsyncClient, Any], blocked: str | None, stops: bool
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _block(ac, key, blocked)

    if stops:
        assert blocked is not None
        with pytest.raises(HTTPException) as caught:
            await _console_approve(request_id)
        # The console shows this text as the banner of the request window.
        assert caught.value.status_code == 409
        assert caught.value.detail == (
            "The login that asked is blocked, so this request is not approved. "
            "It waits: approve it when the block is lifted, or reject it."
        )
        await _assert_not_run_after_the_unblock(ac, key, request_id, blocked)
    else:
        approval = await _console_approve(request_id)
        assert approval.status == "approved"
        assert (await _stored(request_id)).resumed_at is None


@pytest.mark.parametrize(("blocked", "stops"), _BLOCKS)
async def test_the_agents_own_wait_stops_before_the_next_step(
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
    await _approve(uuid.UUID(asked.json()["extras"]["approval_request_id"]))
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")

    answer = await resume_or_surface_awaiting_approval(
        operator=agent,
        call_arguments={
            "connector_id": p.CONNECTOR_ID,
            "op_id": _TWO_READS,
            "params": {"name": "one"},
            "target": None,
        },
        awaiting_envelope=asked.json(),
        timeout_seconds=2.0,
    )

    if stops:
        assert _STEPS == ["first"]
        assert answer["status"] == "denied", answer
        assert answer["extras"]["error_code"] == "principal_blocked", answer
    else:
        assert _STEPS == ["first", "second"]
        assert answer["status"] == "ok", answer


@pytest.mark.parametrize(("blocked", "stops"), _BLOCKS)
async def test_the_agents_announcement_stream_ends_on_a_block(
    world: tuple[httpx.AsyncClient, Any], blocked: str | None, stops: bool
) -> None:
    ac, key = world
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    liveness = token_liveness(agent)
    assert await liveness.alive()

    await _block(ac, key, blocked)

    assert await liveness.alive() is not stops


@pytest.mark.parametrize("blocked", _STOPPING)
@pytest.mark.parametrize("door", ["approve", "decide"])
async def test_a_rest_approve_of_a_blocked_agents_request_is_refused_and_stores_nothing(
    world: tuple[httpx.AsyncClient, Any], blocked: str, door: str
) -> None:
    """409 ``principal_blocked`` on both REST doors; with no run at all, the request waits."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _block(ac, key, blocked)
    body: dict[str, Any] = (
        {"params": {"name": "one"}} if door == "approve" else {"decision": "approved"}
    )

    refused = await ac.post(
        f"/api/v1/approvals/{request_id}/{door}",
        json=body,
        headers=p.auth(p.person_token(key, "reviewer-person")),
    )

    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"].startswith("principal_blocked: "), refused.text
    assert [row.status_code for row in await _door_rows(request_id, door)] == [409]
    # The work stops here: no resume call. After the unblock nothing runs.
    await _assert_not_run_after_the_unblock(ac, key, request_id, blocked)


async def _door_rows(request_id: uuid.UUID, door: str) -> list[AuditLog]:
    """The audit rows of the REST approve door of *request_id*."""
    path = f"/api/v1/approvals/{request_id}/{door}"
    async with get_sessionmaker()() as session:
        return list((await session.scalars(select(AuditLog).where(AuditLog.path == path))).all())


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_a_block_after_the_approve_of_a_waiting_request_ends_it_for_good(
    world: tuple[httpx.AsyncClient, Any], blocked: str
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    approved = await _approve(request_id)
    await _block_written_after_the_end_step(_admin(), blocked)

    result = await resume_dispatch_after_approval(
        operator=_reviewer(), request=approved, params=None
    )

    assert (result.status, (result.extras or {}).get("error_code")) == (
        "denied",
        "principal_blocked",
    ), result
    await _assert_refused_for_good(ac, key, request_id, blocked)


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_at_the_stop_signal_a_block_after_the_approve_ends_it_for_good(
    world: tuple[httpx.AsyncClient, Any], blocked: str
) -> None:
    """The stop signal comes after the approve and the block: the refusal is stored."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    approved = await _approve(request_id)
    await _block_written_after_the_end_step(_admin(), blocked)
    shutdown_drain.begin_drain()
    try:
        result = await resume_dispatch_after_approval(
            operator=_reviewer(), request=approved, params=None
        )
    finally:
        shutdown_drain.reset_drain_state()

    assert (result.extras or {}).get("error_code") == "principal_blocked", result
    await _assert_refused_for_good(ac, key, request_id, blocked)


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_a_stop_signal_and_a_block_during_the_run_checks_store_the_refusal(
    world: tuple[httpx.AsyncClient, Any], blocked: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stop and the block come during the checks of the run, ahead of its claim."""
    ac, key = world
    asked = await p.call(ac, p.agent_token(key), p.UPDATE_OP)
    request_id = uuid.UUID(asked.json()["extras"]["approval_request_id"])
    approved = await _approve(request_id)
    check_targets = approval_queue.refuse_resume_if_target_changed

    async def _block_and_stop_after_the_target_check(operator: Any, request: Any) -> Any:
        targets = await check_targets(operator, request)
        await _block_written_after_the_end_step(_admin(), blocked)
        reset_block_cache()
        shutdown_drain.begin_drain()
        return targets

    monkeypatch.setattr(
        approval_queue, "refuse_resume_if_target_changed", _block_and_stop_after_the_target_check
    )
    try:
        result = await resume_dispatch_after_approval(
            operator=_reviewer(), request=approved, params=None
        )
    finally:
        shutdown_drain.reset_drain_state()

    assert (result.extras or {}).get("error_code") == "principal_blocked", result
    assert p.ran == []
    stored = await _stored(request_id)
    assert (stored.resume_result or {})["extras"]["error_code"] == "principal_blocked"


async def _block_in_tenant_b(ac: httpx.AsyncClient, key: Any, block: str) -> None:
    """Write the block of the case, seen from tenant B."""
    if block == "name-in-b":
        # The route refuses a tenant admin of B a block of tenant A's agent
        # name (422), so the row is stored as a block of B left behind.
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
        return
    sub, admin = {
        "login-id-in-b": (p.AGENT_SUB, p.person_token(key, "admin-b", tenant=p.TENANT_B)),
        "name-everywhere-from-b": (
            p.AGENT,
            p.person_token(key, "platform-admin", tenant=p.TENANT_B, platform_admin=True),
        ),
    }[block]
    created = await p.block(ac, admin, sub)
    assert created.status_code == 201, created.text


@pytest.mark.parametrize(
    ("block", "stops"),
    [
        pytest.param("name-in-b", False, id="a-block-of-the-name-in-tenant-b"),
        pytest.param("login-id-in-b", False, id="a-block-of-the-login-id-in-tenant-b"),
        pytest.param("name-everywhere-from-b", True, id="a-block-of-the-name-everywhere"),
    ],
)
async def test_a_block_in_tenant_b_stops_the_approved_run_in_tenant_a_only_when_it_holds_there(
    world: tuple[httpx.AsyncClient, Any], block: str, stops: bool
) -> None:
    """The agent of tenant A asks; a person of A approves through the REST route."""
    ac, key = world
    asked = await p.call(ac, p.agent_token(key), p.UPDATE_OP)
    assert asked.json()["status"] == "awaiting_approval", asked.text
    request_id = uuid.UUID(asked.json()["extras"]["approval_request_id"])
    await _block_in_tenant_b(ac, key, block)

    approved = await ac.post(
        f"/api/v1/approvals/{request_id}/approve",
        json={"params": {"name": "one"}},
        headers=p.auth(p.person_token(key, "reviewer-person")),
    )

    if stops:
        assert approved.status_code == 409, approved.text
        assert approved.json()["detail"].startswith("principal_blocked: "), approved.text
        assert p.ran == []
        await _assert_waits_unapproved(request_id)
    else:
        assert approved.status_code == 200, approved.text
        assert approved.json()["dispatch_status"] == "ok", approved.text
        assert p.ran == [(p.UPDATE_OP, {"name": "one"})]
