# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The block of a login ends every approved request of that login that has not run.

An admin blocks a login by its id, or an agent by its name. The block ends
each approved request of that login that has not run, also one that waits
for the one who asked: the stored run result is the refusal for a block,
with one audit row. So after the block is lifted:

* the fetch by the one who asked runs nothing, and a re-run answers 409
  ``asker_blocked``;
* the agent's own wait, which returned at a stop signal of the pod, finds
  the request ended.

The controls: a block of another agent's name leaves the request approved,
and its fetch runs; a request whose claim is taken is left alone; the
block answers 201 also when one request cannot be ended, and the log names
that request.

The tests use the real app, signed stand-in tokens, the real block and
unblock routes and the real call route (the helpers of
``test_principal_block_agent_paths.py``). A person approves through the
approval service that the console and the REST route call.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from structlog.testing import capture_logs

from meho_backplane.agent.approval_wait import (
    _resume_approved_or_already_resumed,
    resume_or_surface_awaiting_approval,
)
from meho_backplane.auth import principal_block
from meho_backplane.auth.jwt import verify_jwt
from meho_backplane.auth.principal_block import is_principal_blocked
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations import approval_queue, shutdown_drain
from meho_backplane.operations.approval_queue import (
    ApprovalAskerBlockedError,
    approve_request,
    claim_resume,
    resume_dispatch_after_approval,
)

from . import _agent_block_paths as p
from .test_principal_block_agent_name_after_start import (
    _ADMIN,
    _HANDOFF_OP,
    _OTHER,
    _approve,
    _ask_handoff,
    _assert_refused_for_good,
    _block,
    _reviewer,
    _rows,
    _run_handoff,
    _stored,
    _unblock,
)
from .test_principal_block_agent_paths import _env, world

__all__ = ["_env", "world"]

#: The text of a refused connection, with a database host in it.
_HOST = "db.example.test"
_REFUSED_CONNECTION = f'connection to server at "{_HOST}", port 5432 failed'


async def _assert_the_block_holds(ac: httpx.AsyncClient, key: Any) -> None:
    refused = await p.read(ac, p.agent_token(key))
    assert refused.status_code == 403, refused.text
    assert "principal_blocked" in refused.text


def _assert_no_error_text(logs: list[dict[str, Any]]) -> None:
    """No log line of the block holds the error's text or its traceback."""
    assert [e["event"] for e in logs if e.get("exc_info") or _HOST in str(e)] == []


async def _end_rows(request_id: Any) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = (
            await session.scalars(select(AuditLog).where(AuditLog.path == "approval.resume"))
        ).all()
    return [r for r in rows if (r.payload or {}).get("approval_request_id") == str(request_id)]


async def _blocked_by_another_process(sub: str) -> None:
    """The block row of another MEHO process: this process's copy of the list is not reset."""
    admin = _reviewer().model_copy(update={"sub": _ADMIN})
    values = {
        "sub": sub,
        "scope": str(p.TENANT_A),
        "tenant_id": p.TENANT_A,
        "reason": "left the team",
        "blocked_by_sub": _ADMIN,
        "blocked_at": datetime.now(UTC),
    }
    await principal_block._write_block(admin, values, ("POST", principal_block._REST_ROUTE))


#: The two blocks that stop the agent: its name and its login id.
_STOPPING = [
    pytest.param(p.AGENT, id="the-agent-name"),
    pytest.param(p.AGENT_SUB, id="the-login-id"),
]


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_a_block_after_the_approve_ends_a_request_that_waits_for_the_asker(
    world: tuple[httpx.AsyncClient, Any], blocked: str
) -> None:
    """The approve, the block, the unblock, then the fetch by the one who asked: nothing runs."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)

    await _block(ac, key, blocked)

    await _assert_refused_for_good(ac, key, request_id, blocked)


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_the_agents_wait_at_a_stop_signal_finds_the_request_ended_after_the_unblock(
    world: tuple[httpx.AsyncClient, Any], blocked: str
) -> None:
    """The approve, the block, a stop signal while the agent waits, the unblock: nothing runs."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    awaiting = {
        "status": "awaiting_approval",
        "op_id": _HANDOFF_OP,
        "extras": {"approval_request_id": str(request_id)},
    }
    # The agent's login as its run holds it, read while it is not blocked.
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    await _approve(request_id)
    await _block(ac, key, blocked)
    shutdown_drain.begin_drain()
    try:
        answer = await resume_or_surface_awaiting_approval(
            operator=agent,
            call_arguments={
                "connector_id": p.CONNECTOR_ID,
                "op_id": _HANDOFF_OP,
                "params": {"name": "one"},
                "target": None,
            },
            awaiting_envelope=awaiting,
            timeout_seconds=2.0,
        )
    finally:
        shutdown_drain.reset_drain_state()

    assert answer["status"] != "ok", answer
    await _assert_refused_for_good(ac, key, request_id, blocked)


async def test_a_block_of_another_agents_name_leaves_the_request_approved(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)

    await _block(ac, key, _OTHER)

    stored = await _stored(request_id)
    assert stored.resumed_at is None
    assert stored.resume_result is None
    ran = await _run_handoff(ac, key, request_id)
    assert ran.json()["status"] == "ok", ran.text
    assert len(p.ran) == 1


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_a_block_leaves_a_request_whose_claim_is_taken_alone(
    world: tuple[httpx.AsyncClient, Any], blocked: str
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)
    assert await claim_resume(request_id)
    claimed = await _stored(request_id)

    await _block(ac, key, blocked)

    stored = await _stored(request_id)
    assert stored.resumed_at == claimed.resumed_at
    assert stored.resume_result is None
    assert await _rows(request_id, "approval.resume") == []


async def test_the_block_holds_when_one_request_cannot_be_ended(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)

    async def _cannot_end(*_args: Any, **_kwargs: Any) -> None:
        raise OperationalError("UPDATE approval_request", {}, Exception(_REFUSED_CONNECTION))

    monkeypatch.setattr(approval_queue, "_end_for_block", _cannot_end)

    with capture_logs() as logs:
        created = await p.block(ac, p.person_token(key, _ADMIN), p.AGENT)

    assert created.status_code == 201, created.text
    not_ended = [e for e in logs if e["event"] == "principal_block_request_not_ended"]
    assert [e["approval_request_id"] for e in not_ended] == [str(request_id)]
    assert not_ended[0]["error_type"] == "OperationalError"
    assert "error_code" in not_ended[0]
    assert _HOST not in str(not_ended)
    await _assert_the_block_holds(ac, key)


async def test_the_block_holds_when_the_requests_cannot_be_read(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)

    async def _cannot_read(*_args: Any, **_kwargs: Any) -> None:
        raise OperationalError("SELECT approval_request", {}, Exception(_REFUSED_CONNECTION))

    monkeypatch.setattr(approval_queue, "_approved_not_run", _cannot_read)

    with capture_logs() as logs:
        created = await p.block(ac, p.person_token(key, _ADMIN), p.AGENT)

    assert created.status_code == 201, created.text
    not_read = [e for e in logs if e["event"] == "principal_block_requests_not_ended"]
    assert [(e["blocked_sub"], e["error_type"]) for e in not_read] == [
        (p.AGENT, "OperationalError")
    ]
    assert _HOST not in str(not_read)
    await _assert_the_block_holds(ac, key)


async def test_a_failed_audit_write_of_the_end_is_logged_and_the_result_is_stored(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)

    async def _write_fails(*_args: Any, **_kwargs: Any) -> None:
        raise OperationalError("INSERT INTO audit_log", {}, Exception(_REFUSED_CONNECTION))

    monkeypatch.setattr(approval_queue, "_write_audit_row", _write_fails)

    with capture_logs() as logs:
        created = await p.block(ac, p.person_token(key, _ADMIN), p.AGENT)

    assert created.status_code == 201, created.text
    not_ended = [e for e in logs if e["event"] == "principal_block_request_not_ended"]
    assert [(e["approval_request_id"], e["error_type"]) for e in not_ended] == [
        (str(request_id), "OperationalError")
    ]
    _assert_no_error_text(logs)
    monkeypatch.undo()
    await _assert_the_block_holds(ac, key)
    stored = await _stored(request_id)
    assert stored.resumed_at is not None
    assert (stored.resume_result or {})["extras"]["error_code"] == "principal_blocked"
    await _unblock(p.AGENT)
    rerun = await ac.post(
        f"/api/v1/approvals/{request_id}/rerun", json={}, headers=p.auth(p.agent_token(key))
    )
    assert rerun.status_code == 409, rerun.text
    assert "asker_blocked" in rerun.text
    assert p.ran == []


async def test_a_failed_write_of_the_stored_result_is_logged_and_the_block_holds(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)

    async def _write_fails(*_args: Any, **_kwargs: Any) -> None:
        raise OperationalError("UPDATE approval_request", {}, Exception(_REFUSED_CONNECTION))

    monkeypatch.setattr(approval_queue, "_write_resume_result", _write_fails)

    with capture_logs() as logs:
        created = await p.block(ac, p.person_token(key, _ADMIN), p.AGENT)

    assert created.status_code == 201, created.text
    not_ended = [e for e in logs if e["event"] == "principal_block_request_not_ended"]
    assert [(e["approval_request_id"], e["error_type"]) for e in not_ended] == [
        (str(request_id), "OperationalError")
    ]
    _assert_no_error_text(logs)
    # The claim is taken and the audit row is written: the request never runs.
    assert (await _stored(request_id)).resumed_at is not None
    assert [r.payload["result_status"] for r in await _end_rows(request_id)] == [
        "principal_blocked"
    ]
    await _assert_the_block_holds(ac, key)


@pytest.mark.parametrize("asker_first", [True, False], ids=["asker-fetch", "stop-signal"])
async def test_a_late_approve_on_a_process_with_an_older_copy_runs_nothing(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch, asker_first: bool
) -> None:
    """The approve reads "not blocked", another process blocks, the approve commits.

    This process's copy still says "not blocked". Then either the asker's
    fetch comes before the approver's step, or the stop signal comes and the
    approver's step runs. Both read the list fresh before the claim.
    """
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    assert not await is_principal_blocked(p.AGENT_SUB, p.TENANT_A)
    read_of_the_approve = approval_queue._refuse_if_asker_blocked

    async def blocked_elsewhere_after_the_read(*args: Any, **kwargs: Any) -> None:
        await read_of_the_approve(*args, **kwargs)
        await _blocked_by_another_process(p.AGENT_SUB)

    monkeypatch.setattr(
        approval_queue, "_refuse_if_asker_blocked", blocked_elsewhere_after_the_read
    )
    approved = await _approve(request_id)
    monkeypatch.undo()
    assert not await is_principal_blocked(p.AGENT_SUB, p.TENANT_A)

    if asker_first:
        fetched = await _run_handoff(ac, key, request_id)
        assert fetched.json()["status"] == "denied", fetched.text
    else:
        shutdown_drain.begin_drain()
        try:
            result = await resume_dispatch_after_approval(
                operator=_reviewer(), request=approved, params=None
            )
        finally:
            shutdown_drain.reset_drain_state()
        assert (result.extras or {}).get("error_code") == "principal_blocked", result

    await _assert_refused_for_good(ac, key, request_id, p.AGENT_SUB)


async def test_a_block_in_every_tenant_writes_the_end_in_the_tenant_of_the_request(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    """A platform admin in tenant B blocks the asker of a request of tenant A."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)
    admin_b = p.person_token(key, "platform-admin", tenant=p.TENANT_B, platform_admin=True)

    created = await p.block(ac, admin_b, p.AGENT_SUB)

    assert created.status_code == 201, created.text
    ends = await _end_rows(request_id)
    assert [(r.tenant_id, r.operator_sub) for r in ends] == [(p.TENANT_A, "platform-admin")]
    async with get_sessionmaker()() as session:
        in_b = (
            await session.scalars(
                select(AuditLog).where(
                    AuditLog.tenant_id == p.TENANT_B, AuditLog.path == "approval.resume"
                )
            )
        ).all()
    assert in_b == []
    assert (await _stored(request_id)).resume_result["extras"]["error_code"] == "principal_blocked"


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_an_unblock_after_the_lookup_of_the_block_ends_the_request_anyway(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch, blocked: str
) -> None:
    """An unblock commits between the lookup and the end: the block that selected it ends it."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)
    look_up = approval_queue._approved_not_run

    async def unblocked_right_after(*args: Any, **kwargs: Any) -> Any:
        rows = await look_up(*args, **kwargs)
        await _unblock(blocked)
        return rows

    monkeypatch.setattr(approval_queue, "_approved_not_run", unblocked_right_after)

    await _block(ac, key, blocked)

    stored = await _stored(request_id)
    assert stored.resumed_at is not None
    assert (stored.resume_result or {})["extras"]["error_code"] == "principal_blocked"
    ran = await _run_handoff(ac, key, request_id)
    assert ran.json()["status"] == "denied", ran.text
    assert p.ran == []


async def test_an_approve_on_a_process_with_an_older_copy_of_the_list_is_refused(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    """This process holds "not blocked"; another process blocks the asker; the approve reads it."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    assert not await is_principal_blocked(p.AGENT_SUB, p.TENANT_A)
    await _blocked_by_another_process(p.AGENT_SUB)

    with pytest.raises(ApprovalAskerBlockedError):
        await _approve(request_id)

    stored = await _stored(request_id)
    assert stored.status == "pending"
    assert stored.decided_at is None


async def test_the_step_after_the_approve_reads_the_list_fresh(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The approve reads "not blocked"; another process blocks; this process keeps its copy."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    assert not await is_principal_blocked(p.AGENT_SUB, p.TENANT_A)
    read_of_the_approve = approval_queue._refuse_if_asker_blocked

    async def blocked_elsewhere_after_the_read(*args: Any, **kwargs: Any) -> None:
        await read_of_the_approve(*args, **kwargs)
        await _blocked_by_another_process(p.AGENT_SUB)

    monkeypatch.setattr(
        approval_queue, "_refuse_if_asker_blocked", blocked_elsewhere_after_the_read
    )
    approved = await _approve(request_id)
    # This process's copy still says "not blocked".
    assert not await is_principal_blocked(p.AGENT_SUB, p.TENANT_A)

    result = await resume_dispatch_after_approval(
        operator=_reviewer(), request=approved, params=None
    )

    assert (result.extras or {}).get("error_code") == "principal_blocked", result
    await _assert_refused_for_good(ac, key, request_id, p.AGENT_SUB)


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_an_approve_that_read_no_block_ends_the_request_after_its_commit(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch, blocked: str
) -> None:
    """The approve reads "not blocked", the block and its end step run, the approve commits.

    The step after the commit (the run of the approve, as the REST route
    and the console start it) reads the block and ends the request.
    """
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    read_of_the_approve = approval_queue._refuse_if_asker_blocked

    async def blocked_right_after_the_read(*args: Any, **kwargs: Any) -> None:
        await read_of_the_approve(*args, **kwargs)
        await _block(ac, key, blocked)

    monkeypatch.setattr(approval_queue, "_refuse_if_asker_blocked", blocked_right_after_the_read)
    async with get_sessionmaker()() as session:
        approved = await approve_request(session, request_id, operator=_reviewer(), params=None)
        await session.commit()
    assert approved.status == "approved"

    result = await resume_dispatch_after_approval(
        operator=_reviewer(), request=approved, params=None
    )

    assert (result.extras or {}).get("error_code") == "principal_blocked", result
    await _assert_refused_for_good(ac, key, request_id, blocked)


# ---------------------------------------------------------------------------
# The run claim asks for the block in the same statement
# ---------------------------------------------------------------------------


def _block_right_after_the_read(monkeypatch: pytest.MonkeyPatch, blocked: str) -> None:
    """Another process writes the block right after a run's own read of the block list."""
    read = approval_queue.refuse_resume_if_asker_blocked

    async def blocked_right_after(*args: Any, **kwargs: Any) -> Any:
        answer = await read(*args, **kwargs)
        await _blocked_by_another_process(blocked)
        return answer

    monkeypatch.setattr(approval_queue, "refuse_resume_if_asker_blocked", blocked_right_after)


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_a_block_between_the_read_and_the_claim_of_the_asker_fetch_ends_it(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch, blocked: str
) -> None:
    """The fetch reads "not blocked", the block is written, the claim refuses."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)
    _block_right_after_the_read(monkeypatch, blocked)

    fetched = await _run_handoff(ac, key, request_id)

    assert fetched.json()["status"] == "denied", fetched.text
    assert fetched.json()["extras"]["error_code"] == "principal_blocked", fetched.text
    # The row of the asker's try is written once, with the refusal as its outcome.
    assert [row.get("outcome") for row in await _rows(request_id, "approval.requester_run")] == [
        "principal_blocked"
    ]
    monkeypatch.undo()
    await _assert_refused_for_good(ac, key, request_id, blocked)


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_a_block_between_the_read_and_the_claim_of_the_agents_wait_ends_it(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch, blocked: str
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    await _approve(request_id)
    _block_right_after_the_read(monkeypatch, blocked)

    answer = await _agents_wait(agent, request_id)

    assert (answer["status"], answer["extras"]["error_code"]) == ("denied", "principal_blocked")
    monkeypatch.undo()
    await _assert_refused_for_good(ac, key, request_id, blocked)


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_an_unblock_after_the_end_steps_lookup_leaves_no_claim_to_a_fetch(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch, blocked: str
) -> None:
    """The end step took the claim; an unblock and the asker's fetch come before its record."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    await _approve(request_id)
    record = approval_queue._end_for_block
    fetched: list[dict[str, Any]] = []

    async def unblocked_and_fetched_first(*args: Any, **kwargs: Any) -> None:
        await _unblock(blocked)
        fetched.append((await _run_handoff(ac, key, request_id)).json())
        await record(*args, **kwargs)

    monkeypatch.setattr(approval_queue, "_end_for_block", unblocked_and_fetched_first)

    await _block(ac, key, blocked)

    assert [answer["status"] for answer in fetched] == ["denied"], fetched
    assert fetched[0]["error"].startswith("already_used:"), fetched
    assert p.ran == []
    stored = await _stored(request_id)
    assert (stored.resume_result or {})["extras"]["error_code"] == "principal_blocked"


async def test_the_agents_wait_at_the_first_stop_exit_ends_a_late_approve(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The approve reads "not blocked", another process blocks; the stop comes first."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    assert not await is_principal_blocked(p.AGENT_SUB, p.TENANT_A)
    read_of_the_approve = approval_queue._refuse_if_asker_blocked

    async def blocked_elsewhere_after_the_read(*args: Any, **kwargs: Any) -> None:
        await read_of_the_approve(*args, **kwargs)
        await _blocked_by_another_process(p.AGENT_SUB)

    monkeypatch.setattr(
        approval_queue, "_refuse_if_asker_blocked", blocked_elsewhere_after_the_read
    )
    await _approve(request_id)
    monkeypatch.undo()
    assert not await is_principal_blocked(p.AGENT_SUB, p.TENANT_A)
    shutdown_drain.begin_drain()
    try:
        answer = await _agents_wait(agent, request_id)
    finally:
        shutdown_drain.reset_drain_state()

    assert (answer["status"], answer["extras"]["error_code"]) == ("denied", "principal_blocked")
    await _assert_refused_for_good(ac, key, request_id, p.AGENT_SUB)


@pytest.mark.parametrize("blocked", _STOPPING)
async def test_the_agents_wait_at_the_second_stop_exit_ends_the_request_of_a_blocked_asker(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch, blocked: str
) -> None:
    """The wait reads "not blocked", the block is written, the stop comes during the lookups."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    await _approve(request_id)
    _block_right_after_the_read(monkeypatch, blocked)
    target_check = approval_queue.refuse_resume_if_target_changed

    async def stop_during_the_lookups(*args: Any, **kwargs: Any) -> Any:
        targets = await target_check(*args, **kwargs)
        shutdown_drain.begin_drain()
        return targets

    monkeypatch.setattr(approval_queue, "refuse_resume_if_target_changed", stop_during_the_lookups)
    try:
        answer = await _agents_wait(agent, request_id)
    finally:
        shutdown_drain.reset_drain_state()
        monkeypatch.undo()

    assert (answer["status"], answer["extras"]["error_code"]) == ("denied", "principal_blocked")
    await _assert_refused_for_good(ac, key, request_id, blocked)


async def test_the_agents_wait_at_the_first_stop_exit_gives_the_stored_end_of_a_block(
    world: tuple[httpx.AsyncClient, Any],
) -> None:
    """The block's end step took the claim; the stop comes first: the wait gives that end."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    await _approve(request_id)
    await _block(ac, key, p.AGENT)
    shutdown_drain.begin_drain()
    try:
        answer = await _agents_wait(agent, request_id)
    finally:
        shutdown_drain.reset_drain_state()

    assert (answer["status"], answer["extras"]["error_code"]) == ("denied", "principal_blocked")
    assert p.ran == []


async def test_the_agents_wait_at_the_second_stop_exit_gives_the_stored_end_of_a_block(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wait reads "not blocked", the block and its end step run, the stop comes."""
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    await _approve(request_id)
    read = approval_queue.refuse_resume_if_asker_blocked

    async def blocked_by_the_route_after_the_read(*args: Any, **kwargs: Any) -> Any:
        answer = await read(*args, **kwargs)
        await _block(ac, key, p.AGENT)
        return answer

    monkeypatch.setattr(
        approval_queue, "refuse_resume_if_asker_blocked", blocked_by_the_route_after_the_read
    )
    target_check = approval_queue.refuse_resume_if_target_changed

    async def stop_during_the_lookups(*args: Any, **kwargs: Any) -> Any:
        targets = await target_check(*args, **kwargs)
        monkeypatch.setattr(approval_queue, "refuse_resume_if_asker_blocked", read)
        shutdown_drain.begin_drain()
        return targets

    monkeypatch.setattr(approval_queue, "refuse_resume_if_target_changed", stop_during_the_lookups)
    try:
        answer = await _agents_wait(agent, request_id)
    finally:
        shutdown_drain.reset_drain_state()
        monkeypatch.undo()

    assert (answer["status"], answer["extras"]["error_code"]) == ("denied", "principal_blocked")
    assert p.ran == []


async def test_a_failed_read_at_the_first_stop_exit_leaves_the_claim_free(
    world: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    ac, key = world
    request_id = await _ask_handoff(ac, key)
    agent = await verify_jwt(authorization=f"Bearer {p.agent_token(key)}")
    await _approve(request_id)

    async def _read_fails(*_args: Any, **_kwargs: Any) -> None:
        raise OperationalError("SELECT approval_request", {}, Exception(_REFUSED_CONNECTION))

    monkeypatch.setattr(approval_queue, "get_request", _read_fails)
    shutdown_drain.begin_drain()
    try:
        with capture_logs() as logs:
            # The step of the wait that runs the approved call, right after the poll.
            answer = await _resume_approved_or_already_resumed(
                operator=agent,
                call_arguments={
                    "connector_id": p.CONNECTOR_ID,
                    "op_id": _HANDOFF_OP,
                    "params": {"name": "one"},
                    "target": None,
                },
                awaiting_envelope={"op_id": _HANDOFF_OP, "extras": {}},
                approval_request_id=request_id,
            )
    finally:
        shutdown_drain.reset_drain_state()
        monkeypatch.undo()

    assert answer["extras"]["error_code"] == shutdown_drain.SHUTTING_DOWN_ERROR_CODE, answer
    failed = [e for e in logs if e["event"] == "approval_wait_stop_read_failed"]
    assert [e["error_type"] for e in failed] == ["OperationalError"]
    _assert_no_error_text(logs)
    assert (await _stored(request_id)).resumed_at is None


async def _agents_wait(agent: Any, request_id: Any) -> dict[str, Any]:
    return await resume_or_surface_awaiting_approval(
        operator=agent,
        call_arguments={
            "connector_id": p.CONNECTOR_ID,
            "op_id": _HANDOFF_OP,
            "params": {"name": "one"},
            "target": None,
        },
        awaiting_envelope={
            "status": "awaiting_approval",
            "op_id": _HANDOFF_OP,
            "extras": {"approval_request_id": str(request_id)},
        },
        timeout_seconds=2.0,
    )
