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

from typing import Any

import httpx
import pytest
from structlog.testing import capture_logs

from meho_backplane.agent.approval_wait import resume_or_surface_awaiting_approval
from meho_backplane.auth.jwt import verify_jwt
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations import approval_queue, shutdown_drain
from meho_backplane.operations.approval_queue import (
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
)
from .test_principal_block_agent_paths import _env, world

__all__ = ["_env", "world"]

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
        raise RuntimeError("the database went away")

    monkeypatch.setattr(approval_queue, "refuse_resume_if_asker_blocked", _cannot_end)

    with capture_logs() as logs:
        created = await p.block(ac, p.person_token(key, _ADMIN), p.AGENT)

    assert created.status_code == 201, created.text
    not_ended = [e for e in logs if e["event"] == "principal_block_request_not_ended"]
    assert [e["approval_request_id"] for e in not_ended] == [str(request_id)]
    assert "the database went away" in not_ended[0]["reason"]
    refused = await p.read(ac, p.agent_token(key))
    assert refused.status_code == 403, refused.text
    assert "principal_blocked" in refused.text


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
