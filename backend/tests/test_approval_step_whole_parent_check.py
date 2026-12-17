# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step runs after approval only when its whole stored parent is unchanged.

A step of a multi-step operation that waits for approval stores its parent
operation: ``op_id``, ``params``, the saved ``state``, the
``after_main_effect`` mark, the saved ``steps`` and the ``request_sent``
mark. MEHO keeps one keyed check value over all of it
(``resume_parent_params_hash``). Before the step runs, both resume paths
(the approval surfaces and the agent's own waiter) check the parent the
run re-enters against it:

* the same parent, also with a number the database gives back in another
  form: the parent operation runs once;
* any field changed, added or removed, on the row or in the encrypted
  one-time store, or a check value over the params only: nothing runs, the
  answer is ``approval_resume_params_unavailable``, and one audit row
  records the refusal;
* a check of the parent that finds the block list unreadable: the parent does
  not run, and the answer ``principal_block_check_unavailable`` says
  ``uncertain``, as the run that waited had sent a request.

Each test runs the real path (dispatch, wait, approve, run) against a
stand-in target with made-up values.
"""

from __future__ import annotations

import importlib
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

import meho_backplane.operations.approval_handoff as handoff_module
import meho_backplane.operations.approval_queue as approval_queue_module
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.auth.principal_block import PrincipalBlockUnavailableError
from meho_backplane.broadcast import reset_broadcast_client_for_testing
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._principal_block_gate import UNAVAILABLE_ERROR_CODE
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_parent_check import parent_check_value
from meho_backplane.operations.approval_queue import (
    approval_result_state,
    resume_dispatch_after_approval,
)
from meho_backplane.settings import get_settings

from . import _composite_wait_audit_helpers as h
from ._people_behind_helpers import give_agent_a_known_person

PARENT_OP_ID = "vault.composite.reads_then_waits"
OTHER_PARENT_OP_ID = "vault.composite.other_parent"
_UNAVAILABLE = "approval_resume_params_unavailable"
_PLAIN: dict[str, Any] = {"vm": "vm-1", "size": 1.5}
_SECRET: dict[str, Any] = {"vm": "vm-1", "admin_password": "made-up-pw-value"}

#: The params each run of the parent got, in order.
received: list[dict[str, Any]] = []


async def reads_then_waits_composite(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: Any
) -> Any:
    """One read step, then a step that waits for approval."""
    received.append(dict(params))
    await dispatch_child(connector_id=h.CONNECTOR_ID, op_id=h.CHILD_OP_ID, params={"path": "/a"})
    gated = await h.gate(operator, target, h.STEP_A)
    if gated is not None:
        return gated
    return {"done": True}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BROADCAST_REDIS_URL", "redis://broadcast.test:6379")
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()
    reset_dispatcher_caches()
    clear_registry()
    received.clear()
    yield
    received.clear()
    reset_dispatcher_caches()
    clear_registry()
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()


@pytest.fixture
async def ops() -> AsyncIterator[AsyncSession]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = h.EMBEDDING
    embedding.encode.return_value = [h.EMBEDDING]
    embedding.dimension = 384
    await h.register_child(embedding)
    async with get_sessionmaker()() as session:
        for op_id in (PARENT_OP_ID, OTHER_PARENT_OP_ID):
            await h.register_composite(
                session,
                op_id,
                "reads_then_waits_composite",
                module="tests.test_approval_step_whole_parent_check",
            )
        yield session


async def _step_waits(
    parent_params: dict[str, Any], asker: Operator | None = None
) -> ApprovalRequest:
    """Run the parent until its step waits; return the approved step request."""
    result = await dispatch(
        operator=asker or h.operator(),
        connector_id=h.CONNECTOR_ID,
        op_id=PARENT_OP_ID,
        target=None,
        params=parent_params,
    )
    assert result.status == "awaiting_approval", result.error
    assert received == [parent_params]
    return await h.approve(UUID(result.extras["approval_request_id"]))


async def _set_row(request_id: UUID, **values: Any) -> ApprovalRequest:
    # An UPDATE statement, so a value equal in Python (1e20 == 10**20) is written too.
    async with get_sessionmaker()() as s:
        await s.execute(
            update(ApprovalRequest).where(ApprovalRequest.id == request_id).values(**values)
        )
        await s.commit()
    return await h.request(request_id)


async def _run(request: ApprovalRequest) -> OperationResult:
    result: OperationResult = await resume_dispatch_after_approval(
        operator=h.operator(sub="op-approver"), request=request, params=None
    )
    return result


async def _agent_resume(request: ApprovalRequest) -> dict[str, Any]:
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    return await _resume_approved_or_already_resumed(
        operator=h.operator(),
        call_arguments={
            "connector_id": h.CONNECTOR_ID,
            "op_id": PARENT_OP_ID,
            "params": {},
            "target": None,
        },
        awaiting_envelope={"op_id": request.op_id, "extras": {}},
        approval_request_id=request.id,
    )


async def _resume(where: str, request: ApprovalRequest) -> tuple[str, str | None]:
    """Run the approved step on *where*; return its status and error code."""
    if where == "surfaces":
        result = await _run(request)
        return result.status, (result.extras or {}).get("error_code")
    envelope = await _agent_resume(request)
    return envelope["status"], (envelope.get("extras") or {}).get("error_code")


async def _assert_refused(where: str, request: ApprovalRequest) -> None:
    status, error_code = await _resume(where, request)
    assert status == "denied"
    assert error_code == _UNAVAILABLE
    assert len(received) == 1, "the parent operation never runs again"
    assert approval_result_state(await h.request(request.id)) == "failed"
    refusals = [
        row
        for row in await h.rows("approval.resume")
        if row.payload.get("result_status") == _UNAVAILABLE
    ]
    assert len(refusals) == 1


def _store_gives_back(monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]) -> None:
    """The one-time store gives back a parent with *change* applied, on both resume paths."""
    real_consume = handoff_module.consume

    async def _consume(*args: Any, **kwargs: Any) -> dict[str, Any]:
        payload = dict(await real_consume(*args, **kwargs))
        payload["resume_parent"] = {**payload["resume_parent"], **change}
        return payload

    monkeypatch.setattr(handoff_module, "consume", _consume)
    monkeypatch.setattr(approval_queue_module, "consume_handoff", _consume)


_WHERE = ["surfaces", "agent-waiter"]

#: One change for each field of the stored parent that the run reads.
_ROW_CHANGES = [
    pytest.param({"op_id": OTHER_PARENT_OP_ID}, id="op-id"),
    pytest.param({"steps": []}, id="steps-emptied"),
    pytest.param({"state": {"vm": "vm-2"}}, id="state-added"),
    pytest.param({"after_main_effect": True}, id="after-main-effect-added"),
    pytest.param({"request_sent": False}, id="request-sent-changed"),
    pytest.param({"extra": 1}, id="a-new-key"),
]


# ---------------------------------------------------------------------------
# The parent is on the row
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("where", _WHERE)
async def test_a_step_with_its_whole_parent_unchanged_runs_once(
    ops: AsyncSession, where: str
) -> None:
    request = await _step_waits(_PLAIN)
    parent = request.resume_parent
    assert parent is not None
    assert parent["op_id"] == PARENT_OP_ID
    assert parent["steps"], "the read step before the wait is stored"
    assert request.resume_parent_params_hash == parent_check_value(parent)

    status, _ = await _resume(where, request)

    assert status == "ok"
    assert received == [_PLAIN, _PLAIN]


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize("change", _ROW_CHANGES)
async def test_a_step_whose_stored_parent_changed_on_the_row_never_runs(
    ops: AsyncSession, where: str, change: dict[str, Any]
) -> None:
    request = await _step_waits(_PLAIN)
    assert request.resume_parent is not None
    request = await _set_row(request.id, resume_parent={**request.resume_parent, **change})

    await _assert_refused(where, request)


@pytest.mark.parametrize("where", _WHERE)
async def test_a_step_whose_saved_step_result_changed_never_runs(
    ops: AsyncSession, where: str
) -> None:
    request = await _step_waits(_PLAIN)
    assert request.resume_parent is not None
    steps = [dict(step) for step in request.resume_parent["steps"]]
    steps[0]["made-up-field"] = "changed"
    request = await _set_row(request.id, resume_parent={**request.resume_parent, "steps": steps})

    await _assert_refused(where, request)


@pytest.mark.parametrize("where", _WHERE)
async def test_a_step_with_a_check_value_over_the_params_only_never_runs(
    ops: AsyncSession, where: str
) -> None:
    request = await _step_waits(_PLAIN)
    request = await _set_row(request.id, resume_parent_params_hash=compute_params_hash(_PLAIN))

    await _assert_refused(where, request)


# ---------------------------------------------------------------------------
# A number the database gives back in another form
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("where", _WHERE)
async def test_a_parent_number_read_back_as_a_whole_number_runs_once(
    ops: AsyncSession, where: str
) -> None:
    parked = {"vm": "vm-1", "size": 1e20}
    request = await _step_waits(parked)
    assert request.resume_parent is not None
    # PostgreSQL JSONB gives a float written as 1e+20 back as an int.
    read_back = {**request.resume_parent, "params": {"vm": "vm-1", "size": 10**20}}
    request = await _set_row(request.id, resume_parent=read_back)

    status, _ = await _resume(where, request)

    assert status == "ok"
    assert len(received) == 2


@pytest.mark.parametrize("where", _WHERE)
async def test_a_parent_number_that_really_changed_never_runs(
    ops: AsyncSession, where: str
) -> None:
    request = await _step_waits({"vm": "vm-1", "size": 1e20})
    assert request.resume_parent is not None
    changed = {**request.resume_parent, "params": {"vm": "vm-1", "size": 2 * 10**20}}
    request = await _set_row(request.id, resume_parent=changed)

    await _assert_refused(where, request)


# ---------------------------------------------------------------------------
# The parent's inputs are only in the encrypted one-time store
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("where", _WHERE)
async def test_a_step_with_its_whole_parent_in_the_store_unchanged_runs_once(
    ops: AsyncSession, where: str
) -> None:
    request = await _step_waits(_SECRET)
    assert request.execution_handle is not None
    assert request.resume_parent is not None
    assert "params" not in request.resume_parent
    assert "steps" not in request.resume_parent

    status, _ = await _resume(where, request)

    assert status == "ok"
    assert received == [_SECRET, _SECRET]


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize("change", _ROW_CHANGES)
async def test_a_step_whose_parent_changed_in_the_store_never_runs(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch, where: str, change: dict[str, Any]
) -> None:
    request = await _step_waits(_SECRET)
    _store_gives_back(monkeypatch, change)

    await _assert_refused(where, request)


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"op_id": OTHER_PARENT_OP_ID}, id="op-id"),
        pytest.param({"request_sent": False}, id="request-sent"),
    ],
)
async def test_a_step_whose_row_part_of_a_stored_parent_changed_never_runs(
    ops: AsyncSession, where: str, change: dict[str, Any]
) -> None:
    request = await _step_waits(_SECRET)
    assert request.resume_parent is not None
    request = await _set_row(request.id, resume_parent={**request.resume_parent, **change})

    await _assert_refused(where, request)


@pytest.mark.parametrize("where", _WHERE)
async def test_a_step_whose_stored_input_cannot_be_read_is_a_failed_run(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """A new store key: MEHO cannot open the stored input, so the run ends as failed."""
    request = await _step_waits(_SECRET)
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_settings.cache_clear()

    await _assert_refused(where, request)
    async with get_sessionmaker()() as s:
        left = await s.get(handoff_module.ApprovalExecutionPayload, request.execution_handle)
    assert left is None, "the unreadable input is deleted"


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize(
    "bad_payload",
    [
        pytest.param({"params": {"tampered": "yes"}}, id="params-hash-mismatch"),
        pytest.param({"params": "not-a-dict"}, id="params-not-a-dict"),
        pytest.param({"resume_parent": "not-a-dict"}, id="parent-not-a-dict"),
    ],
)
async def test_a_step_with_bad_stored_input_shape_or_hash_is_a_failed_run(
    ops: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    where: str,
    bad_payload: dict[str, Any],
) -> None:
    """Both resume paths refuse mismatched or malformed stored handoff payloads as failed runs."""
    request = await _step_waits(_SECRET)
    real_consume = handoff_module.consume

    async def _consume(*args: Any, **kwargs: Any) -> dict[str, Any]:
        payload = dict(await real_consume(*args, **kwargs))
        payload.update(bad_payload)
        return payload

    monkeypatch.setattr(handoff_module, "consume", _consume)
    monkeypatch.setattr(approval_queue_module, "consume_handoff", _consume)

    await _assert_refused(where, request)


@pytest.mark.parametrize("where", _WHERE)
async def test_a_step_with_a_missing_stored_input_is_a_failed_run(
    ops: AsyncSession, where: str
) -> None:
    """If the one-time store row is already gone, both resume paths record a failed run."""
    request = await _step_waits(_SECRET)
    async with get_sessionmaker()() as s:
        row = await s.get(handoff_module.ApprovalExecutionPayload, request.execution_handle)
        assert row is not None
        await s.delete(row)
        await s.commit()

    await _assert_refused(where, request)


# ---------------------------------------------------------------------------
# The check value
# ---------------------------------------------------------------------------


def test_the_check_value_is_the_same_for_a_number_in_its_read_back_form() -> None:
    parked = {"op_id": "p", "params": {"n": 1e20, "list": [2.0, 1.5e300]}}
    read_back = {"op_id": "p", "params": {"n": 10**20, "list": [2, 15 * 10**299]}}

    assert parent_check_value(parked) == parent_check_value(read_back)


@pytest.mark.parametrize(
    "other",
    [
        pytest.param({"op_id": "p", "params": {"n": 1.5}}, id="another-number"),
        pytest.param({"op_id": "q", "params": {"n": 1.25}}, id="another-op-id"),
        pytest.param({"op_id": "p", "params": {"n": 1.25}, "steps": []}, id="an-added-field"),
        pytest.param({"op_id": "p", "params": {"n": "1.25"}}, id="a-string"),
    ],
)
def test_the_check_value_differs_for_another_parent(other: dict[str, Any]) -> None:
    assert parent_check_value({"op_id": "p", "params": {"n": 1.25}}) != parent_check_value(other)


# ---------------------------------------------------------------------------
# The block list cannot be read
# ---------------------------------------------------------------------------


async def test_a_resumed_parent_that_cannot_read_the_block_list_answers_uncertain(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent = h.operator(sub="agent-requester", principal_kind=PrincipalKind.AGENT)
    await give_agent_a_known_person(h.TENANT_ID, "agent-requester")
    request = await _step_waits(_PLAIN, agent)
    assert request.resume_parent is not None
    assert request.resume_parent["request_sent"] is True
    module = importlib.import_module("meho_backplane.operations.decide_call")
    real = module.decide_call

    async def _decide(facts: Any) -> Any:
        if facts.descriptor.op_id == PARENT_OP_ID:
            raise PrincipalBlockUnavailableError("OperationalError")
        return await real(facts)

    monkeypatch.setattr(module, "decide_call", _decide)

    # An agent asked, so the run checks the rights of the agent ahead of the
    # parent's handler, also when a person runs it.
    result = await _run(request)

    extras = result.extras or {}
    assert result.status == "error", result
    assert extras["error_code"] == UNAVAILABLE_ERROR_CODE
    assert extras["execution_outcome"] == "uncertain"
    assert extras["retry"] is False
    assert received == [_PLAIN], "the parent does not run, so it sends no step"
    # An uncertain run is not a failed run: a re-run of it is refused.
    assert approval_result_state(await h.request(request.id)) == "uncertain"
