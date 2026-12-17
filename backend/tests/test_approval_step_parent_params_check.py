# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step runs after approval only with the parent params stored with its request.

A step of a multi-step operation that waits for approval keeps the params of
its parent operation: on the request row, or only in the encrypted one-time
store when they hold a secret-named value. When the request is stored, MEHO
keeps a keyed check value of the whole parent, its params too
(``resume_parent_params_hash``). Before the step runs, both resume paths
(the approval surfaces and the agent's own waiter) check the parent against
it:

* the same params: the parent operation runs once;
* other params, no params, no parent, a hash that is not the keyed one, or
  a request with no hash: nothing runs, the answer is
  ``approval_resume_params_unavailable``, and one audit row records the
  refusal.

A call refused because the one-time store has no key writes its ``denied``
audit row, for a direct call and for a step.

Each test runs the real path (dispatch, wait, approve, run) against a
stand-in target with made-up values.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

import meho_backplane.operations.approval_queue as approval_queue_module
from meho_backplane.broadcast import reset_broadcast_client_for_testing
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._validate import _unkeyed_params_hash
from meho_backplane.operations.approval_parent_check import parent_check_value
from meho_backplane.operations.approval_queue import (
    approval_result_state,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.dispatcher import HANDOFF_KEY_MISSING_REASON
from meho_backplane.settings import get_settings

from . import _approval_secret_dispatch_helpers as d
from . import _composite_wait_audit_helpers as h

pytestmark = pytest.mark.asyncio

_PLAIN_PARENT: dict[str, Any] = {"vm": "vm-1", "size": 1.5}
_SECRET_PARENT: dict[str, Any] = {"vm": "vm-1", "admin_password": "made-up-pw-value"}
_UNAVAILABLE = "approval_resume_params_unavailable"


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
    d.received.clear()
    yield
    d.received.clear()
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
    await d.register_note_op(embedding)
    async with get_sessionmaker()() as session:
        await h.register_composite(
            session,
            d.PARENT_OP_ID,
            "parent_with_secret_composite",
            module="tests._approval_secret_dispatch_helpers",
        )
        yield session


async def _call(op_id: str, params: dict[str, Any]) -> OperationResult:
    return await dispatch(
        operator=h.operator(),
        connector_id=h.CONNECTOR_ID,
        op_id=op_id,
        target=None,
        params=params,
    )


async def _step_waits(parent_params: dict[str, Any]) -> ApprovalRequest:
    """Run the parent operation until its step waits; return the approved step request."""
    result = await _call(d.PARENT_OP_ID, parent_params)
    assert result.status == "awaiting_approval", result.error
    assert d.received == [(d.PARENT_OP_ID, parent_params)]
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


async def _assert_refused(result: OperationResult, request_id: UUID) -> None:
    assert result.status == "denied"
    assert (result.extras or {})["error_code"] == _UNAVAILABLE
    assert len(d.received) == 1, "the parent operation never runs again"
    assert approval_result_state(await h.request(request_id)) == "failed"
    refusals = [
        row
        for row in await h.rows("approval.resume")
        if row.payload.get("result_status") == _UNAVAILABLE
    ]
    assert len(refusals) == 1
    assert result.audit_id == refusals[0].id


def _parent_from_store_changed_to(monkeypatch: pytest.MonkeyPatch, changed: dict[str, Any]) -> None:
    """The one-time store gives back a parent with *changed* params (approval surfaces)."""
    real_consume = approval_queue_module.consume_handoff

    async def _consume(*args: Any, **kwargs: Any) -> dict[str, Any]:
        payload = dict(await real_consume(*args, **kwargs))
        payload["resume_parent"] = {**payload["resume_parent"], "params": changed}
        return payload

    monkeypatch.setattr(approval_queue_module, "consume_handoff", _consume)


# ---------------------------------------------------------------------------
# The approval surfaces
# ---------------------------------------------------------------------------


async def test_a_step_with_the_stored_parent_params_runs_once(ops: AsyncSession) -> None:
    request = await _step_waits(_PLAIN_PARENT)
    assert request.resume_parent is not None
    assert request.resume_parent["params"] == _PLAIN_PARENT
    assert request.resume_parent_params_hash

    result = await _run(request)

    assert result.status == "ok", result.error
    assert d.received == [(d.PARENT_OP_ID, _PLAIN_PARENT)] * 2


@pytest.mark.parametrize(
    ("parked", "stored_parent"),
    [
        pytest.param(
            _PLAIN_PARENT,
            {"op_id": d.PARENT_OP_ID, "params": {**_PLAIN_PARENT, "vm": "vm-2"}},
            id="another-value",
        ),
        pytest.param(
            _PLAIN_PARENT,
            {"op_id": d.PARENT_OP_ID, "params": {**_PLAIN_PARENT, "force": True}},
            id="an-added-key",
        ),
        pytest.param(_PLAIN_PARENT, {"op_id": d.PARENT_OP_ID}, id="no-params"),
    ],
)
async def test_a_step_whose_parent_params_changed_on_the_row_never_runs(
    ops: AsyncSession, parked: dict[str, Any], stored_parent: dict[str, Any]
) -> None:
    request = await _step_waits(parked)
    assert request.resume_parent is not None
    recorded = {"target": request.resume_parent["target"]}
    request = await _set_row(request.id, resume_parent={**stored_parent, **recorded})

    await _assert_refused(await _run(request), request.id)


async def test_a_step_request_with_no_parent_hash_never_runs(ops: AsyncSession) -> None:
    request = await _step_waits(_PLAIN_PARENT)
    request = await _set_row(request.id, resume_parent_params_hash=None)

    await _assert_refused(await _run(request), request.id)


async def test_a_step_with_a_plain_sha256_parent_hash_never_runs(ops: AsyncSession) -> None:
    request = await _step_waits(_PLAIN_PARENT)
    changed = {**_PLAIN_PARENT, "vm": "vm-2"}
    assert request.resume_parent is not None
    request = await _set_row(
        request.id,
        resume_parent={
            "op_id": d.PARENT_OP_ID,
            "params": changed,
            "target": request.resume_parent["target"],
        },
        resume_parent_params_hash=_unkeyed_params_hash(changed),
    )

    await _assert_refused(await _run(request), request.id)


async def test_a_step_request_with_a_parent_hash_but_no_parent_never_runs(
    ops: AsyncSession,
) -> None:
    request = await _step_waits(_PLAIN_PARENT)
    request = await _set_row(request.id, resume_parent=None)
    assert request.resume_parent is None
    assert request.resume_parent_params_hash

    await _assert_refused(await _run(request), request.id)


async def test_a_step_with_the_stored_parent_params_from_the_store_runs_once(
    ops: AsyncSession,
) -> None:
    request = await _step_waits(_SECRET_PARENT)
    assert request.resume_parent == {"op_id": d.PARENT_OP_ID, "target": None}
    assert request.execution_handle is not None
    assert request.resume_parent_params_hash

    result = await _run(request)

    assert result.status == "ok", result.error
    assert d.received == [(d.PARENT_OP_ID, _SECRET_PARENT)] * 2


async def test_a_step_whose_parent_params_changed_in_the_store_never_runs(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    request = await _step_waits(_SECRET_PARENT)
    _parent_from_store_changed_to(monkeypatch, {**_SECRET_PARENT, "vm": "vm-2"})

    await _assert_refused(await _run(request), request.id)


# ---------------------------------------------------------------------------
# The agent's own waiter
# ---------------------------------------------------------------------------


async def _agent_resume(request: ApprovalRequest) -> dict[str, Any]:
    from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed

    return await _resume_approved_or_already_resumed(
        operator=h.operator(),
        call_arguments={
            "connector_id": h.CONNECTOR_ID,
            "op_id": d.PARENT_OP_ID,
            "params": {},
            "target": None,
        },
        awaiting_envelope={"op_id": request.op_id, "extras": {}},
        approval_request_id=request.id,
    )


async def test_the_agent_waiter_runs_a_step_with_the_stored_parent_params_once(
    ops: AsyncSession,
) -> None:
    request = await _step_waits(_PLAIN_PARENT)
    assert request.resume_parent_params_hash == parent_check_value(request.resume_parent)

    envelope = await _agent_resume(request)

    assert envelope["status"] == "ok", envelope
    assert d.received == [(d.PARENT_OP_ID, _PLAIN_PARENT)] * 2


@pytest.mark.parametrize("where", ["row", "row-with-plain-sha256", "store"])
async def test_the_agent_waiter_never_runs_a_step_whose_parent_params_changed(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    if where.startswith("row"):
        request = await _step_waits(_PLAIN_PARENT)
        changed = {**_PLAIN_PARENT, "vm": "vm-2"}
        assert request.resume_parent is not None
        values: dict[str, Any] = {
            "resume_parent": {
                "op_id": d.PARENT_OP_ID,
                "params": changed,
                "target": request.resume_parent["target"],
            }
        }
        if where == "row-with-plain-sha256":
            values["resume_parent_params_hash"] = _unkeyed_params_hash(changed)
        request = await _set_row(request.id, **values)
    else:
        request = await _step_waits(_SECRET_PARENT)
        import meho_backplane.operations.approval_handoff as handoff_module
        import meho_backplane.operations.approval_queue as approval_queue_module

        real_consume = handoff_module.consume

        async def _consume(*args: Any, **kwargs: Any) -> dict[str, Any]:
            payload = dict(await real_consume(*args, **kwargs))
            changed = {**_SECRET_PARENT, "vm": "vm-2"}
            payload["resume_parent"] = {**payload["resume_parent"], "params": changed}
            return payload

        monkeypatch.setattr(handoff_module, "consume", _consume)
        monkeypatch.setattr(approval_queue_module, "consume_handoff", _consume)

    envelope = await _agent_resume(request)

    assert envelope["status"] == "denied"
    assert envelope["extras"]["error_code"] == _UNAVAILABLE
    assert len(d.received) == 1, "the parent operation never runs again"
    assert approval_result_state(await h.request(request.id)) == "failed"


# ---------------------------------------------------------------------------
# No key for the one-time store: the refusal has its audit row
# ---------------------------------------------------------------------------


async def test_a_refusal_for_a_missing_store_key_writes_its_denied_row(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", "")
    get_settings.cache_clear()

    direct = await _call(d.NOTE_OP_ID, {"name": "web", "password": "made-up-pw-value"})
    step = await _call(d.PARENT_OP_ID, _SECRET_PARENT)

    assert direct.status == "denied", direct.error
    assert direct.extras["reason"] == HANDOFF_KEY_MISSING_REASON
    assert step.status == "denied", step.error
    assert step.extras["reason"] == HANDOFF_KEY_MISSING_REASON
    for path in (d.NOTE_OP_ID, h.STEP_A):
        denied = [row for row in await h.rows(path) if row.payload["result_status"] == "denied"]
        assert len(denied) == 1, path
        assert denied[0].event_class == "policy_decision"
        assert "made-up-pw-value" not in repr(denied[0].payload)
