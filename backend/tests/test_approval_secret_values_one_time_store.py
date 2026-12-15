# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A waiting call whose params hold a value under a secret name.

Such a call keeps its params, and the params of its parent multi-step
operation, only in the encrypted one-time store. The stored request keeps
no params, and its parent keeps only ``op_id`` and ``request_sent``. Each
test runs the real path (dispatch, wait, approve, run) against a stand-in
target with made-up values, and reads the stored row.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.broadcast import reset_broadcast_client_for_testing
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_handoff import ApprovalExecutionPayload
from meho_backplane.operations.approval_queue import (
    expire_stale_requests,
    expiry_operator,
    holds_secret_named_value,
    reject_request,
    resume_dispatch_after_approval,
    withdraw_request,
)
from meho_backplane.operations.approval_rerun import (
    RerunParamsRequiredError,
    rerun_failed_request,
)
from meho_backplane.operations.dispatcher import HANDOFF_KEY_MISSING_REASON
from meho_backplane.settings import get_settings

from . import _approval_secret_dispatch_helpers as d
from . import _composite_wait_audit_helpers as h

pytestmark = pytest.mark.asyncio

_SECRET = "made-up-pw-value-4711"
_NUMBER = 47114711
_MARKER = "[REDACTED:param_name]"
_NESTED: dict[str, Any] = {
    "name": "web",
    "spec": {"hosts": [{"name": "a", "credentials": {"password": _SECRET}}]},
}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BROADCAST_REDIS_URL", "redis://broadcast.test:6379")
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()
    reset_dispatcher_caches()
    clear_registry()
    d.received.clear()
    d.failures_left[0] = 0
    yield
    d.received.clear()
    d.failures_left[0] = 0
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


async def _wait(op_id: str, params: dict[str, Any]) -> ApprovalRequest:
    result = await _call(op_id, params)
    assert result.status == "awaiting_approval", result.error
    return await h.request(UUID(result.extras["approval_request_id"]))


async def _run(request_id: UUID) -> OperationResult:
    approved = await h.approve(request_id)
    result: OperationResult = await resume_dispatch_after_approval(
        operator=h.operator(sub="op-approver"), request=approved, params=None
    )
    return result


def _row_text(row: ApprovalRequest) -> str:
    """Every column of the stored row, as one text."""
    columns = ApprovalRequest.__table__.columns
    return "\n".join(f"{c.name}={getattr(row, c.name)!r}" for c in columns)


async def _store_entries(request_id: UUID) -> int:
    async with get_sessionmaker()() as s:
        rows = await s.scalars(
            select(ApprovalExecutionPayload).where(
                ApprovalExecutionPayload.request_id == request_id
            )
        )
        return len(list(rows))


async def _end_without_run(request_id: UUID, how: str) -> None:
    async with get_sessionmaker()() as s:
        if how == "reject":
            await reject_request(s, request_id, operator=h.operator(sub="op-approver"), reason="no")
        elif how == "withdraw":
            await withdraw_request(s, request_id, operator=h.operator(), reason="no")
        else:
            row = await s.get(ApprovalRequest, request_id)
            assert row is not None
            row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
            await s.flush()
            await expire_stale_requests(s, operator=expiry_operator(h.TENANT_ID))
        await s.commit()


# R1
@pytest.mark.parametrize("how", ["run", "reject", "withdraw", "expire"])
async def test_a_nested_password_stays_off_the_row_while_waiting_and_after_the_end(
    ops: AsyncSession, how: str
) -> None:
    row = await _wait(d.NOTE_OP_ID, _NESTED)

    assert row.params is None
    assert row.execution_handle is not None
    assert await _store_entries(row.id) == 1
    assert _SECRET not in _row_text(row)

    if how == "run":
        result = await _run(row.id)
        assert result.status == "ok", result.error
    else:
        await _end_without_run(row.id, how)

    after = await h.request(row.id)
    assert after.params is None
    assert _SECRET not in _row_text(after)
    assert await _store_entries(row.id) == 0


# R2
async def test_the_approved_run_sends_the_value_once(ops: AsyncSession) -> None:
    row = await _wait(d.NOTE_OP_ID, _NESTED)

    first = await _run(row.id)
    second = await resume_dispatch_after_approval(
        operator=h.operator(sub="op-approver"), request=await h.request(row.id), params=None
    )

    assert first.status == "ok", first.error
    assert second.status != "ok"
    assert d.received == [(d.NOTE_OP_ID, _NESTED)]


# R3
async def test_a_number_of_days_under_a_password_name_is_stored_as_today(
    ops: AsyncSession,
) -> None:
    params = {"name": "web", "extras": {"password_max_age_days": 90}}

    row = await _wait(d.NOTE_OP_ID, params)

    assert not holds_secret_named_value(params)
    assert row.params == params
    assert row.execution_handle is None
    result = await _run(row.id)
    assert result.status == "ok", result.error
    assert d.received == [(d.NOTE_OP_ID, params)]


# R4
async def test_without_a_store_key_such_a_call_is_refused(
    ops: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APPROVAL_HANDOFF_ENCRYPTION_KEY", "")
    get_settings.cache_clear()

    refused = await _call(d.NOTE_OP_ID, _NESTED)
    step = await _call(d.PARENT_OP_ID, {"vm": "vm-1", "admin_password": _SECRET})
    plain = await _call(d.NOTE_OP_ID, {"vm": "vm-42"})

    assert refused.status == "denied", refused.error
    assert refused.extras["reason"] == HANDOFF_KEY_MISSING_REASON
    assert step.status == "denied", step.error
    assert step.extras["reason"] == HANDOFF_KEY_MISSING_REASON
    assert plain.status == "awaiting_approval", plain.error
    async with get_sessionmaker()() as s:
        rows = list((await s.execute(select(ApprovalRequest))).scalars())
    assert [r.params for r in rows] == [{"vm": "vm-42"}]
    assert [op_id for op_id, _ in d.received] == [d.PARENT_OP_ID]


# R5, R9
async def test_an_old_row_with_plain_params_still_runs_and_is_cleaned_at_its_end(
    ops: AsyncSession,
) -> None:
    row = await _wait(d.NOTE_OP_ID, {"vm": "vm-42"})
    async with get_sessionmaker()() as s:
        stored = await s.get(ApprovalRequest, row.id)
        assert stored is not None
        stored.params = _NESTED
        stored.params_hash = compute_params_hash(_NESTED)
        await s.commit()

    result = await _run(row.id)

    assert result.status == "ok", result.error
    assert d.received == [(d.NOTE_OP_ID, _NESTED)]
    after = await h.request(row.id)
    assert after.params == {
        "name": "web",
        "spec": {"hosts": [{"name": "a", "credentials": _MARKER}]},
    }
    assert _SECRET not in _row_text(after)


# R6
@pytest.mark.parametrize(
    "params",
    [
        {"a": {"b": {"password": _SECRET}}},
        {"items": [{"x": 1}, {"apiToken": _SECRET}]},
        {"PassWord": _SECRET},
        {"name": "web", "password": ""},
        {"password": _SECRET + "x" * (100 * 1024)},
        {"password": "Pässwörd-пароль-密码-" + _SECRET},
        {"name": "web", "password": _NUMBER},
    ],
    ids=["two_deep", "in_list", "other_case", "empty", "long_100kb", "non_english", "number"],
)
async def test_odd_shapes_keep_the_params_only_in_the_store(
    ops: AsyncSession, params: dict[str, Any]
) -> None:
    row = await _wait(d.NOTE_OP_ID, params)

    assert row.params is None
    assert row.execution_handle is not None
    assert _SECRET not in _row_text(row)

    result = await _run(row.id)

    assert result.status == "ok", result.error
    assert d.received == [(d.NOTE_OP_ID, params)]
    assert (await h.request(row.id)).params is None


# R7
async def test_a_call_without_a_secret_value_is_stored_and_runs_as_today(
    ops: AsyncSession,
) -> None:
    params = {"vm": "vm-42", "state": "off", "password_set": True, "token": None}

    row = await _wait(d.NOTE_OP_ID, params)

    assert row.params == params
    assert row.execution_handle is None
    result = await _run(row.id)
    assert result.status == "ok", result.error
    assert d.received == [(d.NOTE_OP_ID, params)]


# R8
async def test_a_rerun_of_a_failed_run_needs_the_params_sent_again(ops: AsyncSession) -> None:
    d.failures_left[0] = 1
    row = await _wait(d.NOTE_OP_ID, _NESTED)
    failed = await _run(row.id)
    assert failed.status != "ok"

    with pytest.raises(RerunParamsRequiredError):
        await rerun_failed_request(operator=h.operator(), request_id=row.id)
    outcome = await rerun_failed_request(
        operator=h.operator(), request_id=row.id, params=dict(_NESTED)
    )

    assert outcome.result.status == "ok", outcome.result.error
    assert d.received == [(d.NOTE_OP_ID, _NESTED), (d.NOTE_OP_ID, _NESTED)]
    after = await h.request(row.id)
    assert after.params is None
    assert _SECRET not in _row_text(after)


# R10
@pytest.mark.parametrize("how", ["reject", "run"])
async def test_a_step_keeps_the_parent_params_with_a_password_off_the_row(
    ops: AsyncSession, how: str
) -> None:
    parent_params = {"vm": "vm-1", "admin_password": _SECRET}

    row = await _wait(d.PARENT_OP_ID, parent_params)

    assert row.op_id == h.STEP_A
    assert row.params is None
    assert row.resume_parent is not None
    assert set(row.resume_parent) <= {"op_id", "request_sent", "target"}
    assert row.resume_parent["op_id"] == d.PARENT_OP_ID
    # The parent's target record holds the target id, its host and its check
    # value, and nothing from the params.
    record = row.resume_parent["target"]
    assert record is None or set(record) == {"id", "fqdn", "hash"}
    assert "vm-1" not in str(record)
    assert row.execution_handle is not None
    assert _SECRET not in _row_text(row)

    if how == "run":
        result = await _run(row.id)
        assert result.status == "ok", result.error
        assert d.received == [(d.PARENT_OP_ID, parent_params), (d.PARENT_OP_ID, parent_params)]
    else:
        await _end_without_run(row.id, how)

    after = await h.request(row.id)
    assert after.resume_parent is not None
    assert set(after.resume_parent) <= {"op_id", "request_sent", "target"}
    assert _SECRET not in _row_text(after)
    assert await _store_entries(row.id) == 0


def test_a_number_counts_only_when_the_last_word_names_the_secret() -> None:
    assert holds_secret_named_value({"password": 4711})
    assert holds_secret_named_value({"settings": [{"name": "password", "value": 4711}]})
    assert not holds_secret_named_value({"password_max_age_days": 90})
    assert not holds_secret_named_value(
        {"settings": [{"name": "password_max_age_days", "value": 90}]}
    )
    assert not holds_secret_named_value({"password": True, "token": None})
