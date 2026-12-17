# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "uncertain" outcome of an approved change (#5025).

MEHO shows ``uncertain`` when it does not know if an approved change
happened: a lost vendor answer after the request was sent, a failed audit
write, or a restart in the middle of an approved run. These tests pin the
shared rule, the transport-fault rule, the summary, and the start-up
recovery. The console, reaper and dispatcher have their own tests next to
the code they cover.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditLog,
    Tenant,
)
from meho_backplane.operations import approval_restart_recovery as recovery_module
from meho_backplane.operations._errors import result_audit_commit_failed, result_connector_timeout
from meho_backplane.operations.approval_handoff import ApprovalExecutionPayload
from meho_backplane.operations.approval_handoff import store as store_handoff
from meho_backplane.operations.approval_outcome import resume_outcome, resume_outcome_from_envelope
from meho_backplane.operations.approval_queue import (
    ApprovalResultState,
    approval_result_state,
    result_state_of_envelope,
)
from meho_backplane.operations.approval_rerun import _not_failed_state
from meho_backplane.operations.approval_restart_recovery import (
    mark_interrupted_approvals_uncertain,
    recover_interrupted_approvals,
)
from meho_backplane.operations.uncertain_outcome import (
    UNCERTAIN_ADVICE,
    changes_target,
    envelope_is_uncertain,
    request_may_have_reached_vendor,
    result_interrupted_by_restart,
)
from meho_backplane.settings import get_settings

_REQUEST = httpx.Request("POST", "https://vendor.test/api/items")


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# The one rule every view shares
# ---------------------------------------------------------------------------


def test_envelope_rule_tells_ok_uncertain_and_failed_apart() -> None:
    assert result_state_of_envelope({"status": "ok"}) is ApprovalResultState.EXECUTED
    assert (
        result_state_of_envelope({"status": "error", "extras": {"error_code": "connector_error"}})
        is ApprovalResultState.FAILED
    )
    assert (
        result_state_of_envelope({"status": "error", "extras": {"execution_outcome": "uncertain"}})
        is ApprovalResultState.UNCERTAIN
    )


@pytest.mark.parametrize(
    "envelope",
    [
        None,
        {},
        {"status": "error"},
        {"status": "error", "extras": None},
        {"status": "error", "extras": "uncertain"},
        {"status": "error", "extras": {"execution_outcome": "certain"}},
        # An ok result never reads as uncertain, whatever its extras say.
        {"status": "ok", "extras": {"execution_outcome": "uncertain"}},
    ],
)
def test_odd_envelopes_are_not_uncertain(envelope: dict[str, Any] | None) -> None:
    assert envelope_is_uncertain(envelope) is False


def test_audit_commit_failed_result_is_uncertain_in_every_view() -> None:
    envelope = result_audit_commit_failed("vm.create", 5.0).model_dump(mode="json")
    assert result_state_of_envelope(envelope) is ApprovalResultState.UNCERTAIN
    summary = resume_outcome_from_envelope(envelope)
    assert summary.execution_outcome == "uncertain"
    assert summary.error_code == "audit_commit_failed"
    assert summary.guidance == UNCERTAIN_ADVICE


def test_every_uncertain_summary_carries_the_advice() -> None:
    """A timeout, a failed audit write and a restart store no guidance stamp.

    Their summary still says what to do: the fixed advice. The full result's
    ``remediation`` (owner-only) may say more.
    """
    timeout = result_connector_timeout(
        "vm.create", httpx.ReadTimeout("x", request=_REQUEST), 1.0, changes_target=True
    )
    for result in (
        timeout,
        result_audit_commit_failed("vm.create", 5.0),
        result_interrupted_by_restart("vm.create"),
    ):
        envelope = result.model_dump(mode="json")
        assert "approval_guidance" not in envelope["extras"]
        summary = resume_outcome_from_envelope(envelope)
        assert summary.execution_outcome == "uncertain"
        assert summary.guidance == UNCERTAIN_ADVICE
        assert "Do not run it again" in envelope["extras"]["remediation"]


def test_uncertain_summary_keeps_a_stored_guidance_stamp() -> None:
    envelope = {
        "status": "error",
        "extras": {
            "error_code": "result_unknown",
            "execution_outcome": "uncertain",
            "approval_guidance": "The VM waits on question _vmx1.",
        },
    }
    summary = resume_outcome_from_envelope(envelope)
    assert summary.execution_outcome == "uncertain"
    assert summary.guidance == "The VM waits on question _vmx1."


def test_real_error_summary_has_no_execution_outcome() -> None:
    summary = resume_outcome_from_envelope(
        {"status": "error", "extras": {"error_code": "connector_error"}}
    )
    assert summary.execution_outcome is None
    assert summary.guidance is None


def test_uncertain_run_is_not_offered_for_a_re_run() -> None:
    """Only a failed run can be re-run, so an uncertain one is refused."""
    request = ApprovalRequest(
        status=ApprovalRequestStatus.APPROVED.value,
        resumed_at=datetime.now(UTC),
        resume_result=result_interrupted_by_restart("vm.create").model_dump(mode="json"),
    )
    assert approval_result_state(request) is ApprovalResultState.UNCERTAIN
    assert _not_failed_state(request) == "uncertain"


# ---------------------------------------------------------------------------
# A timeout after sending
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ReadTimeout("x", request=_REQUEST),
        httpx.WriteTimeout("x", request=_REQUEST),
        httpx.ReadError("x", request=_REQUEST),
        httpx.RemoteProtocolError("x", request=_REQUEST),
    ],
)
def test_change_that_may_have_been_sent_is_uncertain(exc: httpx.TransportError) -> None:
    assert request_may_have_reached_vendor(exc)
    result = result_connector_timeout("vm.create", exc, 1.0, changes_target=True)
    assert result.status == "error"
    assert result.extras["error_code"] == "connector_timeout"
    assert result.extras["execution_outcome"] == "uncertain"
    assert result.extras["retry"] is False
    assert UNCERTAIN_ADVICE in (result.error or "")
    assert envelope_is_uncertain(result.model_dump(mode="json"))


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ConnectTimeout("x", request=_REQUEST),
        httpx.PoolTimeout("x", request=_REQUEST),
        httpx.ConnectError("x", request=_REQUEST),
        httpx.NetworkError("x", request=_REQUEST),
    ],
)
def test_change_that_was_not_sent_stays_a_plain_error(exc: httpx.TransportError) -> None:
    assert not request_may_have_reached_vendor(exc)
    result = result_connector_timeout("vm.create", exc, 1.0, changes_target=True)
    assert "execution_outcome" not in result.extras
    assert "retry" not in result.extras
    assert result.error == f"connector_timeout: {type(exc).__name__}"


def test_read_operation_timeout_stays_a_plain_error() -> None:
    result = result_connector_timeout(
        "vm.list", httpx.ReadTimeout("x", request=_REQUEST), 1.0, changes_target=False
    )
    assert "execution_outcome" not in result.extras
    assert result.error == "connector_timeout: ReadTimeout"
    # The default is a read, so a caller that says nothing keeps the old answer.
    default = result_connector_timeout("vm.list", httpx.ReadTimeout("x", request=_REQUEST), 1.0)
    assert default.extras == result.extras


@pytest.mark.parametrize(
    ("level", "expected"),
    [("safe", False), ("caution", True), ("dangerous", True), ("destructive", True), (None, True)],
)
def test_only_safe_is_a_read(level: str | None, expected: bool) -> None:
    assert changes_target(level) is expected


# ---------------------------------------------------------------------------
# After a restart
# ---------------------------------------------------------------------------

_TENANT = uuid.UUID("00000000-0000-0000-0000-000000005025")


async def _seed_request(
    *,
    status: str = ApprovalRequestStatus.APPROVED.value,
    resumed_at: datetime | None,
    resume_result: dict[str, Any] | None = None,
    op_id: str = "vm.create",
    tenant_id: uuid.UUID = _TENANT,
) -> uuid.UUID:
    request_id = uuid.uuid4()
    # Leave the column unset for "no result": a Python None would be stored as JSON null.
    result_kwargs = {} if resume_result is None else {"resume_result": resume_result}
    async with get_sessionmaker()() as session, session.begin():
        if await session.get(Tenant, tenant_id) is None:
            session.add(
                Tenant(id=tenant_id, slug=f"uncertain-{tenant_id.hex[-8:]}", name="Uncertain")
            )
            await session.flush()
        session.add(
            ApprovalRequest(
                id=request_id,
                tenant_id=tenant_id,
                run_id=None,
                principal_sub="requester",
                op_id=op_id,
                connector_id="vsphere-1.x",
                target_id=None,
                params_hash="0" * 64,
                params={"flavor": "small"},
                proposed_effect={"op_id": op_id},
                status=status,
                resumed_at=resumed_at,
                expires_at=datetime.now(UTC),
                **result_kwargs,
            )
        )
    return request_id


async def _load(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row


@pytest.mark.asyncio
async def test_started_request_with_no_result_becomes_uncertain_after_a_restart() -> None:
    started = await _seed_request(resumed_at=datetime.now(UTC))

    assert approval_result_state(await _load(started)) is ApprovalResultState.STARTED
    assert await recover_interrupted_approvals() >= 1

    row = await _load(started)
    assert approval_result_state(row) is ApprovalResultState.UNCERTAIN
    assert row.resume_result is not None
    assert row.resume_result["extras"]["error_code"] == "interrupted_by_restart"
    assert row.resume_result["extras"]["retry"] is False
    outcome = resume_outcome(row)
    assert outcome is not None and outcome.execution_outcome == "uncertain"
    # One audit row, linked from the stored result.
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == "approval.recovery")))
            .scalars()
            .all()
        )
    mine = [r for r in rows if r.payload.get("approval_request_id") == str(started)]
    assert len(mine) == 1
    assert mine[0].payload["execution_outcome"] == "uncertain"
    assert str(mine[0].id) == row.resume_result["audit_id"]


@pytest.mark.asyncio
async def test_recovery_never_runs_the_operation_and_leaves_other_requests_alone() -> None:
    from unittest.mock import AsyncMock, patch

    started = await _seed_request(resumed_at=datetime.now(UTC))
    not_started = await _seed_request(resumed_at=None)
    ran_ok = await _seed_request(resumed_at=datetime.now(UTC), resume_result={"status": "ok"})
    pending = await _seed_request(
        status=ApprovalRequestStatus.PENDING.value, resumed_at=datetime.now(UTC)
    )

    with patch(
        "meho_backplane.operations.approval_queue.resume_dispatch_after_approval",
        new_callable=AsyncMock,
    ) as resume:
        await recover_interrupted_approvals()
        resume.assert_not_called()

    assert approval_result_state(await _load(started)) is ApprovalResultState.UNCERTAIN
    assert approval_result_state(await _load(not_started)) is ApprovalResultState.NOT_STARTED
    assert approval_result_state(await _load(ran_ok)) is ApprovalResultState.EXECUTED
    assert (await _load(pending)).resume_result is None


@pytest.mark.asyncio
async def test_recovery_is_safe_to_run_twice() -> None:
    started = await _seed_request(resumed_at=datetime.now(UTC))
    await recover_interrupted_approvals()
    first = (await _load(started)).resume_result

    await recover_interrupted_approvals()

    assert (await _load(started)).resume_result == first


# ---------------------------------------------------------------------------
# After a restart: the encrypted stored run input is deleted
# ---------------------------------------------------------------------------

_MADE_UP_SECRET = "made-up-restart-secret-7731"


async def _store_run_input(request_id: uuid.UUID, tenant_id: uuid.UUID = _TENANT) -> None:
    """Give the request an encrypted stored run input that holds a made-up secret."""
    async with get_sessionmaker()() as session, session.begin():
        handle = store_handoff(
            session,
            request_id,
            tenant_id,
            {"params": {"flavor": "small", "password": _MADE_UP_SECRET}},
        )
        await session.flush()
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        request.execution_handle = handle


async def _run_input_rows(request_id: uuid.UUID) -> int:
    async with get_sessionmaker()() as session:
        rows = await session.scalars(
            select(ApprovalExecutionPayload).where(
                ApprovalExecutionPayload.request_id == request_id
            )
        )
        return len(list(rows))


async def _recovery_audit_rows(request_id: uuid.UUID) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == "approval.recovery")))
            .scalars()
            .all()
        )
    return [r for r in rows if r.payload.get("approval_request_id") == str(request_id)]


@pytest.mark.asyncio
async def test_recovery_deletes_the_stored_run_input_a_restart_left_behind() -> None:
    started = await _seed_request(resumed_at=datetime.now(UTC))
    await _store_run_input(started)
    assert await _run_input_rows(started) == 1

    await recover_interrupted_approvals()

    assert await _run_input_rows(started) == 0
    row = await _load(started)
    assert approval_result_state(row) is ApprovalResultState.UNCERTAIN
    (audit,) = await _recovery_audit_rows(started)
    assert audit.payload["run_input_removed"] is True
    # The made-up secret is in neither the stored result nor the audit row.
    assert _MADE_UP_SECRET not in json.dumps(row.resume_result)
    assert _MADE_UP_SECRET not in json.dumps(audit.payload, default=str)


@pytest.mark.asyncio
async def test_recovery_without_a_stored_run_input_says_so_in_the_audit_row() -> None:
    started = await _seed_request(resumed_at=datetime.now(UTC))

    await recover_interrupted_approvals()

    assert approval_result_state(await _load(started)) is ApprovalResultState.UNCERTAIN
    (audit,) = await _recovery_audit_rows(started)
    assert audit.payload["run_input_removed"] is False


@pytest.mark.asyncio
async def test_recovery_keeps_the_run_input_of_a_request_that_can_still_start() -> None:
    not_started = await _seed_request(resumed_at=None)
    await _store_run_input(not_started)

    await recover_interrupted_approvals()

    assert await _run_input_rows(not_started) == 1
    assert approval_result_state(await _load(not_started)) is ApprovalResultState.NOT_STARTED


@pytest.mark.asyncio
async def test_deleting_the_run_input_is_safe_to_run_twice() -> None:
    started = await _seed_request(resumed_at=datetime.now(UTC))
    await _store_run_input(started)
    await recover_interrupted_approvals()
    first = (await _load(started)).resume_result

    await recover_interrupted_approvals()

    assert await _run_input_rows(started) == 0
    assert (await _load(started)).resume_result == first
    assert len(await _recovery_audit_rows(started)) == 1


@pytest.mark.asyncio
async def test_recovery_of_one_tenant_leaves_the_other_tenants_run_input_alone() -> None:
    other_tenant = uuid.uuid4()
    mine = await _seed_request(resumed_at=datetime.now(UTC))
    theirs = await _seed_request(resumed_at=datetime.now(UTC), tenant_id=other_tenant)
    await _store_run_input(mine)
    await _store_run_input(theirs, tenant_id=other_tenant)

    async with get_sessionmaker()() as session:
        rows = await mark_interrupted_approvals_uncertain(session, tenant_id=_TENANT)
        await session.commit()

    assert theirs not in {r.id for r in rows}
    assert await _run_input_rows(mine) == 0
    assert await _run_input_rows(theirs) == 1
    assert (await _load(theirs)).resume_result is None


@pytest.mark.asyncio
async def test_a_failed_recovery_keeps_the_run_input_and_stores_no_result() -> None:
    """A failure rolls back the whole tenant: no result, no half-deleted input."""
    from unittest.mock import AsyncMock, patch

    failing_tenant = uuid.uuid4()
    other_tenant = uuid.uuid4()
    failing = await _seed_request(resumed_at=datetime.now(UTC), tenant_id=failing_tenant)
    other = await _seed_request(resumed_at=datetime.now(UTC), tenant_id=other_tenant)
    await _store_run_input(failing, tenant_id=failing_tenant)
    await _store_run_input(other, tenant_id=other_tenant)

    real_write = recovery_module._write_audit_row

    async def write_or_fail(session: Any, **kwargs: Any) -> None:
        if kwargs["request"].tenant_id == failing_tenant:
            raise RuntimeError("audit store is down")
        await real_write(session, **kwargs)

    with patch.object(
        recovery_module, "_write_audit_row", new=AsyncMock(side_effect=write_or_fail)
    ):
        await recover_interrupted_approvals()

    assert await _run_input_rows(failing) == 1
    assert (await _load(failing)).resume_result is None
    assert await _run_input_rows(other) == 0
    assert approval_result_state(await _load(other)) is ApprovalResultState.UNCERTAIN
