# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PostgreSQL test: a block revokes the live run approvals of the person who approved.

The SQLite tests are in ``tests/test_run_approvals.py``. Here the same
step runs on PostgreSQL, where the times carry a time zone and the update
gives back the ids it changed:

* a block in one tenant revokes the live run approval of the person there,
  with one audit row;
* an expired one, one in another tenant and one of another person stay;
* an approve and a block of the same person take turns: a block waits for
  an approve that has not committed and revokes it, and an approve that
  waited for a block stores nothing;
* a revoke by a person at the moment of a block keeps the block's values.

Without Docker the ``async_pg_url`` fixture skips the test; CI runs it.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import delete, select, text

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.principal_block import block_principal, reset_block_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, PrincipalBlock, RunApproval
from meho_backplane.operations import run_approvals
from meho_backplane.operations.run_approvals import (
    BLOCKED_APPROVER_REASON,
    RunApprovalApproverBlockedError,
    RunApprovalConflictError,
    RunApprovalService,
    _approve_if_still_pending,
)

# The two tenants the ``pg_engine`` fixture seeds.
_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")
_APPROVER = "pg-approver"


def _row(
    tenant_id: uuid.UUID,
    work_ref: str,
    *,
    approver: str = _APPROVER,
    expired: bool = False,
    pending: bool = False,
) -> RunApproval:
    now = datetime.now(UTC)
    return RunApproval(
        tenant_id=tenant_id,
        principal_sub="svc-pg",
        work_ref=work_ref,
        entries=[{"connector_id": "vmware-rest-9.0", "op_id": "POST:/vcenter/vm"}],
        reason="build",
        requested_at=now - timedelta(hours=2),
        expires_at=now - timedelta(hours=1) if expired else now + timedelta(hours=1),
        approved_at=None if pending else now - timedelta(hours=2),
        approved_by_sub=None if pending else approver,
    )


@pytest.fixture
async def _rows(pg_engine: None) -> AsyncIterator[dict[str, uuid.UUID]]:
    rows = {
        "live": _row(_TENANT_A, "run-live"),
        "expired": _row(_TENANT_A, "run-expired", expired=True),
        "other_tenant": _row(_TENANT_B, "run-other-tenant"),
        "other_person": _row(_TENANT_A, "run-other-person", approver="pg-other"),
        "pending": _row(_TENANT_A, "run-pending", pending=True),
    }
    async with get_sessionmaker()() as session, session.begin():
        session.add_all(rows.values())
    reset_block_cache()
    yield {name: row.id for name, row in rows.items()}
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(delete(PrincipalBlock).where(PrincipalBlock.sub == _APPROVER))
    reset_block_cache()


def _admin(sub: str = "pg-admin") -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )


async def _stored(run_approval_id: uuid.UUID) -> RunApproval:
    async with get_sessionmaker()() as session:
        row = await session.get(RunApproval, run_approval_id)
    assert row is not None
    return row


async def _approve(run_approval_id: uuid.UUID) -> None:
    """The approve step of the person, in its own transaction."""
    async with get_sessionmaker()() as session:
        row = await session.get(RunApproval, run_approval_id)
        assert row is not None
        await _approve_if_still_pending(
            session, row, _APPROVER, approver_role="Admin", approver_relation="other_person"
        )
        await session.commit()


async def _waits_on_a_lock(task: asyncio.Task[Any]) -> bool:
    """True once a session waits for a transaction lock; False when *task* ends first."""
    query = text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE wait_event_type = 'Lock' AND wait_event = 'advisory'"
    )
    for _ in range(200):
        if task.done():
            return False
        async with get_sessionmaker()() as session:
            if (await session.scalar(query)) or 0:
                return True
        await asyncio.sleep(0.05)
    return False


async def test_a_block_revokes_only_the_live_run_approval_in_its_tenant(
    _rows: dict[str, uuid.UUID],
) -> None:
    admin = _admin()

    _, ended = await block_principal(admin, _APPROVER, "left the team")

    assert ended == 1
    async with get_sessionmaker()() as session:
        query = select(RunApproval).where(RunApproval.principal_sub == "svc-pg")
        stored = {row.id: row for row in (await session.scalars(query)).all()}
        audit = [
            row
            for row in (await session.scalars(select(AuditLog))).all()
            if row.payload.get("op_id") == "run_approval.revoke"
        ]
    assert stored[_rows["live"]].revoked_at is not None
    assert stored[_rows["live"]].revoked_by_sub == "pg-admin"
    for name in ("expired", "other_tenant", "other_person", "pending"):
        assert stored[_rows[name]].revoked_at is None, name
    (row,) = audit
    assert row.tenant_id == _TENANT_A
    assert row.payload["run_approval_id"] == str(_rows["live"])


async def test_a_block_waits_for_an_approve_of_the_same_person_and_revokes_it(
    _rows: dict[str, uuid.UUID],
) -> None:
    pending = _rows["pending"]
    async with get_sessionmaker()() as session:
        row = await session.get(RunApproval, pending)
        assert row is not None
        await _approve_if_still_pending(
            session, row, _APPROVER, approver_role="Admin", approver_relation="other_person"
        )
        # The approve is written and not committed when the block starts.
        blocking = asyncio.create_task(block_principal(_admin(), _APPROVER, "left the team"))
        waited = await _waits_on_a_lock(blocking)
        await session.commit()
    _, ended = await blocking

    assert waited
    assert ended == 2
    stored = await _stored(pending)
    assert stored.approved_by_sub == _APPROVER
    assert stored.revoked_by_sub == "pg-admin"
    assert stored.revoked_reason == BLOCKED_APPROVER_REASON


async def test_an_approve_that_waited_for_a_block_of_the_same_person_stores_nothing(
    _rows: dict[str, uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    pending = _rows["pending"]
    revoked = asyncio.Event()
    commit = asyncio.Event()
    revoke_all = run_approvals.end_for_blocked_approver

    async def _held_open(*args: Any, **kwargs: Any) -> int:
        ended = await revoke_all(*args, **kwargs)
        revoked.set()
        await commit.wait()
        return ended

    # The block keeps its transaction open after its revokes, until the approve waits.
    monkeypatch.setattr(run_approvals, "end_for_blocked_approver", _held_open)
    blocking = asyncio.create_task(block_principal(_admin(), _APPROVER, "left the team"))
    await revoked.wait()
    approving = asyncio.create_task(_approve(pending))
    waited = await _waits_on_a_lock(approving)
    commit.set()
    _, ended = await blocking

    assert waited
    with pytest.raises(RunApprovalApproverBlockedError):
        await approving
    assert ended == 1
    stored = await _stored(pending)
    assert stored.approved_at is None
    assert stored.approved_by_sub is None


async def test_a_revoke_by_a_person_at_the_moment_of_a_block_keeps_the_blocks_values(
    _rows: dict[str, uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    live = _rows["live"]
    load = run_approvals._load

    async def _block_after_the_read(*args: Any, **kwargs: Any) -> RunApproval:
        row = await load(*args, **kwargs)
        # The revoke read the live row; the block commits before the revoke writes.
        await block_principal(_admin(), _APPROVER, "left the team")
        return row

    monkeypatch.setattr(run_approvals, "_load", _block_after_the_read)

    with pytest.raises(RunApprovalConflictError):
        await RunApprovalService().revoke(_admin("pg-person"), live, "not needed")

    stored = await _stored(live)
    assert stored.revoked_by_sub == "pg-admin"
    assert stored.revoked_reason == BLOCKED_APPROVER_REASON
