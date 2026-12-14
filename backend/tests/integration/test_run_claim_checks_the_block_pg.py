# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Real-PostgreSQL check: the run claim of an approved request and the block of its asker.

* The claim statement asks, in the same statement, that no block holds the
  login that asked (:func:`~meho_backplane.operations.approval_queue.asker_not_blocked`).
  With a block row stored, the claim is lost and the request keeps a free
  claim; with none, it is won.
* The block's end step reads the selected requests with a row lock and
  takes their claims before it commits
  (``approval_queue._approved_not_run``). A run's claim that comes meanwhile
  waits for the lock, then finds the claim taken and loses.

SQLite (the unit-suite driver) runs on one connection, so only a real
PostgreSQL shows a second session that waits for a row lock.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, PrincipalBlock
from meho_backplane.operations import approval_queue
from meho_backplane.operations.approval_queue import claim_resume

#: The tenant ``pg_engine`` seeds on entry.
_TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
_OP_ID = "vault.sample.update"


async def _approved(asker_sub: str) -> ApprovalRequest:
    """An approved request of *asker_sub* with a free claim."""
    now = datetime.now(UTC)
    request = ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=_TENANT,
        principal_sub=asker_sub,
        op_id=_OP_ID,
        connector_id="vault-1.x",
        params_hash="hash-of-the-params",
        params={"name": "one"},
        proposed_effect={"op_id": _OP_ID},
        status=ApprovalRequestStatus.APPROVED.value,
        created_at=now,
        expires_at=now + timedelta(hours=1),
        decided_at=now,
        reviewed_by="approver-person",
    )
    async with get_sessionmaker()() as session:
        session.add(request)
        await session.commit()
        await session.refresh(request)
        session.expunge(request)
    return request


async def _blocked(sub: str) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            PrincipalBlock(
                sub=sub,
                scope=str(_TENANT),
                tenant_id=_TENANT,
                reason="left the team",
                blocked_by_sub="admin-person",
                blocked_at=datetime.now(UTC),
            )
        )
        await session.commit()


async def _resumed_at(request_id: uuid.UUID) -> datetime | None:
    async with get_sessionmaker()() as session:
        return await session.scalar(
            select(ApprovalRequest.resumed_at).where(ApprovalRequest.id == request_id)
        )


@pytest.mark.asyncio
async def test_the_claim_is_lost_while_a_block_holds_the_asker(pg_engine: None) -> None:
    free = await _approved("asker-free")
    blocked = await _approved("asker-blocked")
    await _blocked("asker-blocked")

    assert await claim_resume(free.id, asker=free)
    assert not await claim_resume(blocked.id, asker=blocked)

    assert await _resumed_at(free.id) is not None
    assert await _resumed_at(blocked.id) is None


@pytest.mark.asyncio
async def test_a_run_claim_waits_for_the_row_lock_of_the_end_step_and_then_loses(
    pg_engine: None,
) -> None:
    request = await _approved("asker-x")

    async with get_sessionmaker()() as end_step:
        locked = (
            await end_step.scalars(
                select(ApprovalRequest)
                .where(ApprovalRequest.id == request.id, ApprovalRequest.resumed_at.is_(None))
                .with_for_update()
            )
        ).all()
        assert len(locked) == 1
        claim = asyncio.create_task(claim_resume(request.id, asker=request))
        await asyncio.sleep(1.0)
        # The run's claim waits for the row lock of the end step.
        assert not claim.done()
        await end_step.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == request.id)
            .values(resumed_at=datetime.now(UTC))
        )
        await end_step.commit()

    assert await asyncio.wait_for(claim, timeout=10.0) is False


@pytest.mark.asyncio
async def test_the_end_step_takes_the_claims_of_the_blocked_logins_requests(
    pg_engine: None,
) -> None:
    mine = await _approved("asker-y")
    other = await _approved("asker-z")

    claimed = await approval_queue._approved_not_run("asker-y", _TENANT, by_name=False)

    assert [row.id for row in claimed] == [mine.id]
    assert await _resumed_at(mine.id) is not None
    assert await _resumed_at(other.id) is None
    # A run's claim of the request finds it taken.
    assert not await claim_resume(mine.id, asker=mine)
