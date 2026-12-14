# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PostgreSQL tests for the start step ``operations/old_policy_rows.py``.

The SQLite twin is ``tests/test_old_policy_rows_at_start.py``. The lock that
lets several pods start at once exists only on PostgreSQL, so here:

* three starts at the same moment end in the state of one start, and a
  further start changes nothing;
* a start waits while another start holds the lock, and then converts.

Without Docker the ``async_pg_url`` fixture skips the tests; CI runs them.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from sqlalchemy import delete, select, text

from meho_backplane.db.engine import get_engine, get_sessionmaker
from meho_backplane.db.models import OperationPolicyOverride, SandboxDeleteGrant
from meho_backplane.operations import old_policy_rows
from meho_backplane.operations.old_policy_rows import convert_old_policy_rows

# "tenant-a", which the ``pg_engine`` fixture seeds: the delete grant needs a tenant row.
_TENANT = uuid.UUID("11111111-1111-1111-1111-111111111111")
_FIX = {"product": "oldrowspg", "version": "1.x", "impl_id": "oldrowspg"}


@pytest.fixture
async def _rows(pg_engine: None) -> AsyncIterator[None]:
    """Two edits as 0.49 stores them, one made on 0.50, one live delete grant."""
    async with get_sessionmaker()() as session, session.begin():
        for op_id, fields in (
            ("oldrowspg.vm.on", {"requires_approval": True}),
            ("oldrowspg.vm.off", {"safety_level": "caution", "requires_approval": False}),
            ("oldrowspg.vm.raised", {"safety_level": "dangerous"}),
        ):
            session.add(
                OperationPolicyOverride(op_id=op_id, set_by_sub="admin-a", **_FIX, **fields)
            )
        session.add(
            SandboxDeleteGrant(
                tenant_id=_TENANT,
                principal_sub="service:oldrowspg",
                op_id="oldrowspg.vm.delete",
                connector_id="oldrowspg-1.x",
                reason="made on 0.49",
                created_by_sub="admin-a",
            )
        )
    yield
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            delete(OperationPolicyOverride).where(OperationPolicyOverride.product == "oldrowspg")
        )
        await session.execute(
            delete(SandboxDeleteGrant).where(SandboxDeleteGrant.tenant_id == _TENANT)
        )


async def _state() -> list[tuple[Any, ...]]:
    async with get_sessionmaker()() as session:
        edits = (
            await session.execute(
                select(OperationPolicyOverride).where(
                    OperationPolicyOverride.product == "oldrowspg"
                )
            )
        ).scalars()
        grants = (
            await session.execute(
                select(SandboxDeleteGrant).where(SandboxDeleteGrant.tenant_id == _TENANT)
            )
        ).scalars()
        return sorted(
            [(e.op_id, e.safety_level, e.requires_approval) for e in edits]
            + [("grant", g.revoked_at, g.revoked_by_sub) for g in grants],
            key=repr,
        )


@pytest.mark.usefixtures("_rows")
async def test_three_starts_at_once_end_in_the_state_of_one_start() -> None:
    await asyncio.gather(*(convert_old_policy_rows() for _ in range(3)))
    both = await _state()

    await convert_old_policy_rows()

    assert await _state() == both
    edits = {row[0]: row[1:] for row in both if row[0] != "grant"}
    assert edits == {
        "oldrowspg.vm.on": ("destructive", None),
        "oldrowspg.vm.off": ("caution", None),
        "oldrowspg.vm.raised": ("dangerous", None),
    }
    (grant,) = [row for row in both if row[0] == "grant"]
    assert grant[1] is not None
    assert grant[2] == "system:policy-0.50"


@pytest.mark.usefixtures("_rows")
async def test_a_start_waits_while_another_start_holds_the_lock() -> None:
    async with get_engine().connect() as holder:
        await holder.begin()
        await holder.execute(
            text("SELECT pg_advisory_xact_lock(:k)"), {"k": old_policy_rows._LOCK_KEY}
        )
        start = asyncio.create_task(convert_old_policy_rows())
        await asyncio.sleep(1.0)
        assert not start.done()
        assert ("oldrowspg.vm.on", None, True) in await _state()
        await holder.rollback()

    await asyncio.wait_for(start, timeout=30)
    assert ("oldrowspg.vm.on", "destructive", None) in await _state()
