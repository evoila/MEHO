# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PostgreSQL tests for the start step ``operations/old_policy_rows.py``.

The SQLite twin is ``tests/test_old_policy_rows_at_start.py``. The lock that
lets several pods start at once exists only on PostgreSQL, so here:

* three starts at the same moment end in the state of one start, and a
  further start changes nothing;
* a start waits while another start holds the lock, and then converts;
* a start that finds the lock taken for longer than its time limit stops;
* a start and a live edit of the same operation take turns: when the edit
  read the row first, the edit wins and keeps the level the admin set;
  when the start converted the row first, the edit reads ``destructive``;
* a start converts more flagged edits than one statement of the
  PostgreSQL driver can name (32,767 parameters).

Without Docker the ``async_pg_url`` fixture skips the tests; CI runs them.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from sqlalchemy import delete, func, insert, select, text

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_engine, get_sessionmaker
from meho_backplane.db.models import (
    EndpointDescriptor,
    OperationPolicyOverride,
    SandboxDeleteGrant,
)
from meho_backplane.operations import old_policy_rows, op_policy
from meho_backplane.operations.old_policy_rows import OldPolicyRowsError, convert_old_policy_rows
from meho_backplane.operations.op_policy import PolicyEditResult, apply_policy_edit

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


@pytest.mark.usefixtures("_rows")
async def test_a_start_stops_when_the_lock_is_not_free_in_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(old_policy_rows, "_LOCK_WAIT", "1s")
    async with get_engine().connect() as holder:
        await holder.begin()
        await holder.execute(
            text("SELECT pg_advisory_xact_lock(:k)"), {"k": old_policy_rows._LOCK_KEY}
        )
        with pytest.raises(OldPolicyRowsError, match="a session that holds a lock"):
            await asyncio.wait_for(convert_old_policy_rows(), timeout=30)
        await holder.rollback()

    assert ("oldrowspg.vm.on", None, True) in await _state()


# An edit as 0.49 stores it: caution, with "approval on".
_EDITED = "oldrowspg.vm.edit"


async def _old_edit() -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            OperationPolicyOverride(
                op_id=_EDITED,
                set_by_sub="admin-a",
                safety_level="caution",
                requires_approval=True,
                **_FIX,
            )
        )


async def _edited_row() -> tuple[str | None, bool | None]:
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(OperationPolicyOverride).where(OperationPolicyOverride.op_id == _EDITED)
            )
        ).scalar_one()
        return row.safety_level, row.requires_approval


async def _approval_off_at_caution() -> PolicyEditResult:
    """A platform admin who signed in just now sets caution with approval off."""
    admin = Operator(
        sub="admin-pg",
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        platform_admin=True,
        auth_time=int(time.time()),
    )
    row = EndpointDescriptor(
        op_id=_EDITED,
        method="POST",
        source_kind="typed",
        safety_level="safe",
        requires_approval=False,
        parameter_schema={},
        **_FIX,
    )
    async with get_sessionmaker()() as session, session.begin():
        return await apply_policy_edit(
            session,
            row=row,
            scope_tenant_id=None,
            operator=admin,
            safety_level="caution",
            requires_approval=False,
            reason="the team checks each call",
            tighten_only=False,
        )


@pytest.mark.usefixtures("_rows")
async def test_an_edit_that_read_the_row_first_keeps_the_level_the_admin_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _old_edit()
    read, go_on = asyncio.Event(), asyncio.Event()
    load = op_policy.load_overrides

    async def read_and_hold(*args: Any, **kwargs: Any) -> Any:
        found = await load(*args, **kwargs)
        read.set()
        await go_on.wait()
        return found

    monkeypatch.setattr(op_policy, "load_overrides", read_and_hold)
    edit = asyncio.create_task(_approval_off_at_caution())
    await asyncio.wait_for(read.wait(), timeout=30)

    start = asyncio.create_task(convert_old_policy_rows())
    await asyncio.sleep(1.0)
    assert not start.done()
    go_on.set()
    await asyncio.wait_for(edit, timeout=30)
    await asyncio.wait_for(start, timeout=30)

    assert await _edited_row() == ("caution", None)


@pytest.mark.usefixtures("_rows")
async def test_an_edit_during_the_start_reads_the_converted_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _old_edit()
    converted, go_on = asyncio.Event(), asyncio.Event()
    changed = old_policy_rows._changed

    async def change_and_hold(*args: Any, **kwargs: Any) -> int:
        count = await changed(*args, **kwargs)
        converted.set()
        await go_on.wait()
        return count

    monkeypatch.setattr(old_policy_rows, "_changed", change_and_hold)
    start = asyncio.create_task(convert_old_policy_rows())
    await asyncio.wait_for(converted.wait(), timeout=30)

    edit = asyncio.create_task(_approval_off_at_caution())
    await asyncio.sleep(1.0)
    assert not edit.done()
    go_on.set()
    await asyncio.wait_for(start, timeout=30)
    result = await asyncio.wait_for(edit, timeout=30)

    assert result.changes["safety_level"] == {"old": "destructive", "new": "caution"}
    assert await _edited_row() == ("caution", None)


#: More flagged edits than one statement can name: 2 operations in 16,400 tenants.
_MANY_TENANTS = 16_400


@pytest.fixture
async def _many_edits(pg_engine: None) -> AsyncIterator[None]:
    edit = {**_FIX, "product": "oldrowsbig", "requires_approval": True, "set_by_sub": "admin-a"}
    rows = [
        {**edit, "op_id": op_id, "tenant_id": uuid.uuid4()}
        for op_id in ("oldrowsbig.vm.on", "oldrowsbig.vm.reset")
        for _ in range(_MANY_TENANTS)
    ]
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(insert(OperationPolicyOverride), rows)
    yield
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            delete(OperationPolicyOverride).where(OperationPolicyOverride.product == "oldrowsbig")
        )


@pytest.mark.usefixtures("_many_edits")
async def test_a_start_converts_more_edits_than_one_statement_can_name() -> None:
    await convert_old_policy_rows()

    async with get_sessionmaker()() as session:
        found = (
            await session.execute(
                select(
                    OperationPolicyOverride.safety_level,
                    OperationPolicyOverride.requires_approval,
                    func.count(),
                )
                .where(OperationPolicyOverride.product == "oldrowsbig")
                .group_by(
                    OperationPolicyOverride.safety_level, OperationPolicyOverride.requires_approval
                )
            )
        ).all()
    assert [tuple(row) for row in found] == [("destructive", None, 2 * _MANY_TENANTS)]
