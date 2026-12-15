# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PostgreSQL tests for migration ``0207_create_approval_presence_failed_start``.

The SQLite twin is
``tests/migrations/test_migration_0207_create_approval_presence_failed_start.py``.
Here the migration runs on a real PostgreSQL that holds rows: an approval
request, a touch challenge and a console session in the tables around the
new one, and failed starts in the new table itself. The tests check:

* the downgrade drops the table with its rows and changes no other row;
* the upgrade makes the table again, empty, and changes no other row;
* the table takes the two reasons of the code and refuses any other text.

Without Docker the ``async_pg_url`` fixture skips the tests; CI runs them.
Tests are sync because :func:`alembic.command.upgrade` runs its own
:func:`asyncio.run`. Every test leaves the container at ``head``.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from meho_backplane.db.engine import reset_engine_for_testing
from meho_backplane.db.migrations import alembic_config
from meho_backplane.db.models import (
    APPROVAL_PRESENCE_NOT_STARTED_REASONS,
    ApprovalPresenceChallenge,
    ApprovalPresenceFailedStart,
    ApprovalRequest,
    ApprovalRequestStatus,
    Tenant,
    WebSession,
)

_REVISION = "0207"
_DOWN_REVISION = "0206"
_TABLE = "approval_presence_failed_start"

#: The rows of this test. Fixed ids, so the test counts only its own rows.
_TENANT = uuid.UUID("7979aaaa-0000-4000-8000-000000000001")
_REQUEST = uuid.UUID("7979aaaa-0000-4000-8000-000000000002")
_CHALLENGE = uuid.UUID("7979aaaa-0000-4000-8000-000000000003")
_SESSION = uuid.UUID("7979aaaa-0000-4000-8000-000000000004")
_AT = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)

#: The other tables of this test, each with the id column of the test's row.
_AROUND = {
    "approval_request": _REQUEST,
    "approval_presence_challenge": _CHALLENGE,
    "web_session": _SESSION,
}


def _failed_start(reason: str, challenge_id: uuid.UUID | None) -> ApprovalPresenceFailedStart:
    return ApprovalPresenceFailedStart(
        tenant_id=_TENANT,
        request_id=_REQUEST,
        session_mark="0" * 64,
        challenge_id=challenge_id,
        reason=reason,
        created_at=_AT,
    )


async def _clear(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text(f"DELETE FROM {_TABLE} WHERE tenant_id = :tenant"), {"tenant": _TENANT}
        )
        for table, row_id in _AROUND.items():
            await conn.execute(text(f"DELETE FROM {table} WHERE id = :id"), {"id": row_id})
        await conn.execute(text("DELETE FROM tenant WHERE id = :id"), {"id": _TENANT})


async def _seed(engine: AsyncEngine) -> None:
    """One approval request, one touch challenge, one console session, two failed starts."""
    async with async_sessionmaker(engine)() as session, session.begin():
        session.add(Tenant(id=_TENANT, slug="t-7979-migration", name="Tenant 7979"))
        await session.flush()
        session.add(
            ApprovalRequest(
                id=_REQUEST,
                tenant_id=_TENANT,
                principal_sub="agent-requester",
                op_id="example.item.delete",
                connector_id="example-1.x",
                params_hash="0" * 64,
                params={"name": "item-01"},
                proposed_effect={"op_id": "example.item.delete", "safety_level": "dangerous"},
                status=ApprovalRequestStatus.PENDING.value,
                created_at=_AT,
                expires_at=_AT + timedelta(days=1),
            )
        )
        session.add(
            ApprovalPresenceChallenge(
                id=_CHALLENGE,
                tenant_id=_TENANT,
                approver_sub="person-approver",
                request_ids=[str(_REQUEST)],
                binding_hash="1" * 64,
                server_random="2" * 64,
                card_hash="3" * 64,
                match_code="ABCDEF",
                created_at=_AT,
                expires_at=_AT + timedelta(seconds=120),
                channel="web",
                session_kind="console",
            )
        )
        session.add(
            WebSession(
                id=_SESSION,
                operator_sub="person-approver",
                tenant_id=_TENANT,
                expires_at=_AT + timedelta(hours=1),
                access_token=b"made-up-ciphertext",
                refresh_token=b"made-up-ciphertext",
            )
        )
        session.add(_failed_start(APPROVAL_PRESENCE_NOT_STARTED_REASONS[0], _CHALLENGE))
        session.add(_failed_start(APPROVAL_PRESENCE_NOT_STARTED_REASONS[1], None))


async def _rows_around(engine: AsyncEngine) -> dict[str, tuple[object, ...]]:
    """The test's row of each other table, as it is stored now."""
    found: dict[str, tuple[object, ...]] = {}
    async with engine.connect() as conn:
        for table, row_id in _AROUND.items():
            result = await conn.execute(
                text(f"SELECT * FROM {table} WHERE id = :id"), {"id": row_id}
            )
            found[table] = tuple(result.one())
    return found


async def _has_table(engine: AsyncEngine) -> bool:
    async with engine.connect() as conn:
        return await conn.run_sync(lambda sync_conn: inspect(sync_conn).has_table(_TABLE))


async def _failed_starts(engine: AsyncEngine) -> list[tuple[str, uuid.UUID | None]]:
    async with engine.connect() as conn:
        result = await conn.execute(
            text(
                f"SELECT reason, challenge_id FROM {_TABLE} WHERE tenant_id = :tenant "
                "ORDER BY reason"
            ),
            {"tenant": _TENANT},
        )
        return [(row[0], row[1]) for row in result]


async def _add(engine: AsyncEngine, reason: str) -> None:
    async with async_sessionmaker(engine)() as session, session.begin():
        session.add(_failed_start(reason, None))


def _run_on[T](url: str, step: Callable[[AsyncEngine], Awaitable[T]]) -> T:
    """Run one async step on its own engine, so no connection outlives an Alembic run."""

    async def _do() -> T:
        engine = create_async_engine(url)
        try:
            return await step(engine)
        finally:
            await engine.dispose()

    return asyncio.run(_do())


@pytest.fixture
def migration_cfg(integration_env: None, async_pg_url: str) -> Iterator[tuple[Config, str]]:
    """The container at ``head`` with the rows of this test; cleared afterwards."""
    reset_engine_for_testing()
    cfg = alembic_config()
    cfg.set_main_option("sqlalchemy.url", async_pg_url)
    command.upgrade(cfg, "head")
    _run_on(async_pg_url, _clear)
    _run_on(async_pg_url, _seed)
    try:
        yield cfg, async_pg_url
    finally:
        command.upgrade(cfg, "head")
        _run_on(async_pg_url, _clear)
        reset_engine_for_testing()


def test_down_and_up_run_with_rows_and_change_no_other_row(
    migration_cfg: tuple[Config, str],
) -> None:
    cfg, url = migration_cfg
    before = _run_on(url, _rows_around)
    assert _run_on(url, _failed_starts) == [
        (APPROVAL_PRESENCE_NOT_STARTED_REASONS[0], _CHALLENGE),
        (APPROVAL_PRESENCE_NOT_STARTED_REASONS[1], None),
    ]

    # Back: the table goes, with the two rows in it.
    command.downgrade(cfg, _DOWN_REVISION)
    assert _run_on(url, _has_table) is False
    assert _run_on(url, _rows_around) == before

    # Forward, on a database with rows in the tables around it.
    command.upgrade(cfg, _REVISION)
    assert _run_on(url, _has_table) is True
    assert _run_on(url, _failed_starts) == []
    assert _run_on(url, _rows_around) == before

    # The new table takes rows again.
    _run_on(url, lambda engine: _add(engine, APPROVAL_PRESENCE_NOT_STARTED_REASONS[0]))
    assert _run_on(url, _failed_starts) == [(APPROVAL_PRESENCE_NOT_STARTED_REASONS[0], None)]


def test_the_table_refuses_a_reason_that_is_not_on_the_list(
    migration_cfg: tuple[Config, str],
) -> None:
    _cfg, url = migration_cfg
    with pytest.raises(IntegrityError):
        _run_on(url, lambda engine: _add(engine, "any other text"))
    assert len(_run_on(url, _failed_starts)) == 2
