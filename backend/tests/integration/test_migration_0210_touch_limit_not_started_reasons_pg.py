# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PostgreSQL tests for migration ``0210_add_touch_limit_not_started_reasons``.

The SQLite twin is
``tests/migrations/test_migration_0210_add_touch_limit_not_started_reasons.py``.
Here the migration runs on a real PostgreSQL whose table holds a row for
each reason. The tests check:

* at ``head`` the table takes every reason of the code and refuses any
  other text;
* the downgrade deletes the rows with one of the two new reasons, keeps
  the others, and the table then refuses a new reason;
* the upgrade keeps the rows and takes the new reasons again.

Without Docker the ``async_pg_url`` fixture skips the tests; CI runs them.
Tests are sync because :func:`alembic.command.upgrade` runs its own
:func:`asyncio.run`. Every test leaves the container at ``head``.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from meho_backplane.db.engine import reset_engine_for_testing
from meho_backplane.db.migrations import alembic_config
from meho_backplane.db.models import APPROVAL_PRESENCE_NOT_STARTED_REASONS

_REVISION = "0210"
_DOWN_REVISION = "0209"
_TABLE = "approval_presence_failed_start"
_BEFORE = ("not_started_keycloak_unavailable", "not_started_not_configured")
_NEW = ("not_started_counter_unavailable", "not_started_rate_limited")

#: The tenant of this test's rows, so the test counts only its own rows.
_TENANT = uuid.UUID("6218aaaa-0000-4000-8000-000000000001")
_AT = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


async def _add(engine: AsyncEngine, reason: str) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text(
                f"INSERT INTO {_TABLE} (id, tenant_id, request_id, session_mark, "
                "challenge_id, reason, created_at) "
                "VALUES (:id, :tenant, :request, :mark, NULL, :reason, :at)"
            ),
            {
                "id": uuid.uuid4(),
                "tenant": _TENANT,
                "request": uuid.uuid4(),
                "mark": "0" * 64,
                "reason": reason,
                "at": _AT,
            },
        )


async def _reasons(engine: AsyncEngine) -> list[str]:
    async with engine.connect() as conn:
        result = await conn.execute(
            text(f"SELECT reason FROM {_TABLE} WHERE tenant_id = :tenant ORDER BY reason"),
            {"tenant": _TENANT},
        )
        return list(result.scalars())


async def _clear(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await conn.execute(
            text(f"DELETE FROM {_TABLE} WHERE tenant_id = :tenant"), {"tenant": _TENANT}
        )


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
    """The container at ``head`` with one row for each reason; cleared afterwards."""
    reset_engine_for_testing()
    cfg = alembic_config()
    cfg.set_main_option("sqlalchemy.url", async_pg_url)
    command.upgrade(cfg, "head")
    _run_on(async_pg_url, _clear)
    for reason in (*_BEFORE, *_NEW):
        _run_on(async_pg_url, lambda engine, reason=reason: _add(engine, reason))
    try:
        yield cfg, async_pg_url
    finally:
        command.upgrade(cfg, "head")
        _run_on(async_pg_url, _clear)
        reset_engine_for_testing()


def test_the_table_takes_the_reasons_of_the_code_and_no_other_text(
    migration_cfg: tuple[Config, str],
) -> None:
    _cfg, url = migration_cfg
    assert set(APPROVAL_PRESENCE_NOT_STARTED_REASONS) == {*_BEFORE, *_NEW}
    assert _run_on(url, _reasons) == sorted((*_BEFORE, *_NEW))
    with pytest.raises(IntegrityError):
        _run_on(url, lambda engine: _add(engine, "any other text"))


def test_down_deletes_the_rows_with_a_new_reason_and_up_takes_them_again(
    migration_cfg: tuple[Config, str],
) -> None:
    cfg, url = migration_cfg

    command.downgrade(cfg, _DOWN_REVISION)
    assert _run_on(url, _reasons) == sorted(_BEFORE)
    with pytest.raises(IntegrityError):
        _run_on(url, lambda engine: _add(engine, _NEW[0]))

    command.upgrade(cfg, _REVISION)
    assert _run_on(url, _reasons) == sorted(_BEFORE)
    _run_on(url, lambda engine: _add(engine, _NEW[1]))
    assert _run_on(url, _reasons) == sorted((*_BEFORE, _NEW[1]))
