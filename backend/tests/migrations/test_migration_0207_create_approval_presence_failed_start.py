# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for ``0207_create_approval_presence_failed_start``.

The migration creates ``approval_presence_failed_start`` and the index of
its one lookup. ``downgrade()`` drops them, with the rows in the table.
Every step targets this migration's own revision (``0207``) and its
``down_revision`` (``0206``), never ``head``. The PostgreSQL twin is
``tests/integration/test_migration_0207_approval_presence_failed_start_pg.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine as sa_create_engine
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from meho_backplane.db.engine import reset_engine_for_testing
from meho_backplane.db.migrations import alembic_config
from meho_backplane.settings import get_settings

_REVISION = "0207"
_DOWN_REVISION = "0206"
_TABLE = "approval_presence_failed_start"
_INDEX = "approval_presence_failed_start_request_idx"
#: The reasons this migration allows. Migration ``0210`` adds more; its
#: test checks that the CHECK and the list of the code name the same ones.
_REASONS = ("not_started_keycloak_unavailable", "not_started_not_configured")
_INSERT = text(
    f"INSERT INTO {_TABLE} (id, tenant_id, request_id, session_mark, challenge_id, "
    "reason, created_at) VALUES (:id, :tenant, :request, :mark, :challenge, :reason, :at)"
)


@pytest.fixture
def alembic_cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[tuple[Config, str]]:
    db_path = tmp_path / "migration_0207.db"
    async_url = f"sqlite+aiosqlite:///{db_path}"
    monkeypatch.setenv("DATABASE_URL", async_url)
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_engine_for_testing()
    cfg = alembic_config()
    cfg.set_main_option("sqlalchemy.url", async_url)
    try:
        yield cfg, f"sqlite:///{db_path}"
    finally:
        get_settings.cache_clear()
        reset_engine_for_testing()


def _inspect(sync_url: str) -> tuple[set[str], set[str], set[str]]:
    engine = sa_create_engine(sync_url)
    try:
        insp = inspect(engine)
        tables = set(insp.get_table_names())
        if _TABLE not in tables:
            return tables, set(), set()
        columns = {c["name"] for c in insp.get_columns(_TABLE)}
        indexes = {i["name"] for i in insp.get_indexes(_TABLE)}
        return tables, columns, indexes
    finally:
        engine.dispose()


def _insert(sync_url: str, *, reason: str, challenge: uuid.UUID | None) -> None:
    engine = sa_create_engine(sync_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                _INSERT,
                {
                    "id": uuid.uuid4().hex,
                    "tenant": uuid.uuid4().hex,
                    "request": uuid.uuid4().hex,
                    "mark": "0" * 64,
                    "challenge": challenge.hex if challenge else None,
                    "reason": reason,
                    "at": datetime(2026, 12, 8, tzinfo=UTC),
                },
            )
    finally:
        engine.dispose()


def _count(sync_url: str) -> int:
    engine = sa_create_engine(sync_url)
    try:
        with engine.connect() as conn:
            return int(conn.execute(text(f"SELECT count(*) FROM {_TABLE}")).scalar_one())
    finally:
        engine.dispose()


def test_up_creates_the_table_and_down_drops_it_with_its_rows(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    assert _TABLE not in _inspect(sync_url)[0]

    command.upgrade(cfg, _REVISION)
    tables, columns, indexes = _inspect(sync_url)
    assert _TABLE in tables
    assert columns == {
        "id",
        "tenant_id",
        "request_id",
        "session_mark",
        "challenge_id",
        "reason",
        "created_at",
    }
    assert _INDEX in indexes
    _insert(sync_url, reason=_REASONS[0], challenge=uuid.uuid4())
    _insert(sync_url, reason=_REASONS[1], challenge=None)
    assert _count(sync_url) == 2

    command.downgrade(cfg, _DOWN_REVISION)
    assert _TABLE not in _inspect(sync_url)[0]

    command.upgrade(cfg, _REVISION)
    assert _TABLE in _inspect(sync_url)[0]
    assert _count(sync_url) == 0


def test_the_table_takes_only_the_two_reasons_of_this_migration(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    command.upgrade(cfg, _REVISION)

    for reason in _REASONS:
        _insert(sync_url, reason=reason, challenge=None)
    with pytest.raises(IntegrityError):
        _insert(sync_url, reason="any other text", challenge=None)
    assert _count(sync_url) == len(_REASONS)
