# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for Alembic migration ``0211_add_endpoint_descriptor_rules_version``.

The migration adds one nullable column, ``rules_version``, to
``endpoint_descriptor``. The tests check that ``upgrade`` adds it as ``NULL``
on an old row and keeps the row's values and the table's indexes, that
``downgrade`` drops it and keeps the row, and that the change round-trips.
SQLite is the test driver.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine as sa_create_engine
from sqlalchemy import inspect, text

from meho_backplane.db.engine import reset_engine_for_testing
from meho_backplane.db.migrations import alembic_config
from meho_backplane.settings import get_settings

_REVISION = "0211"
_DOWN_REVISION = "0210"
_COLUMN = "rules_version"

_ROW_INSERT = (
    "INSERT INTO endpoint_descriptor (id, product, version, impl_id, op_id, source_kind, "
    "method, path, tags, parameter_schema, safety_level, requires_approval, is_enabled, "
    "needs_reingest, created_at, updated_at, deletes) VALUES ('{id}', 'example', '1.0', "
    "'example', 'POST:/items/{{id}}/action', 'ingested', 'POST', '/items/{{id}}/action', "
    "'[]', '{{}}', 'dangerous', 1, 0, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1)"
)


@pytest.fixture
def alembic_cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[tuple[Config, str]]:
    """Pin env, reset caches, return an Alembic config + sync URL."""
    db_path = tmp_path / "migration_0211.db"
    async_url = f"sqlite+aiosqlite:///{db_path}"
    sync_url = f"sqlite:///{db_path}"
    monkeypatch.setenv("DATABASE_URL", async_url)
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_engine_for_testing()

    cfg = alembic_config()
    cfg.set_main_option("sqlalchemy.url", async_url)
    try:
        yield cfg, sync_url
    finally:
        get_settings.cache_clear()
        reset_engine_for_testing()


def _shape(sync_url: str) -> tuple[set[str], set[str]]:
    """Return the column names and the index names of the table."""
    sync_eng = sa_create_engine(sync_url)
    try:
        with sync_eng.connect() as conn:
            inspector = inspect(conn)
            columns = {str(col["name"]) for col in inspector.get_columns("endpoint_descriptor")}
            indexes = {str(i["name"]) for i in inspector.get_indexes("endpoint_descriptor")}
    finally:
        sync_eng.dispose()
    return columns, indexes


def _run(sync_url: str, statement: str) -> list[tuple[object, ...]]:
    sync_eng = sa_create_engine(sync_url)
    try:
        with sync_eng.begin() as conn:
            result = conn.execute(text(statement))
            return [tuple(row) for row in result] if result.returns_rows else []
    finally:
        sync_eng.dispose()


def test_upgrade_adds_a_null_column_and_keeps_old_rows_and_indexes(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    _, indexes_before = _shape(sync_url)
    _run(sync_url, _ROW_INSERT.format(id=uuid.uuid4().hex))

    command.upgrade(cfg, _REVISION)

    columns, indexes = _shape(sync_url)
    assert _COLUMN in columns
    assert indexes == indexes_before
    rows = _run(
        sync_url,
        "SELECT safety_level, requires_approval, deletes, rules_version FROM endpoint_descriptor",
    )
    assert rows == [("dangerous", 1, 1, None)]


def test_downgrade_drops_the_column_and_keeps_the_row(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _REVISION)
    _run(sync_url, _ROW_INSERT.format(id=uuid.uuid4().hex))
    _run(sync_url, "UPDATE endpoint_descriptor SET rules_version = '1.0'")

    command.downgrade(cfg, _DOWN_REVISION)

    columns, _ = _shape(sync_url)
    assert _COLUMN not in columns
    assert _run(sync_url, "SELECT safety_level, deletes FROM endpoint_descriptor") == [
        ("dangerous", 1)
    ]


def test_upgrade_round_trips(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _REVISION)
    command.downgrade(cfg, _DOWN_REVISION)
    command.upgrade(cfg, _REVISION)
    columns, _ = _shape(sync_url)
    assert _COLUMN in columns
