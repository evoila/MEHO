# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for ``0210_add_touch_limit_not_started_reasons``.

The migration widens the CHECK of ``approval_presence_failed_start.reason``
by the two reasons of the limit on started touches. Every row stays.
``downgrade()`` deletes the rows with a new reason and narrows the CHECK
back. Every step targets this migration's own revision (``0210``) and its
``down_revision`` (``0209``), never ``head``. The PostgreSQL twin is
``tests/integration/test_migration_0210_touch_limit_not_started_reasons_pg.py``.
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
from meho_backplane.db.models import APPROVAL_PRESENCE_NOT_STARTED_REASONS
from meho_backplane.settings import get_settings

_REVISION = "0210"
_DOWN_REVISION = "0209"
_TABLE = "approval_presence_failed_start"
_INDEX = "approval_presence_failed_start_request_idx"
_BEFORE = ("not_started_keycloak_unavailable", "not_started_not_configured")
_NEW = ("not_started_counter_unavailable", "not_started_rate_limited")
_INSERT = text(
    f"INSERT INTO {_TABLE} (id, tenant_id, request_id, session_mark, challenge_id, "
    "reason, created_at) VALUES (:id, :tenant, :request, :mark, NULL, :reason, :at)"
)


@pytest.fixture
def alembic_cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[tuple[Config, str]]:
    db_path = tmp_path / "migration_0210.db"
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


def _insert(sync_url: str, reason: str) -> None:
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
                    "reason": reason,
                    "at": datetime(2026, 12, 15, tzinfo=UTC),
                },
            )
    finally:
        engine.dispose()


def _reasons(sync_url: str) -> list[str]:
    """The reason of every row, sorted, and a check that the index is still there."""
    engine = sa_create_engine(sync_url)
    try:
        assert _INDEX in {index["name"] for index in inspect(engine).get_indexes(_TABLE)}
        with engine.connect() as conn:
            return sorted(conn.execute(text(f"SELECT reason FROM {_TABLE}")).scalars())
    finally:
        engine.dispose()


def test_up_keeps_the_rows_and_takes_every_reason_of_the_code(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """After the migration, the CHECK and the list of the model name the same reasons."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    for reason in _BEFORE:
        _insert(sync_url, reason)
    for reason in _NEW:
        with pytest.raises(IntegrityError):
            _insert(sync_url, reason)

    command.upgrade(cfg, _REVISION)

    assert _reasons(sync_url) == sorted(_BEFORE)
    assert set(APPROVAL_PRESENCE_NOT_STARTED_REASONS) == {*_BEFORE, *_NEW}
    for reason in APPROVAL_PRESENCE_NOT_STARTED_REASONS:
        _insert(sync_url, reason)
    with pytest.raises(IntegrityError):
        _insert(sync_url, "any other text")
    assert _reasons(sync_url) == sorted((*_BEFORE, *APPROVAL_PRESENCE_NOT_STARTED_REASONS))


def test_down_deletes_the_rows_with_a_new_reason_and_keeps_the_others(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _REVISION)
    for reason in (*_BEFORE, *_NEW):
        _insert(sync_url, reason)

    command.downgrade(cfg, _DOWN_REVISION)

    assert _reasons(sync_url) == sorted(_BEFORE)
    with pytest.raises(IntegrityError):
        _insert(sync_url, _NEW[0])

    # Forward again: the rows that stayed are still there, and a new reason goes in.
    command.upgrade(cfg, _REVISION)
    _insert(sync_url, _NEW[1])
    assert _reasons(sync_url) == sorted((*_BEFORE, _NEW[1]))
