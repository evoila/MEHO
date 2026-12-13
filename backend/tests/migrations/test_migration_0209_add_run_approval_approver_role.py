# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for ``0209_add_run_approval_approver_role``.

The migration adds ``run_approval.approver_role`` and
``run_approval.approver_relation``. A row that exists before it gets NULL
in both. ``downgrade()`` drops both columns and keeps the row. Every step
targets this migration's own revision (``0209``) and its ``down_revision``
(``0208``), never ``head``.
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

from meho_backplane.db.engine import reset_engine_for_testing
from meho_backplane.db.migrations import alembic_config
from meho_backplane.settings import get_settings

_REVISION = "0209"
_DOWN_REVISION = "0208"
_TABLE = "run_approval"
_COLUMNS = {"approver_role", "approver_relation"}


@pytest.fixture
def alembic_cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[tuple[Config, str]]:
    db_path = tmp_path / "migration_0209.db"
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


def _columns(sync_url: str) -> set[str]:
    engine = sa_create_engine(sync_url)
    try:
        return {c["name"] for c in inspect(engine).get_columns(_TABLE)}
    finally:
        engine.dispose()


def _seed_run_approval(sync_url: str) -> None:
    tenant = uuid.uuid4().hex
    now = datetime(2026, 12, 13, tzinfo=UTC)
    engine = sa_create_engine(sync_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO tenant (id, slug, name, created_at) "
                    "VALUES (:id, 'run-t', 'Run T', :now)"
                ),
                {"id": tenant, "now": now},
            )
            conn.execute(
                text(
                    f"INSERT INTO {_TABLE} (id, tenant_id, principal_sub, work_ref, entries, "
                    "reason, requested_at, expires_at, approved_at, approved_by_sub) VALUES "
                    "(:id, :tenant, 'svc-sub', 'run-1', '[]', 'build', :now, :now, :now, "
                    "'person')"
                ),
                {"id": uuid.uuid4().hex, "tenant": tenant, "now": now},
            )
    finally:
        engine.dispose()


def _recorded(sync_url: str) -> list[tuple[object, object]]:
    engine = sa_create_engine(sync_url)
    try:
        with engine.connect() as conn:
            rows = conn.execute(text(f"SELECT approver_role, approver_relation FROM {_TABLE}"))
            return [(role, relation) for role, relation in rows]
    finally:
        engine.dispose()


def test_an_existing_run_approval_gets_no_record_and_down_drops_the_columns(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    assert not _COLUMNS & _columns(sync_url)
    _seed_run_approval(sync_url)

    command.upgrade(cfg, _REVISION)
    assert _columns(sync_url) >= _COLUMNS
    assert _recorded(sync_url) == [(None, None)]

    command.downgrade(cfg, _DOWN_REVISION)
    assert not _COLUMNS & _columns(sync_url)
    engine = sa_create_engine(sync_url)
    try:
        with engine.connect() as conn:
            assert conn.execute(text(f"SELECT count(*) FROM {_TABLE}")).scalar_one() == 1
    finally:
        engine.dispose()
