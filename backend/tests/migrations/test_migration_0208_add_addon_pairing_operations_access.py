# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for ``0208_add_addon_pairing_operations_access``.

The migration adds ``addon_pairing.operations_access``. A pairing that
exists before it gets false. ``downgrade()`` drops the column and keeps the
row. Every step targets this migration's own revision (``0208``) and its
``down_revision`` (``0207``), never ``head``.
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

_REVISION = "0208"
_DOWN_REVISION = "0207"
_TABLE = "addon_pairing"
_COLUMN = "operations_access"


@pytest.fixture
def alembic_cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[tuple[Config, str]]:
    db_path = tmp_path / "migration_0208.db"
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


def _seed_pairing(sync_url: str) -> None:
    tenant = uuid.uuid4().hex
    now = datetime(2026, 12, 10, tzinfo=UTC)
    engine = sa_create_engine(sync_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO tenant (id, slug, name, created_at) "
                    "VALUES (:id, 'pair-t', 'Pair T', :now)"
                ),
                {"id": tenant, "now": now},
            )
            conn.execute(
                text(
                    f"INSERT INTO {_TABLE} (id, tenant_id, name, keycloak_client_id, "
                    "keycloak_internal_id, owner_sub, contract_version, addon_contract_version, "
                    "addon_min_backplane_version, created_by_sub, paired_at, updated_at) VALUES "
                    "(:id, :tenant, 'automation', 'addon:automation', 'kc-1', 'owner', 1, 1, 1, "
                    "'owner', :now, :now)"
                ),
                {"id": uuid.uuid4().hex, "tenant": tenant, "now": now},
            )
    finally:
        engine.dispose()


def _choices(sync_url: str) -> list[object]:
    engine = sa_create_engine(sync_url)
    try:
        with engine.connect() as conn:
            return list(conn.execute(text(f"SELECT {_COLUMN} FROM {_TABLE}")).scalars())
    finally:
        engine.dispose()


def test_an_existing_pairing_gets_false_and_down_drops_the_column(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    assert _COLUMN not in _columns(sync_url)
    _seed_pairing(sync_url)

    command.upgrade(cfg, _REVISION)
    assert _COLUMN in _columns(sync_url)
    assert [bool(value) for value in _choices(sync_url)] == [False]

    command.downgrade(cfg, _DOWN_REVISION)
    assert _COLUMN not in _columns(sync_url)
    engine = sa_create_engine(sync_url)
    try:
        with engine.connect() as conn:
            assert conn.execute(text(f"SELECT count(*) FROM {_TABLE}")).scalar_one() == 1
    finally:
        engine.dispose()
