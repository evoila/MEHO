# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for ``0213_end_target_selector_grants``.

The migration ends every live standing grant that names its targets by a
product or a name pattern. A grant with one target or no target, and a
grant that already ended, stay as they are.

Every step targets this migration's own revision (``0213``) and its
``down_revision`` (``0212``), never ``head``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine as sa_create_engine
from sqlalchemy import text

from meho_backplane.db.engine import reset_engine_for_testing
from meho_backplane.db.migrations import alembic_config
from meho_backplane.settings import get_settings

_REVISION = "0213"
_DOWN_REVISION = "0212"
_TENANT_ID = "b" * 32
_OTHER_TENANT_ID = "c" * 32
_TARGET_ID = "d" * 32
_TS = "2026-12-15 12:00:00.000000"
_OLD_END = "2026-12-16 08:00:00.000000"
_BY = "system:target-list"


@pytest.fixture
def alembic_cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[tuple[Config, str]]:
    db_path = tmp_path / "migration_0213.db"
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


def _run(sync_url: str, sql: str, **params: object) -> list[tuple[object, ...]]:
    engine = sa_create_engine(sync_url)
    try:
        with engine.begin() as conn:
            result = conn.execute(text(sql), params)
            return [tuple(row) for row in result] if result.returns_rows else []
    finally:
        engine.dispose()


def _insert_grant(
    sync_url: str,
    *,
    name: str,
    tenant: str = _TENANT_ID,
    target_id: str | None = None,
    product: str | None = None,
    pattern: str | None = None,
    revoked_at: str | None = None,
) -> None:
    _run(
        sync_url,
        "INSERT INTO service_principal_grant (id, tenant_id, principal_sub, op_id, "
        "connector_id, target_id, target_product, target_name_pattern, reason, "
        "created_by_sub, created_at, revoked_at, revoked_by_sub, revoked_reason) "
        "VALUES (:id, :tenant, :sub, 'vm.create', 'vmware-rest-9.0', :target, :product, "
        ":pattern, 'grant reason', 'admin', :ts, :revoked_at, :revoked_by, :revoked_reason)",
        id=name.ljust(32, "0"),
        tenant=tenant,
        sub=name,
        target=target_id,
        product=product,
        pattern=pattern,
        ts=_TS,
        revoked_at=revoked_at,
        revoked_by="admin" if revoked_at else None,
        revoked_reason="old reason" if revoked_at else None,
    )


def _state(sync_url: str) -> dict[str, tuple[object, ...]]:
    rows = _run(
        sync_url,
        "SELECT principal_sub, revoked_at IS NOT NULL, revoked_by_sub, revoked_reason "
        "FROM service_principal_grant",
    )
    return {str(row[0]): tuple(row[1:]) for row in rows}


def test_live_selector_grants_end_with_a_reason_that_names_the_selector(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """Product, name pattern and both: each live selector grant ends, in every tenant."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    _insert_grant(sync_url, name="product", product="vcenter")
    _insert_grant(sync_url, name="pattern", pattern="esx-*")
    _insert_grant(sync_url, name="both", tenant=_OTHER_TENANT_ID, product="k8s", pattern="web-*")

    command.upgrade(cfg, _REVISION)

    tail = "): make a grant that names each target"
    assert _state(sync_url) == {
        "product": (1, _BY, f"target selector removed (product vcenter, name pattern -{tail}"),
        "pattern": (1, _BY, f"target selector removed (product -, name pattern esx-*{tail}"),
        "both": (1, _BY, f"target selector removed (product k8s, name pattern web-*{tail}"),
    }


def test_target_and_targetless_grants_and_ended_grants_stay(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """A grant with one target, one with no target and an ended selector grant are not changed."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    _insert_grant(sync_url, name="one-target", target_id=_TARGET_ID)
    _insert_grant(sync_url, name="no-target")
    _insert_grant(sync_url, name="ended", pattern="esx-*", revoked_at=_OLD_END)

    command.upgrade(cfg, _REVISION)

    assert _state(sync_url) == {
        "one-target": (0, None, None),
        "no-target": (0, None, None),
        "ended": (1, "admin", "old reason"),
    }
    assert _run(
        sync_url, "SELECT revoked_at FROM service_principal_grant WHERE principal_sub = 'ended'"
    ) == [(_OLD_END,)]


def test_down_and_up_again_keeps_the_grant_ended(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """Going down and up again leaves the selector grant ended with the same reason."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    _insert_grant(sync_url, name="pattern", pattern="esx-*")

    command.upgrade(cfg, _REVISION)
    first = _state(sync_url)
    command.downgrade(cfg, _DOWN_REVISION)
    command.upgrade(cfg, _REVISION)

    assert _state(sync_url) == first
