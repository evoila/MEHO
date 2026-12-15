# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for ``0206_end_old_policy_grants``.

The migration ends every live standing grant, sandbox delete grant and run
approval, and moves the approval flag of each operation override to the
risk level. Agent grants stay as they are.

Every step targets this migration's own revision (``0206``) and its
``down_revision`` (``0205``), never ``head``.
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

_REVISION = "0206"
_DOWN_REVISION = "0205"
_TENANT_ID = "b" * 32
_TS = "2026-11-15 12:00:00.000000"
_OLD_END = "2026-11-20 08:00:00.000000"
_BY = "system:policy-0.50"
_REASON = "policy model of release 0.50: make it again"


@pytest.fixture
def alembic_cfg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[tuple[Config, str]]:
    db_path = tmp_path / "migration_0206.db"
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


def _insert_standing_grant(
    sync_url: str, table: str, *, name: str, revoked_at: str | None = None
) -> None:
    _run(
        sync_url,
        f"INSERT INTO {table} (id, tenant_id, principal_sub, op_id, connector_id, reason, "
        "created_by_sub, created_at, revoked_at, revoked_by_sub, revoked_reason) "
        "VALUES (:id, :tenant, :sub, 'vm.create', 'vmware-rest-9.0', 'grant reason', "
        "'admin', :ts, :revoked_at, :revoked_by, :revoked_reason)",
        id=name.ljust(32, "0"),
        tenant=_TENANT_ID,
        sub=name,
        ts=_TS,
        revoked_at=revoked_at,
        revoked_by="admin" if revoked_at else None,
        revoked_reason="old reason" if revoked_at else None,
    )


def _insert_run_approval(sync_url: str, *, name: str) -> None:
    _run(
        sync_url,
        "INSERT INTO run_approval (id, tenant_id, principal_sub, work_ref, entries, reason, "
        "requested_at, expires_at, approved_at, approved_by_sub) "
        "VALUES (:id, :tenant, 'svc', :ref, '[]', 'run reason', :ts, :ts, :ts, 'admin')",
        id=name.ljust(32, "0"),
        tenant=_TENANT_ID,
        ref=name,
        ts=_TS,
    )


def _insert_override(
    sync_url: str, *, op_id: str, safety_level: str | None, requires_approval: bool | None
) -> None:
    _run(
        sync_url,
        "INSERT INTO operation_policy_override (id, product, version, impl_id, op_id, "
        "safety_level, requires_approval, reason, set_by_sub, set_at) "
        "VALUES (:id, 'vcenter', '9.0', 'vmware-rest', :op_id, :level, :approval, 'why', "
        "'admin', :ts)",
        id=op_id.ljust(32, "0"),
        op_id=op_id,
        level=safety_level,
        approval=requires_approval,
        ts=_TS,
    )


def _ended(sync_url: str, table: str) -> list[tuple[object, ...]]:
    return _run(
        sync_url,
        f"SELECT revoked_at IS NOT NULL, revoked_by_sub, revoked_reason FROM {table}",
    )


def test_live_grants_and_run_approvals_end_with_the_reason(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """A live standing grant, sandbox delete grant and run approval all end."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    _insert_standing_grant(sync_url, "service_principal_grant", name="svc")
    _insert_standing_grant(sync_url, "sandbox_delete_grant", name="sandbox")
    _insert_run_approval(sync_url, name="run-1")

    command.upgrade(cfg, _REVISION)

    for table in ("service_principal_grant", "sandbox_delete_grant", "run_approval"):
        assert _ended(sync_url, table) == [(1, _BY, _REASON)], table


def test_a_grant_that_already_ended_keeps_its_old_values(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """An ended grant keeps its old end time, user and reason."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    _insert_standing_grant(sync_url, "service_principal_grant", name="old", revoked_at=_OLD_END)

    command.upgrade(cfg, _REVISION)

    assert _run(
        sync_url,
        "SELECT revoked_at, revoked_by_sub, revoked_reason FROM service_principal_grant",
    ) == [(_OLD_END, "admin", "old reason")]


def test_approval_on_becomes_destructive_and_approval_off_is_cleared(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """Approval on turns into the destructive risk level; approval off keeps the level."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    _insert_override(sync_url, op_id="a.on", safety_level="caution", requires_approval=True)
    _insert_override(sync_url, op_id="b.off", safety_level="dangerous", requires_approval=False)
    _insert_override(sync_url, op_id="c.level", safety_level="caution", requires_approval=None)

    command.upgrade(cfg, _REVISION)

    assert _run(
        sync_url,
        "SELECT op_id, safety_level, requires_approval FROM operation_policy_override "
        "ORDER BY op_id",
    ) == [
        ("a.on", "destructive", None),
        ("b.off", "dangerous", None),
        ("c.level", "caution", None),
    ]


def test_agent_grants_stay_as_they_are(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """An agent grant row is not changed."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    insert = (
        "INSERT INTO agent_permission (id, tenant_id, principal_sub, op_pattern, "
        "target_scope, verdict, created_by_sub, created_at, updated_at) "
        "VALUES (:id, :tenant, 'agent-1', '*', '*', 'auto-execute', 'admin', :ts, :ts)"
    )
    _run(sync_url, insert, id="a" * 32, tenant=_TENANT_ID, ts=_TS)
    query = "SELECT * FROM agent_permission"
    before = _run(sync_url, query)

    command.upgrade(cfg, _REVISION)

    assert _run(sync_url, query) == before


def test_down_keeps_the_ended_grants_ended(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    """Going down and up again leaves the grant ended with the same reason."""
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)
    _insert_standing_grant(sync_url, "service_principal_grant", name="svc")

    command.upgrade(cfg, _REVISION)
    command.downgrade(cfg, _DOWN_REVISION)
    command.upgrade(cfg, _REVISION)

    assert _ended(sync_url, "service_principal_grant") == [(1, _BY, _REASON)]
