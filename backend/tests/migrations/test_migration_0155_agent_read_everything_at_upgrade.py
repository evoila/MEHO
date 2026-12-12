# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for ``0155_agent_read_everything_at_upgrade``.

The revision writes nothing: an upgrade hands out no grant and removes
none. The tests check:

* the upgrade adds no ``agent_permission`` row, also not for an agent with
  no grant, and an agent with no grant is refused after it;
* the grant rows that exist stay, with the same values. This holds too for
  a row that releases 0.47 to 0.49 wrote at this revision (made by the
  marker ``meho:upgrade-read-everything``);
* the downgrade deletes no row.

Every step targets this migration's own revision (``0155``) and its
``down_revision`` (``0154``), never ``head``, so a later migration cannot
break these tests.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.permissions import resolve_verdict
from meho_backplane.db.engine import reset_engine_for_testing
from meho_backplane.db.migrations import alembic_config
from meho_backplane.db.models import AgentPermission, AgentPrincipal, PermissionVerdict, Tenant
from meho_backplane.settings import get_settings

_REVISION = "0155"
_DOWN_REVISION = "0154"
_MARKER = "meho:upgrade-read-everything"

_TENANT = uuid.UUID("15500000-0000-0000-0000-000000000001")
_OTHER_TENANT = uuid.UUID("15500000-0000-0000-0000-000000000002")
_TARGET_ONE = uuid.UUID("15500000-0000-0000-0000-0000000000a1")
_TARGET_TWO = uuid.UUID("15500000-0000-0000-0000-0000000000a2")
_ADMIN = "admin:migration-0155"

# Agent principals (keycloak client ids) and their existing rows.
_NO_ROWS = "agent:no-rows"
_ONE_DENY = "agent:one-deny"
_TARGET_SCOPED = "agent:target-scoped"
_ALREADY_ALL = "agent:already-all"
_MARKER_ROW = "agent:marker-row"
_REVOKED = "agent:revoked"
_REVOKED_WITH_ROW = "agent:revoked-with-row"
_OTHER_TENANT_AGENT = "agent:other-tenant"
# A person's agent login: no agent principal row, only a grant row.
_USER_AGENT_SUB = "15500000-0000-0000-0000-0000000000b1"

#: ``(tenant, sub, op_pattern, target_scope, verdict, created_by_sub)``.
_EXISTING_ROWS: list[tuple[uuid.UUID, str, str, str, str, str]] = [
    (_TENANT, _ONE_DENY, "vault.*", "*", "deny", _ADMIN),
    (_TENANT, _TARGET_SCOPED, "*", str(_TARGET_ONE), "deny", _ADMIN),
    (_TENANT, _TARGET_SCOPED, "vm.list", str(_TARGET_TWO), "needs-approval", _ADMIN),
    (_TENANT, _ALREADY_ALL, "*", "*", "deny", _ADMIN),
    # The row an earlier release wrote at this revision.
    (_TENANT, _MARKER_ROW, "*", "*", "auto-execute", _MARKER),
    (_TENANT, _REVOKED_WITH_ROW, "vm.list", "*", "auto-execute", _ADMIN),
    (_TENANT, _USER_AGENT_SUB, "vault.kv.read", "*", "needs-approval", _ADMIN),
]


@pytest.fixture
def alembic_cfg(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Iterator[tuple[Config, str]]:
    """Pin env, reset caches, return an Alembic config + async URL."""
    db_path = tmp_path / "migration_0155.db"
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
        yield cfg, async_url
    finally:
        get_settings.cache_clear()
        reset_engine_for_testing()


def _principal(tenant_id: uuid.UUID, client_id: str, *, revoked: bool = False) -> AgentPrincipal:
    name = client_id.removeprefix("agent:")
    return AgentPrincipal(
        tenant_id=tenant_id,
        name=name,
        keycloak_client_id=client_id,
        keycloak_internal_id=f"internal-{name}",
        owner_sub=_ADMIN,
        revoked=revoked,
        created_by_sub=_ADMIN,
    )


async def _seed(url: str) -> None:
    engine = create_async_engine(url)
    try:
        async with async_sessionmaker(engine)() as session:
            session.add_all(
                [
                    Tenant(id=_TENANT, slug="t-0155", name="Tenant 0155"),
                    Tenant(id=_OTHER_TENANT, slug="t-0155-b", name="Tenant 0155 B"),
                ]
            )
            await session.flush()
            session.add_all(
                [
                    _principal(_TENANT, _NO_ROWS),
                    _principal(_TENANT, _ONE_DENY),
                    _principal(_TENANT, _TARGET_SCOPED),
                    _principal(_TENANT, _ALREADY_ALL),
                    _principal(_TENANT, _MARKER_ROW),
                    _principal(_TENANT, _REVOKED, revoked=True),
                    _principal(_TENANT, _REVOKED_WITH_ROW, revoked=True),
                    _principal(_OTHER_TENANT, _OTHER_TENANT_AGENT),
                ]
            )
            session.add_all(
                AgentPermission(
                    tenant_id=tenant_id,
                    principal_sub=sub,
                    op_pattern=op_pattern,
                    target_scope=target_scope,
                    verdict=verdict,
                    created_by_sub=created_by,
                )
                for tenant_id, sub, op_pattern, target_scope, verdict, created_by in _EXISTING_ROWS
            )
            await session.commit()
    finally:
        await engine.dispose()


Row = tuple[str, str, str, str, str, str]


async def _read_rows(url: str) -> set[Row]:
    engine = create_async_engine(url)
    try:
        async with engine.connect() as conn:
            result = await conn.execute(
                select(
                    AgentPermission.tenant_id,
                    AgentPermission.principal_sub,
                    AgentPermission.op_pattern,
                    AgentPermission.target_scope,
                    AgentPermission.verdict,
                    AgentPermission.created_by_sub,
                )
            )
            return {
                (str(t), sub, pattern, scope, verdict, by)
                for t, sub, pattern, scope, verdict, by in result
            }
    finally:
        await engine.dispose()


def _rows(url: str) -> set[Row]:
    return asyncio.run(_read_rows(url))


def _expected_rows() -> set[Row]:
    return {
        (str(tenant_id), sub, op_pattern, target_scope, verdict, created_by)
        for tenant_id, sub, op_pattern, target_scope, verdict, created_by in _EXISTING_ROWS
    }


def _stored_rows(url: str) -> set[Row]:
    """The rows as stored, with the tenant id in one spelling."""
    return {(str(uuid.UUID(row[0])), *row[1:]) for row in _rows(url)}


def _agent(client_id: str) -> Operator:
    return Operator(
        sub=str(uuid.uuid4()),
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id=client_id,
    )


async def _answer(url: str, client_id: str) -> tuple[PermissionVerdict, str]:
    """The answer of the grant check for a ``safe`` call of the agent *client_id*."""
    engine = create_async_engine(url)
    try:
        async with async_sessionmaker(engine)() as session:
            return await resolve_verdict(
                session=session,
                operator=_agent(client_id),
                op_id="vm.list",
                safety_level="safe",
                target_id=None,
            )
    finally:
        await engine.dispose()


def _prepared(cfg: Config, url: str, copy_migrated_db: Callable[[Config, str], None]) -> None:
    copy_migrated_db(cfg, _DOWN_REVISION)
    asyncio.run(_seed(url))


def test_the_upgrade_hands_out_no_grant_and_keeps_every_row(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, url = alembic_cfg
    _prepared(cfg, url, copy_migrated_db)
    assert _stored_rows(url) == _expected_rows()

    command.upgrade(cfg, _REVISION)

    assert _stored_rows(url) == _expected_rows()


def test_an_agent_with_no_grant_is_refused_after_the_upgrade(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, url = alembic_cfg
    _prepared(cfg, url, copy_migrated_db)
    command.upgrade(cfg, _REVISION)

    verdict, reason = asyncio.run(_answer(url, _NO_ROWS))
    assert verdict is PermissionVerdict.DENY
    assert reason.startswith("agent_no_grant:")
    # An agent that holds a grant row gets the answer of its row.
    verdict, reason = asyncio.run(_answer(url, _MARKER_ROW))
    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert not reason.startswith("agent_no_grant:")


def test_the_downgrade_deletes_no_row(
    alembic_cfg: tuple[Config, str], copy_migrated_db: Callable[[Config, str], None]
) -> None:
    cfg, url = alembic_cfg
    _prepared(cfg, url, copy_migrated_db)
    command.upgrade(cfg, _REVISION)

    command.downgrade(cfg, _DOWN_REVISION)

    assert _stored_rows(url) == _expected_rows()
