# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The demo seeder (``dev/seed_demo.py``) runs against a migrated database.

The seeder imported ``publish_event``, which left the publisher when
Broadcast became agent announcements only, so ``python -m dev.seed_demo``
stopped at the import. It now records operations as audit rows only and
puts a few agent announcements on Broadcast. These tests import it and run
it against the migrated test database, in the ``default`` tenant the dev
loop uses.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from dev.seed_demo import AGENT_SUBS, ALL_PRINCIPAL_SUBS, ANNOUNCEMENTS, TARGETS, seed_demo
from dev.tenant import DEV_TENANT_SLUG
from sqlalchemy import Select, func, select

from meho_backplane.broadcast import reset_broadcast_client_for_testing
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentAnnouncement,
    AuditEventClass,
    AuditLog,
    GraphNode,
    Target,
    Tenant,
)
from meho_backplane.settings import get_settings
from tests.broadcast_admission_helpers import FakeStreamClient


@pytest.fixture
def stream(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeStreamClient]:
    """Settings the publisher reads, and an in-memory stream for its wake-ups."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BROADCAST_REDIS_URL", "redis://broadcast.test:6379")
    get_settings.cache_clear()
    reset_broadcast_client_for_testing()
    client = FakeStreamClient()
    monkeypatch.setattr("meho_backplane.broadcast.publisher.get_broadcast_client", lambda: client)
    yield client
    reset_broadcast_client_for_testing()
    get_settings.cache_clear()


async def _count(stmt: Select[Any]) -> int:
    async with get_sessionmaker()() as session:
        return int(await session.scalar(stmt) or 0)


async def test_seed_fills_the_default_tenant(stream: FakeStreamClient) -> None:
    tenant_id = await seed_demo(get_sessionmaker())

    async with get_sessionmaker()() as session:
        slug = await session.scalar(select(Tenant.slug).where(Tenant.id == tenant_id))
        rows = list(
            (await session.execute(select(AuditLog).where(AuditLog.tenant_id == tenant_id)))
            .scalars()
            .all()
        )
        targets = set(
            (await session.execute(select(Target.name).where(Target.tenant_id == tenant_id)))
            .scalars()
            .all()
        )
        announcements = list(
            (
                await session.execute(
                    select(AgentAnnouncement).where(AgentAnnouncement.tenant_id == tenant_id)
                )
            )
            .scalars()
            .all()
        )
    assert slug == DEV_TENANT_SLUG
    assert targets == {name for name, _, _ in TARGETS}
    assert await _count(select(func.count()).select_from(GraphNode)) > 0

    # Operations are audit rows only, of the classes the console reads.
    assert len(rows) == 60
    assert {r.operator_sub for r in rows} <= set(ALL_PRINCIPAL_SUBS)
    ran = [r for r in rows if r.event_class == AuditEventClass.OPERATION_EXECUTION]
    assert ran, "the dashboard's Recent operations reads operation_execution rows"
    assert any(r.target_id is not None for r in ran), "the per-connector list reads target_id"
    for row in rows:
        assert row.payload["op_id"]
        assert "params" not in row.payload
        if row.status_code == 403:
            assert row.event_class == AuditEventClass.POLICY_DECISION

    # The announcements are in the archive, each woke the stream once.
    assert len(announcements) == len(ANNOUNCEMENTS)
    assert {a.owner_sub for a in announcements} <= set(AGENT_SUBS)
    assert all(a.idempotency_key for a in announcements)
    assert stream.xadd.await_count == len(ANNOUNCEMENTS)
    (completion,) = [a for a in announcements if a.phase == "completion"]
    (start,) = [
        a for a in announcements if a.phase == "start" and a.claim_id == completion.claim_id
    ]
    assert start.owner_sub == completion.owner_sub


async def test_second_run_adds_nothing(stream: FakeStreamClient) -> None:
    tenant_id = await seed_demo(get_sessionmaker())
    await seed_demo(get_sessionmaker())

    audit = select(func.count()).select_from(AuditLog).where(AuditLog.tenant_id == tenant_id)
    announced = (
        select(func.count())
        .select_from(AgentAnnouncement)
        .where(AgentAnnouncement.tenant_id == tenant_id)
    )
    assert await _count(audit) == 60
    assert await _count(announced) == len(ANNOUNCEMENTS)
    assert stream.xadd.await_count == len(ANNOUNCEMENTS)


async def test_reset_removes_what_the_seeder_wrote_and_seeds_again(
    stream: FakeStreamClient,
) -> None:
    tenant_id = await seed_demo(get_sessionmaker())
    first_ids = await _announcement_ids(tenant_id)

    await seed_demo(get_sessionmaker(), reset=True)

    audit = select(func.count()).select_from(AuditLog).where(AuditLog.tenant_id == tenant_id)
    assert await _count(audit) == 60
    second_ids = await _announcement_ids(tenant_id)
    assert len(second_ids) == len(ANNOUNCEMENTS)
    assert not first_ids & second_ids, "--reset deletes the old announcements"


async def _announcement_ids(tenant_id: uuid.UUID) -> set[uuid.UUID]:
    async with get_sessionmaker()() as session:
        return set(
            (
                await session.execute(
                    select(AgentAnnouncement.id).where(AgentAnnouncement.tenant_id == tenant_id)
                )
            )
            .scalars()
            .all()
        )
