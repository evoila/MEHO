# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A full-size topology bulk import sends fewer than 20 queries on PostgreSQL.

The unit test (``tests/test_topology_bulk_import_batched_reads.py``)
runs on SQLite, which cannot return the new ids of many
``graph_edge_history`` rows from one ``INSERT``, so there each history
row is its own statement. PostgreSQL can, so here the whole apply of a
1000-row batch (the largest the fronts accept) is a handful of
statements, and a 50-row batch sends the same number.

Skips without Docker; CI runs it.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import event, func, select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_engine, get_sessionmaker
from meho_backplane.db.models import AuditLog, GraphEdge, GraphNode
from meho_backplane.topology import BulkImportRow, NodeRef, bulk_import_edges
from tests.integration.conftest import DOCKER_AVAILABLE, SKIP_REASON

# Match the tenant rows the ``pg_engine`` conftest fixture seeds.
TENANT_A_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
TENANT_B_ID = uuid.UUID("22222222-2222-2222-2222-222222222222")

_skip_no_docker = pytest.mark.skipif(not DOCKER_AVAILABLE, reason=SKIP_REASON)


def _operator(tenant_id: uuid.UUID) -> Operator:
    return Operator(
        sub="op-bulk",
        name="Bulk Op",
        email=None,
        raw_jwt="",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
    )


async def _seed(tenant_id: uuid.UUID, prefix: str, size: int) -> list[BulkImportRow]:
    """Add ``size`` vm/host pairs, an auto edge on every other vm; return the rows."""
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        old_host = GraphNode(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            kind="host",
            name=f"{prefix}-host-old",
            properties={},
            discovered_by="test",
            first_seen=now,
        )
        session.add(old_host)
        for i in range(size):
            vm_id = uuid.uuid4()
            for node_id, kind, name in (
                (vm_id, "vm", f"{prefix}-vm-{i}"),
                (uuid.uuid4(), "host", f"{prefix}-host-{i}"),
            ):
                session.add(
                    GraphNode(
                        id=node_id,
                        tenant_id=tenant_id,
                        kind=kind,
                        name=name,
                        properties={},
                        discovered_by="test",
                        first_seen=now,
                    )
                )
            if i % 2 == 0:
                session.add(
                    GraphEdge(
                        id=uuid.uuid4(),
                        tenant_id=tenant_id,
                        from_node_id=vm_id,
                        to_node_id=old_host.id,
                        kind="runs-on",
                        source="auto",
                        properties={},
                        discovered_by="test",
                        first_seen=now,
                        last_seen=now,
                    )
                )
    return [
        BulkImportRow(
            from_ref=NodeRef(f"{prefix}-vm-{i}", "vm"),
            kind="runs-on",
            to_ref=NodeRef(f"{prefix}-host-{i}", "host"),
        )
        for i in range(size)
    ]


async def _apply_counting(tenant_id: uuid.UUID, rows: list[BulkImportRow]) -> int:
    count = 0

    def _record(*_args: Any) -> None:
        nonlocal count
        count += 1

    sync_engine = get_engine().sync_engine
    event.listen(sync_engine, "before_cursor_execute", _record)
    try:
        async with get_sessionmaker()() as session:
            await bulk_import_edges(session, _operator(tenant_id), rows)
    finally:
        event.remove(sync_engine, "before_cursor_execute", _record)
    return count


@_skip_no_docker
async def test_full_size_bulk_import_sends_fewer_than_20_queries(pg_engine: None) -> None:
    """1000 rows and 50 rows send the same small number of queries."""
    small_rows = await _seed(TENANT_B_ID, "small", 50)
    large_rows = await _seed(TENANT_A_ID, "large", 1000)

    small = await _apply_counting(TENANT_B_ID, small_rows)
    large = await _apply_counting(TENANT_A_ID, large_rows)

    assert large < 20
    assert large == small
    async with get_sessionmaker()() as session:
        audit_rows = await session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.tenant_id == TENANT_A_ID)
        )
        curated = await session.scalar(
            select(func.count())
            .select_from(GraphEdge)
            .where(GraphEdge.tenant_id == TENANT_A_ID, GraphEdge.source == "curated")
        )
    assert audit_rows == 1000
    assert curated == 1000
