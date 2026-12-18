# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The topology bulk import runs a fixed number of queries, whatever the batch size.

Before the fix each row ran its own endpoint lookups, edge reads and a
flush, so a batch of a thousand edges was more than ten thousand queries.
Now each pass reads the endpoint nodes and the edges leaving them in a few
queries and writes everything in one flush. The tests count the statements
the database receives for a small and a large batch and check they are the
same, and below 20.

They also check that the in-memory pass writes what the single-edge annotate
writes: the §6 markers between rows of the same batch, the history rows,
and only the caller's tenant's nodes and edges.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import event, select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_engine, get_sessionmaker
from meho_backplane.db.models import AuditLog, GraphEdge, GraphEdgeHistory, GraphNode, Tenant
from meho_backplane.settings import get_settings
from meho_backplane.topology import (
    BulkImportRow,
    BulkImportValidationError,
    NodeRef,
    bulk_import_edges,
)
from meho_backplane.topology.bulk_import import validate_bulk_import_rows


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def _tenant(slug: str) -> uuid.UUID:
    async with get_sessionmaker()() as session:
        existing = await session.scalar(select(Tenant.id).where(Tenant.slug == slug))
        if existing is not None:
            return existing
        tenant_id = uuid.uuid4()
        session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))
        await session.commit()
    return tenant_id


async def _nodes(tenant_id: uuid.UUID, specs: list[tuple[str, str]], **extra: Any) -> None:
    async with get_sessionmaker()() as session:
        for kind, name in specs:
            session.add(
                GraphNode(
                    id=uuid.uuid4(),
                    tenant_id=tenant_id,
                    kind=kind,
                    name=name,
                    target_id=None,
                    properties={},
                    discovered_by="test",
                    first_seen=datetime.now(UTC),
                    **extra,
                )
            )
        await session.commit()


async def _node_id(tenant_id: uuid.UUID, name: str) -> uuid.UUID:
    async with get_sessionmaker()() as session:
        found = await session.scalar(
            select(GraphNode.id).where(GraphNode.tenant_id == tenant_id, GraphNode.name == name)
        )
    assert found is not None
    return found


async def _auto_edge(tenant_id: uuid.UUID, from_name: str, to_name: str, kind: str) -> uuid.UUID:
    edge_id = uuid.uuid4()
    from_id = await _node_id(tenant_id, from_name)
    to_id = await _node_id(tenant_id, to_name)
    async with get_sessionmaker()() as session:
        session.add(
            GraphEdge(
                id=edge_id,
                tenant_id=tenant_id,
                from_node_id=from_id,
                to_node_id=to_id,
                kind=kind,
                source="auto",
                properties={},
                discovered_by="test",
                first_seen=datetime.now(UTC),
                last_seen=datetime.now(UTC),
            )
        )
        await session.commit()
    return edge_id


def _operator(tenant_id: uuid.UUID) -> Operator:
    return Operator(
        sub="op-bulk",
        name="Bulk Op",
        email=None,
        raw_jwt="",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
    )


@contextmanager
def _count_statements() -> Iterator[list[str]]:
    seen: list[str] = []

    def _on_execute(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        seen.append(statement)

    engine = get_engine().sync_engine
    event.listen(engine, "before_cursor_execute", _on_execute)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", _on_execute)


async def _seed_batch(tenant_id: uuid.UUID, size: int, prefix: str) -> list[BulkImportRow]:
    """*size* vm→host rows; every third host also has an auto edge the row supersedes."""
    specs = [("vm", f"{prefix}-vm-{i}") for i in range(size)]
    specs += [("host", f"{prefix}-host-{i}") for i in range(size)]
    specs += [("host", f"{prefix}-old-host-{i}") for i in range(size)]
    await _nodes(tenant_id, specs)
    for i in range(0, size, 3):
        await _auto_edge(tenant_id, f"{prefix}-vm-{i}", f"{prefix}-old-host-{i}", "runs-on")
    return [
        BulkImportRow(
            from_ref=NodeRef(f"{prefix}-vm-{i}", "vm"),
            kind="runs-on",
            to_ref=NodeRef(f"{prefix}-host-{i}", None),
            note=f"row {i}",
        )
        for i in range(size)
    ]


async def _apply_and_count(tenant_id: uuid.UUID, rows: list[BulkImportRow], **kw: Any) -> int:
    async with get_sessionmaker()() as session:
        with _count_statements() as seen:
            await bulk_import_edges(session, _operator(tenant_id), rows, **kw)
    return len(seen)


@pytest.mark.asyncio
async def test_apply_query_count_does_not_grow_with_rows() -> None:
    tenant_id = await _tenant("bulk-count")
    small = await _apply_and_count(tenant_id, await _seed_batch(tenant_id, 6, "s"))
    large = await _apply_and_count(tenant_id, await _seed_batch(tenant_id, 120, "l"))

    assert large == small
    assert large < 20


@pytest.mark.asyncio
async def test_dry_run_query_count_does_not_grow_with_rows() -> None:
    tenant_id = await _tenant("bulk-count-dry")
    small = await _apply_and_count(tenant_id, await _seed_batch(tenant_id, 6, "s"), dry_run=True)
    large = await _apply_and_count(tenant_id, await _seed_batch(tenant_id, 120, "l"), dry_run=True)

    assert large == small
    assert large < 10


@pytest.mark.asyncio
async def test_check_before_wait_query_count_does_not_grow_with_rows() -> None:
    tenant_id = await _tenant("bulk-count-check")
    counts = []
    for size, prefix in ((6, "s"), (120, "l")):
        rows = await _seed_batch(tenant_id, size, prefix)
        async with get_sessionmaker()() as session:
            with _count_statements() as seen:
                await validate_bulk_import_rows(session, tenant_id, rows)
        counts.append(len(seen))

    assert counts[0] == counts[1]
    assert counts[1] < 5


@pytest.mark.asyncio
async def test_large_batch_writes_every_row_marker_and_audit_row() -> None:
    tenant_id = await _tenant("bulk-large")
    rows = await _seed_batch(tenant_id, 120, "w")
    async with get_sessionmaker()() as session:
        result = await bulk_import_edges(session, _operator(tenant_id), rows)

    assert result.created + result.conflicts == 120
    assert result.conflicts == 40  # every third row supersedes an auto edge
    async with get_sessionmaker()() as session:
        edges = (
            await session.execute(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id))
        ).scalars()
        auto = [edge for edge in edges if edge.source == "auto"]
        audits = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.tenant_id == tenant_id, AuditLog.path == "topology.annotate"
                )
            )
        ).scalars()
    assert len(auto) == 40
    assert all((edge.properties or {}).get("superseded_by") for edge in auto)
    assert len(list(audits)) == 120


@pytest.mark.asyncio
async def test_two_rows_of_one_batch_over_one_pair_mark_each_other() -> None:
    """Row 2 sees the edge row 1 added in the same batch, as the database would show it."""
    tenant_id = await _tenant("bulk-pair")
    await _nodes(tenant_id, [("service", "svc"), ("service", "db")])
    rows = [
        BulkImportRow(NodeRef("svc", "service"), "depends-on", NodeRef("db", "service")),
        BulkImportRow(NodeRef("svc", "service"), "routes-through", NodeRef("db", "service")),
    ]
    async with get_sessionmaker()() as session:
        result = await bulk_import_edges(session, _operator(tenant_id), rows)

    first, second = result.rows
    assert first.action == "create"
    assert second.action == "conflict"
    assert second.conflicts == [first.edge_id]
    async with get_sessionmaker()() as session:
        edges = {
            str(edge.id): edge
            for edge in (
                await session.execute(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id))
            ).scalars()
        }
        history = (
            await session.execute(
                select(GraphEdgeHistory).where(GraphEdgeHistory.tenant_id == tenant_id)
            )
        ).scalars()
        history_rows = list(history)
    assert edges[first.edge_id].properties["conflicts_with"] == [second.edge_id]
    assert edges[second.edge_id].properties["conflicts_with"] == [first.edge_id]
    # Two created rows, plus the update that marked the first edge.
    assert sorted(h.change_kind for h in history_rows) == ["created", "created", "updated"]


@pytest.mark.asyncio
async def test_second_tenant_with_the_same_names_is_never_read_or_marked() -> None:
    """Tenant B has the same node names and an auto edge the row would supersede in A."""
    tenant_a = await _tenant("bulk-tenant-a")
    tenant_b = await _tenant("bulk-tenant-b")
    names = [("vm", "vm-x"), ("host", "host-new"), ("host", "host-old")]
    await _nodes(tenant_a, names)
    await _nodes(tenant_b, names)
    b_edge = await _auto_edge(tenant_b, "vm-x", "host-old", "runs-on")
    rows = [BulkImportRow(NodeRef("vm-x", "vm"), "runs-on", NodeRef("host-new", "host"))]

    async with get_sessionmaker()() as session:
        result = await bulk_import_edges(session, _operator(tenant_a), rows)

    assert result.rows[0].action == "create"
    assert result.rows[0].superseded == []
    async with get_sessionmaker()() as session:
        kept = await session.get(GraphEdge, b_edge)
        new_edge = await session.get(GraphEdge, uuid.UUID(result.rows[0].edge_id or ""))
    assert kept is not None
    assert "superseded_by" not in (kept.properties or {})
    assert new_edge is not None
    assert new_edge.tenant_id == tenant_a
    assert new_edge.from_node_id == await _node_id(tenant_a, "vm-x")


@pytest.mark.asyncio
async def test_name_only_in_the_other_tenant_is_not_found() -> None:
    tenant_a = await _tenant("bulk-only-b-a")
    tenant_b = await _tenant("bulk-only-b-b")
    await _nodes(tenant_a, [("vm", "vm-here")])
    await _nodes(tenant_b, [("host", "host-there")])
    rows = [BulkImportRow(NodeRef("vm-here", "vm"), "runs-on", NodeRef("host-there", None))]

    async with get_sessionmaker()() as session:
        with pytest.raises(BulkImportValidationError) as caught:
            await bulk_import_edges(session, _operator(tenant_a), rows)

    assert [(e.index, e.error, e.name) for e in caught.value.errors] == [
        (0, "node_not_found", "host-there")
    ]


@pytest.mark.asyncio
async def test_every_bad_row_is_reported_in_one_go() -> None:
    """Missing, ambiguous, wrong-kind and bad-kind rows: all reported, nothing written."""
    tenant_id = await _tenant("bulk-bad")
    await _nodes(tenant_id, [("vm", "vm-1"), ("host", "same"), ("service", "same")])
    rows = [
        BulkImportRow(NodeRef("vm-1", "vm"), "runs-on", NodeRef("missing", None)),
        BulkImportRow(NodeRef("vm-1", "vm"), "runs-on", NodeRef("same", None)),
        BulkImportRow(NodeRef("vm-1", "host"), "runs-on", NodeRef("same", "host")),
        BulkImportRow(NodeRef("missing", None), "NOT A KIND", NodeRef("missing", None)),
        BulkImportRow(NodeRef("", None), "runs-on", NodeRef("same", "host")),
    ]

    async with get_sessionmaker()() as session:
        with pytest.raises(BulkImportValidationError) as caught:
            await bulk_import_edges(session, _operator(tenant_id), rows)

    assert [(e.index, e.error) for e in caught.value.errors] == [
        (0, "node_not_found"),
        (1, "ambiguous_node"),
        (2, "node_not_found"),
        (3, "invalid_kind"),
        (4, "node_not_found"),
    ]
    assert caught.value.errors[1].kinds == ["host", "service"]
    async with get_sessionmaker()() as session:
        count = len(
            list(
                (
                    await session.execute(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id))
                ).scalars()
            )
        )
    assert count == 0


@pytest.mark.asyncio
async def test_set_aside_legacy_node_is_never_an_endpoint() -> None:
    tenant_id = await _tenant("bulk-legacy")
    await _nodes(tenant_id, [("vm", "vm-1")])
    await _nodes(tenant_id, [("host", "old-host")], source_scope=f"legacy:{uuid.uuid4()}")
    rows = [BulkImportRow(NodeRef("vm-1", "vm"), "runs-on", NodeRef("old-host", "host"))]

    async with get_sessionmaker()() as session:
        with pytest.raises(BulkImportValidationError) as caught:
            await bulk_import_edges(session, _operator(tenant_id), rows)

    assert caught.value.errors[0].error == "node_not_found"
