# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The topology bulk import reads each batch in a few queries, not per row.

The bulk import used to resolve both endpoints and run three edge reads
for every row, in both passes, so a 1000-row file sent thousands of
queries. It now reads the whole batch up front and plans and writes the
rows in memory. These tests check that:

* the number of queries stays the same when the batch grows,
* the result is the same as annotating the rows one by one (§6 markers
  between rows of the same batch included),
* another tenant's same-named nodes and edges are never read or changed,
* a node that goes away between the two passes fails the whole batch
  with nothing written,
* :func:`resolve_nodes` gives each ref what :func:`resolve_node` gives.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import event, select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_engine, get_sessionmaker
from meho_backplane.db.models import AuditLog, GraphEdge, GraphNode, Tenant
from meho_backplane.settings import get_settings
from meho_backplane.topology import (
    BulkImportRow,
    NodeRef,
    annotate_edge,
    bulk_import_edges,
)
from meho_backplane.topology import bulk_import as bulk_import_module
from meho_backplane.topology.resolvers import (
    AmbiguousNodeError,
    NodeNotFoundError,
    resolve_node,
    resolve_nodes,
)


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires for this module."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


class _QueryCount:
    """Count the SQL statements sent while the block runs (history inserts aside)."""

    def __init__(self) -> None:
        self.count = 0

    def __enter__(self) -> _QueryCount:
        event.listen(get_engine().sync_engine, "before_cursor_execute", self._record)
        return self

    def __exit__(self, *exc: object) -> None:
        event.remove(get_engine().sync_engine, "before_cursor_execute", self._record)

    def _record(self, _conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        # SQLite cannot return the new ids of many ``graph_edge_history``
        # rows from one INSERT, so each is its own statement here.
        # PostgreSQL batches them; the integration test
        # ``test_topology_bulk_import_query_count_pg`` counts them too.
        if not statement.startswith("INSERT INTO graph_edge_history"):
            self.count += 1


async def _tenant(slug: str) -> uuid.UUID:
    async with get_sessionmaker()() as session:
        existing: uuid.UUID | None = await session.scalar(
            select(Tenant.id).where(Tenant.slug == slug)
        )
        if existing is not None:
            return existing
        tenant_id = uuid.uuid4()
        session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))
        await session.commit()
    return tenant_id


async def _nodes(tenant_id: uuid.UUID, *pairs: tuple[str, str]) -> dict[str, uuid.UUID]:
    """Add ``(kind, name)`` nodes; return their ids by name."""
    ids: dict[str, uuid.UUID] = {}
    async with get_sessionmaker()() as session:
        for kind, name in pairs:
            node_id = uuid.uuid4()
            session.add(
                GraphNode(
                    id=node_id,
                    tenant_id=tenant_id,
                    kind=kind,
                    name=name,
                    target_id=None,
                    properties={},
                    discovered_by="test",
                    first_seen=datetime.now(UTC),
                )
            )
            ids[name] = node_id
        await session.commit()
    return ids


async def _auto_edge(tenant_id: uuid.UUID, from_id: uuid.UUID, to_id: uuid.UUID, kind: str) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            GraphEdge(
                id=uuid.uuid4(),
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


def _operator(tenant_id: uuid.UUID) -> Operator:
    return Operator(
        sub="op-bulk",
        name="Bulk Op",
        email=None,
        raw_jwt="",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
    )


def _row(from_name: str, kind: str, to_name: str, note: str | None = None) -> BulkImportRow:
    return BulkImportRow(
        from_ref=NodeRef(from_name, None), kind=kind, to_ref=NodeRef(to_name, None), note=note
    )


async def _edge_state(tenant_id: uuid.UUID) -> set[tuple[Any, ...]]:
    """The tenant's edges by names, with §6 markers named too (ids differ per tenant)."""
    async with get_sessionmaker()() as session:
        nodes = {
            n.id: n.name
            for n in (
                await session.execute(select(GraphNode).where(GraphNode.tenant_id == tenant_id))
            )
            .scalars()
            .all()
        }
        edges = (
            (await session.execute(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id)))
            .scalars()
            .all()
        )
    triple = {e.id: (nodes[e.from_node_id], e.kind, nodes[e.to_node_id]) for e in edges}
    by_str = {str(k): v for k, v in triple.items()}
    state = set()
    for e in edges:
        props = e.properties or {}
        superseded_by = props.get("superseded_by")
        state.add(
            (
                *triple[e.id],
                e.source,
                props.get("note"),
                by_str[superseded_by] if superseded_by else None,
                tuple(sorted(by_str[c] for c in props.get("conflicts_with") or [])),
            )
        )
    return state


async def _audit_rows(tenant_id: uuid.UUID) -> int:
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.tenant_id == tenant_id)))
            .scalars()
            .all()
        )
    return len(rows)


async def _import_counting(
    tenant_id: uuid.UUID, rows: list[BulkImportRow], *, dry_run: bool
) -> int:
    async with get_sessionmaker()() as session:
        with _QueryCount() as counter:
            await bulk_import_edges(session, _operator(tenant_id), rows, dry_run=dry_run)
    return counter.count


@pytest.mark.asyncio
async def test_query_count_does_not_grow_with_the_batch() -> None:
    """A 10-row and a 120-row batch send the same small number of queries."""
    small = await _tenant("bulk-small")
    large = await _tenant("bulk-large")
    for tenant_id, size in ((small, 10), (large, 120)):
        pairs = [("vm", f"vm-{i}") for i in range(size)] + [
            ("host", f"host-{i}") for i in range(size)
        ]
        pairs.append(("host", "host-old"))
        ids = await _nodes(tenant_id, *pairs)
        # Half the rows replace an auto edge, so the write also stamps markers.
        for i in range(0, size, 2):
            await _auto_edge(tenant_id, ids[f"vm-{i}"], ids["host-old"], "runs-on")
    rows_small = [_row(f"vm-{i}", "runs-on", f"host-{i}") for i in range(10)]
    rows_large = [_row(f"vm-{i}", "runs-on", f"host-{i}") for i in range(120)]

    dry_small = await _import_counting(small, rows_small, dry_run=True)
    dry_large = await _import_counting(large, rows_large, dry_run=True)
    apply_small = await _import_counting(small, rows_small, dry_run=False)
    apply_large = await _import_counting(large, rows_large, dry_run=False)

    assert dry_large == dry_small
    assert apply_large == apply_small
    assert apply_large < 20
    assert await _audit_rows(large) == 120
    state = await _edge_state(large)
    superseded = ("vm-0", "runs-on", "host-old", "auto", None, ("vm-0", "runs-on", "host-0"), ())
    assert superseded in state


@pytest.mark.asyncio
async def test_batch_gives_the_same_graph_as_one_annotate_per_row() -> None:
    """Rows that touch each other in one batch end as if annotated one by one.

    Row 1 takes over the auto ``runs-on`` edge, so row 2 must not mark it
    superseded; rows 3 and 4 add two kinds over one pair, so both get the
    other in ``conflicts_with``; row 5 repeats row 3 and changes only its note.
    """
    rows = [
        _row("vm-a", "runs-on", "host-x", "taken over"),
        _row("vm-a", "runs-on", "host-y"),
        _row("svc", "depends-on", "db"),
        _row("svc", "routes-through", "db"),
        _row("svc", "depends-on", "db", "repeat"),
    ]
    bulk_tenant = await _tenant("bulk-batch")
    single_tenant = await _tenant("bulk-single")
    for tenant_id in (bulk_tenant, single_tenant):
        ids = await _nodes(
            tenant_id,
            ("vm", "vm-a"),
            ("host", "host-x"),
            ("host", "host-y"),
            ("service", "svc"),
            ("database", "db"),
        )
        await _auto_edge(tenant_id, ids["vm-a"], ids["host-x"], "runs-on")

    async with get_sessionmaker()() as session:
        result = await bulk_import_edges(session, _operator(bulk_tenant), rows)
    for row in rows:
        async with get_sessionmaker()() as session:
            await annotate_edge(
                session, _operator(single_tenant), row.from_ref, row.kind, row.to_ref, note=row.note
            )

    assert await _edge_state(bulk_tenant) == await _edge_state(single_tenant)
    assert ("vm-a", "runs-on", "host-x", "curated", "taken over", None, ()) in await _edge_state(
        bulk_tenant
    )
    assert [r.action for r in result.rows] == ["update", "create", "create", "conflict", "update"]
    assert await _audit_rows(bulk_tenant) == await _audit_rows(single_tenant) == len(rows)


@pytest.mark.asyncio
async def test_other_tenant_with_the_same_names_is_not_read_or_changed() -> None:
    """Same node names in a second tenant: the import uses and changes only its own."""
    own = await _tenant("bulk-own")
    other = await _tenant("bulk-other")
    own_ids = await _nodes(own, ("vm", "vm-1"), ("host", "host-1"))
    other_ids = await _nodes(other, ("vm", "vm-1"), ("host", "host-1"), ("host", "host-2"))
    await _auto_edge(other, other_ids["vm-1"], other_ids["host-2"], "runs-on")
    before = await _edge_state(other)

    async with get_sessionmaker()() as session:
        result = await bulk_import_edges(
            session, _operator(own), [_row("vm-1", "runs-on", "host-1")]
        )

    assert result.rows[0].action == "create"
    assert result.rows[0].superseded == []
    assert await _edge_state(other) == before
    assert await _audit_rows(other) == 0
    async with get_sessionmaker()() as session:
        edge = (
            await session.execute(select(GraphEdge).where(GraphEdge.tenant_id == own))
        ).scalar_one()
    assert (edge.from_node_id, edge.to_node_id) == (own_ids["vm-1"], own_ids["host-1"])


@pytest.mark.asyncio
async def test_node_gone_before_the_write_fails_the_whole_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A node that cannot be found in the write pass raises; nothing is written."""
    tenant_id = await _tenant("bulk-gone")
    await _nodes(tenant_id, ("vm", "vm-1"), ("host", "host-1"), ("host", "host-2"))
    real = bulk_import_module.resolve_nodes
    calls = 0

    async def _second_read_misses_host_2(*args: Any) -> dict[Any, Any]:
        nonlocal calls
        calls += 1
        found = await real(*args)
        if calls == 2:
            found[("host-2", None)] = NodeNotFoundError("host-2")
        return found

    monkeypatch.setattr(bulk_import_module, "resolve_nodes", _second_read_misses_host_2)
    rows = [_row("vm-1", "runs-on", "host-1"), _row("vm-1", "connects-to", "host-2")]
    async with get_sessionmaker()() as session:
        with pytest.raises(NodeNotFoundError):
            await bulk_import_edges(session, _operator(tenant_id), rows)

    assert await _edge_state(tenant_id) == set()
    assert await _audit_rows(tenant_id) == 0


@pytest.mark.asyncio
async def test_resolve_nodes_matches_resolve_node_for_each_ref() -> None:
    """Found, missing, kind-pinned, ambiguous and other-tenant refs all match."""
    tenant_id = await _tenant("resolve-many")
    other = await _tenant("resolve-other")
    await _nodes(tenant_id, ("vm", "web"), ("service", "web"), ("host", "h1"))
    await _nodes(other, ("host", "only-elsewhere"))
    refs: list[tuple[str, str | None]] = [
        ("h1", None),
        ("h1", "vm"),
        ("web", None),
        ("web", "service"),
        ("missing", None),
        ("only-elsewhere", None),
        ("h1", None),
    ]
    async with get_sessionmaker()() as session:
        with _QueryCount() as counter:
            many = await resolve_nodes(session, tenant_id, refs)
        assert counter.count == 1
        for name, kind in refs:
            got = many[(name, kind)]
            try:
                want = await resolve_node(session, tenant_id, name, kind)
            except (NodeNotFoundError, AmbiguousNodeError) as exc:
                assert type(got) is type(exc)
                assert str(got) == str(exc)
            else:
                assert isinstance(got, GraphNode)
                assert got.id == want.id
        assert len(many) == 6

        with _QueryCount() as counter:
            assert await resolve_nodes(session, tenant_id, []) == {}
        assert counter.count == 0
