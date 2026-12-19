# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The stitcher never takes over an edge that a connector's link reports.

An identity match and a link ``runs-on`` edge name the same pair of nodes.
Each source can stop reporting the edge on its own; the edge stays live
while the other source still reports it. A repeated refresh with nothing
changed writes no history row.

The stitcher reads its node ids and identity values in batches. Each link
edge carries the target that owns it: two targets of one product that
share a node never mark each other's edges as gone, and the owner marks its
link as gone also after its start node moved to the other target.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import func, select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.schemas import (
    EdgeHint,
    IdentityHint,
    LinkHint,
    NodeHint,
    TopologyHints,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import GraphEdge, GraphEdgeHistory, Target, Tenant
from meho_backplane.settings import get_settings
from meho_backplane.topology.refresh import refresh_target_topology

_BIOS_UUID = "4230aaaa-bbbb-cccc-dddd-eeeeffff0001"


@pytest.fixture(autouse=True)
def _estate_graph_on(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://auth.example.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-api")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.test")
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _op(tenant_id: uuid.UUID) -> Operator:
    return Operator(
        sub="topology-test-operator",
        raw_jwt="test-jwt",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        in_code_kind="person",
    )


@contextmanager
def _connector_returning(hints: TopologyHints) -> Iterator[None]:
    class _Connector:
        topology_requires_estate_graph_switch = False

        async def discover_topology(self, target: object) -> TopologyHints:
            return hints

    with (
        patch("meho_backplane.topology.refresh.resolve_connector", return_value=_Connector),
        patch(
            "meho_backplane.topology.refresh.get_or_create_connector_instance",
            return_value=_Connector(),
        ),
        patch("meho_backplane.topology.refresh.ensure_live_read_allowed", new=AsyncMock()),
        patch("meho_backplane.topology.refresh.forget_target_if_changed", new=AsyncMock()),
    ):
        yield


def _vm_hints() -> TopologyHints:
    return TopologyHints(
        nodes=(
            NodeHint(
                kind="vm",
                name="guest-vm-01",
                properties={},
                identities=(IdentityHint(key_type="bios-uuid", key_value=_BIOS_UUID),),
            ),
        ),
        edges=(),
        discovered_at=datetime.now(UTC),
    )


def _worker_hints(*, identity: bool, link: bool) -> TopologyHints:
    identities = (IdentityHint(key_type="bios-uuid", key_value=_BIOS_UUID),) if identity else ()
    links = (
        (
            LinkHint(
                from_kind="node",
                from_name="worker-01",
                kind="runs-on",
                to_kinds=("vm",),
                match_names=("guest-vm-01",),
                properties={"via": "provider-id"},
            ),
        )
        if link
        else ()
    )
    return TopologyHints(
        nodes=(NodeHint(kind="node", name="worker-01", properties={}, identities=identities),),
        edges=(),
        links=links,
        discovered_at=datetime.now(UTC),
    )


def _target(tenant_id: uuid.UUID, name: str, product: str) -> Target:
    return Target(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name=name,
        product=product,
        host=f"{name}.example.com",
        port=443,
        secret_ref=f"vault:secret/data/{name}",
        auth_model="shared_service_account",
    )


async def _runs_on_edge(tenant_id: uuid.UUID) -> GraphEdge:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(GraphEdge).where(
                    GraphEdge.tenant_id == tenant_id, GraphEdge.kind == "runs-on"
                )
            )
        ).scalar_one()


async def _history_count(edge_id: uuid.UUID) -> int:
    async with get_sessionmaker()() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(GraphEdgeHistory)
            .where(GraphEdgeHistory.edge_id == edge_id)
        )
        return int(count or 0)


@pytest.mark.asyncio
async def test_identity_match_and_link_edge_on_one_pair_keep_the_edge_live() -> None:
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    vc_target = _target(tenant_id, "vc-05", "vmware")
    k8s_target = _target(tenant_id, "k8s-05", "kubernetes")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"own-{tenant_id.hex[:8]}", name="Owners"))
        session.add_all([vc_target, k8s_target])

    async def refresh_worker(*, identity: bool, link: bool) -> None:
        with _connector_returning(_worker_hints(identity=identity, link=link)):
            await refresh_target_topology(k8s_target, op)

    with _connector_returning(_vm_hints()):
        await refresh_target_topology(vc_target, op)

    # Both sources report the pair: the link owns the edge.
    await refresh_worker(identity=True, link=True)
    edge = await _runs_on_edge(tenant_id)
    assert edge.last_seen is not None
    assert edge.discovered_by == "kubernetes"
    assert edge.properties["via"] == "provider-id"
    assert "stitched" not in edge.properties
    history = await _history_count(edge.id)

    # Nothing changed: no history row.
    await refresh_worker(identity=True, link=True)
    assert await _history_count(edge.id) == history

    # The identity goes away; the link still reports the edge.
    await refresh_worker(identity=False, link=True)
    edge = await _runs_on_edge(tenant_id)
    assert edge.last_seen is not None
    assert edge.discovered_by == "kubernetes"

    # The identity comes back and the link goes away; the identity still reports it.
    await refresh_worker(identity=True, link=False)
    edge = await _runs_on_edge(tenant_id)
    assert edge.last_seen is not None
    assert edge.discovered_by == "stitcher"
    assert edge.properties["stitched"] is True
    assert "via" not in edge.properties
    history = await _history_count(edge.id)

    # Nothing changed: no history row.
    await refresh_worker(identity=True, link=False)
    assert await _history_count(edge.id) == history

    # The link comes back: it owns the edge again.
    await refresh_worker(identity=True, link=True)
    edge = await _runs_on_edge(tenant_id)
    assert edge.last_seen is not None
    assert edge.discovered_by == "kubernetes"
    assert "stitched" not in edge.properties
    history = await _history_count(edge.id)
    await refresh_worker(identity=True, link=True)
    assert await _history_count(edge.id) == history

    # Both go away: the edge is removed.
    await refresh_worker(identity=False, link=False)
    edge = await _runs_on_edge(tenant_id)
    assert edge.last_seen is None


@pytest.mark.asyncio
async def test_stitch_lookups_run_in_batches(monkeypatch: pytest.MonkeyPatch) -> None:
    from meho_backplane.topology import stitch

    batch_sizes: list[int] = []
    real_batches = stitch._batches

    def _recorded_batches(values: set[Any]) -> list[list[Any]]:
        batches = real_batches(values)
        batch_sizes.extend(len(batch) for batch in batches)
        return batches

    monkeypatch.setattr(stitch, "_BATCH_SIZE", 1)
    monkeypatch.setattr(stitch, "_batches", _recorded_batches)
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    vc_target = _target(tenant_id, "vc-06", "vmware")
    k8s_target = _target(tenant_id, "k8s-06", "kubernetes")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"batch-{tenant_id.hex[:8]}", name="Batches"))
        session.add_all([vc_target, k8s_target])

    with _connector_returning(_vm_hints()):
        await refresh_target_topology(vc_target, op)
    with _connector_returning(_worker_hints(identity=True, link=False)):
        await refresh_target_topology(k8s_target, op)

    edge = await _runs_on_edge(tenant_id)
    assert edge.discovered_by == "stitcher"
    assert edge.last_seen is not None
    assert batch_sizes
    assert set(batch_sizes) == {1}
    assert len(batch_sizes) > 4


@pytest.mark.parametrize("switch", ["false", "true"])
@pytest.mark.asyncio
async def test_a_target_keeps_the_edges_another_target_of_its_product_reports(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    """Two targets of one product share a node; one never marks the other's edges gone."""
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", switch)
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    first = _target(tenant_id, "dns-07a", "dns")
    second = _target(tenant_id, "dns-07b", "dns")
    vc_target = _target(tenant_id, "vc-07", "vmware")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"share-{tenant_id.hex[:8]}", name="Shared"))
        session.add_all([first, second, vc_target])
    with _connector_returning(
        TopologyHints(
            nodes=(NodeHint(kind="vm", name="app-vm-07"),),
            edges=(),
            discovered_at=datetime.now(UTC),
        )
    ):
        await refresh_target_topology(vc_target, op)

    shared = NodeHint(kind="dns-record", name="app.example.com", properties={})
    with _connector_returning(
        TopologyHints(
            nodes=(shared, NodeHint(kind="network", name="zone-07a", properties={})),
            edges=(
                EdgeHint(
                    from_kind="dns-record",
                    from_name="app.example.com",
                    to_kind="network",
                    to_name="zone-07a",
                    kind="belongs-to",
                ),
            ),
            links=(
                LinkHint(
                    from_kind="dns-record",
                    from_name="app.example.com",
                    to_kinds=("vm",),
                    match_names=("app-vm-07",),
                ),
            ),
            discovered_at=datetime.now(UTC),
        )
    ):
        await refresh_target_topology(first, op)
    with _connector_returning(
        TopologyHints(nodes=(shared,), edges=(), discovered_at=datetime.now(UTC))
    ):
        second_result = await refresh_target_topology(second, op)

    async with get_sessionmaker()() as session:
        edges = (
            await session.execute(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id))
        ).scalars()
        live = {edge.kind: edge.last_seen is not None for edge in edges}
    assert live == {"belongs-to": True, "resolves-to": True}
    assert second_result.removed_edges == 0


@pytest.mark.asyncio
async def test_a_second_target_reporting_the_same_link_leaves_the_edge_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A, then B, then A report one link: the owner stays A and no history row is added."""
    from meho_backplane.mcp.tools.topology import _query_topology_handler

    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "false")
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    first = _target(tenant_id, "dns-08a", "dns")
    second = _target(tenant_id, "dns-08b", "dns")
    vc_target = _target(tenant_id, "vc-08", "vmware")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"same-{tenant_id.hex[:8]}", name="Same link"))
        session.add_all([first, second, vc_target])
    with _connector_returning(
        TopologyHints(
            nodes=(NodeHint(kind="vm", name="app-vm-08"),),
            edges=(),
            discovered_at=datetime.now(UTC),
        )
    ):
        await refresh_target_topology(vc_target, op)

    record = NodeHint(kind="dns-record", name="app.example.com", properties={})
    link = LinkHint(
        from_kind="dns-record",
        from_name="app.example.com",
        to_kinds=("vm",),
        match_names=("app-vm-08",),
        properties={"record_type": "A"},
    )

    async def refresh(target: Target, *, with_link: bool) -> None:
        hints = TopologyHints(
            nodes=(record,),
            edges=(),
            links=(link,) if with_link else (),
            discovered_at=datetime.now(UTC),
        )
        with _connector_returning(hints):
            await refresh_target_topology(target, op)

    async def link_edge() -> GraphEdge:
        async with get_sessionmaker()() as session:
            return (
                await session.execute(
                    select(GraphEdge).where(
                        GraphEdge.tenant_id == tenant_id, GraphEdge.kind == "resolves-to"
                    )
                )
            ).scalar_one()

    await refresh(first, with_link=True)
    edge = await link_edge()
    history = await _history_count(edge.id)
    await refresh(second, with_link=True)
    await refresh(first, with_link=True)

    edge = await link_edge()
    assert await _history_count(edge.id) == history
    assert edge.properties["link_owner_target_id"] == str(first.id)
    answer = await _query_topology_handler(
        op,
        {
            "kind": "history",
            "target": "app.example.com",
            "node_kind": "dns-record",
            "include_edges": True,
        },
    )
    # The same rows the release gives for these three refreshes.
    edge_rows = [row for row in answer["rows"] if row["source"] == "edge"]
    assert [row["change_kind"] for row in edge_rows] == ["created"]
    assert edge_rows[0]["snapshot"]["after"]["properties"] == {"record_type": "A"}

    # A stops reporting the link and marks the edge gone; B brings it back as its owner.
    await refresh(first, with_link=False)
    assert (await link_edge()).last_seen is None
    await refresh(second, with_link=True)
    edge = await link_edge()
    assert edge.last_seen is not None
    assert edge.properties["link_owner_target_id"] == str(second.id)


@pytest.mark.asyncio
async def test_switch_off_history_shows_the_row_where_a_link_takes_over_a_stitched_edge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from meho_backplane.mcp.tools.topology import _query_topology_handler

    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    vc_target = _target(tenant_id, "vc-09", "vmware")
    k8s_target = _target(tenant_id, "k8s-09", "kubernetes")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"take-{tenant_id.hex[:8]}", name="Takeover"))
        session.add_all([vc_target, k8s_target])
    with _connector_returning(_vm_hints()):
        await refresh_target_topology(vc_target, op)
    # The stitcher makes the edge; then the link reports it and takes it over.
    for link in (False, True):
        with _connector_returning(_worker_hints(identity=True, link=link)):
            await refresh_target_topology(k8s_target, op)
    assert (await _runs_on_edge(tenant_id)).discovered_by == "kubernetes"

    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "false")
    get_settings.cache_clear()
    history = await _query_topology_handler(
        op, {"kind": "history", "target": "worker-01", "node_kind": "node", "include_edges": True}
    )
    edge_rows = [row for row in history["rows"] if row["source"] == "edge"]
    # The stitcher's own row stays hidden; the row the link owns shows.
    assert len(edge_rows) == 1
    assert edge_rows[0]["snapshot"]["after"]["discovered_by"] == "kubernetes"
    assert "stitched_by" not in str(edge_rows)


@pytest.mark.parametrize("switch", ["false", "true"])
@pytest.mark.asyncio
async def test_the_owner_retires_its_link_after_its_start_node_moved(
    monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    """A writes a link from a shared node; B reports the node; A drops it: the link goes."""
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", switch)
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    first = _target(tenant_id, "dns-10a", "dns")
    second = _target(tenant_id, "dns-10b", "dns")
    vc_target = _target(tenant_id, "vc-10", "vmware")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"move-{tenant_id.hex[:8]}", name="Moved"))
        session.add_all([first, second, vc_target])

    def hints(*names: str, link: bool = False) -> TopologyHints:
        links = (
            (
                LinkHint(
                    from_kind="dns-record",
                    from_name="app.example.com",
                    to_kinds=("vm",),
                    match_names=("app-vm-10",),
                ),
            )
            if link
            else ()
        )
        return TopologyHints(
            nodes=tuple(NodeHint(kind="dns-record", name=name) for name in names),
            edges=(),
            links=links,
            discovered_at=datetime.now(UTC),
        )

    with _connector_returning(
        TopologyHints(
            nodes=(NodeHint(kind="vm", name="app-vm-10"),),
            edges=(),
            discovered_at=datetime.now(UTC),
        )
    ):
        await refresh_target_topology(vc_target, op)
    for target, answer in (
        (first, hints("app.example.com", "other.example.com", link=True)),
        (second, hints("app.example.com")),
        (first, hints("other.example.com")),
    ):
        with _connector_returning(answer):
            await refresh_target_topology(target, op)

    async with get_sessionmaker()() as session:
        (edge,) = (
            await session.execute(
                select(GraphEdge).where(
                    GraphEdge.tenant_id == tenant_id, GraphEdge.kind == "resolves-to"
                )
            )
        ).scalars()
    assert edge.last_seen is None


@pytest.mark.asyncio
async def test_a_target_with_no_node_left_keeps_its_link_live() -> None:
    """Pins what happens: the owner's refresh with no node of its own reads no link edge.

    A writes a link from a shared node, B then reports that node (it carries
    B's id), and A's next answer has no node at all. The link reconcile of a
    target with no node row returns at once, so A's link stays live. B does
    not own the link, so B's refresh leaves it too.
    """
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    first = _target(tenant_id, "dns-11a", "dns")
    second = _target(tenant_id, "dns-11b", "dns")
    vc_target = _target(tenant_id, "vc-11", "vmware")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"none-{tenant_id.hex[:8]}", name="No node"))
        session.add_all([first, second, vc_target])

    record = NodeHint(kind="dns-record", name="app.example.com")
    link = LinkHint(
        from_kind="dns-record",
        from_name="app.example.com",
        to_kinds=("vm",),
        match_names=("app-vm-11",),
    )
    steps = (
        (vc_target, (NodeHint(kind="vm", name="app-vm-11"),), ()),
        (first, (record,), (link,)),
        (second, (record,), ()),
        (first, (), ()),
        (second, (record,), ()),
    )
    for target, nodes, links in steps:
        hints = TopologyHints(nodes=nodes, edges=(), links=links, discovered_at=datetime.now(UTC))
        with _connector_returning(hints):
            await refresh_target_topology(target, op)

    async with get_sessionmaker()() as session:
        (edge,) = (
            await session.execute(
                select(GraphEdge).where(
                    GraphEdge.tenant_id == tenant_id, GraphEdge.kind == "resolves-to"
                )
            )
        ).scalars()
    assert edge.last_seen is not None
