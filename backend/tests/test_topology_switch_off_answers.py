# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""With ``TOPOLOGY_ESTATE_GRAPH`` off, topology answers keep the released shape.

* A DNS link refresh writes the link's own properties and its owner
  record; a second refresh of the unchanged link records no update, and
  ``query_topology`` edges and history hold only the released keys and
  rows. A link edge a release wrote (no owner record) gets the record
  with no history row, and only a ``resolves-to`` edge is marked gone.
* The link owner mark a refresh stored while the switch was on stays out
  of the answers after the switch is turned off. A node row returns its
  stored properties, as in the released version.
* History, timeline and diff read with the switch off hold no row of an
  edge the stitcher owns; the three statements hold one literal rule. A
  ``same-as`` edge that a connector reports stays in the answers.
* A sensor whose target is named by an alias counts in the health totals,
  and a stored target counts on the target the sensor runner calls.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import TextClause, select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.schemas import EdgeHint, LinkHint, NodeHint, TopologyHints
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    GraphEdge,
    GraphEdgeHistory,
    GraphNode,
    Sensor,
    Target,
    Tenant,
)
from meho_backplane.mcp.tools.topology import _query_topology_handler
from meho_backplane.settings import get_settings
from meho_backplane.topology.query import _DIFF_EDGE_SQL, _HISTORY_EDGE_SQL, _TIMELINE_EDGE_SQL
from meho_backplane.topology.refresh import refresh_target_topology

_LINK_PROPERTIES = {"record_type": "A", "values": ["192.0.2.80"]}


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://auth.example.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-api")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.test")
    monkeypatch.delenv("TOPOLOGY_ESTATE_GRAPH", raising=False)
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


def _target(tenant_id: uuid.UUID, name: str, product: str, **extra: object) -> Target:
    return Target(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name=name,
        product=product,
        host=f"{name}.example.com",
        port=443,
        secret_ref=f"vault:secret/data/{name}",
        auth_model="shared_service_account",
        **extra,
    )


@contextmanager
def _connector_returning(hints: TopologyHints) -> Iterator[None]:
    """Make ``refresh_target_topology`` read *hints* from a stand-in connector."""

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


def _dns_hints() -> TopologyHints:
    return TopologyHints(
        nodes=(NodeHint(kind="dns-record", name="app.example.com", properties={}),),
        edges=(),
        links=(
            LinkHint(
                from_kind="dns-record",
                from_name="app.example.com",
                to_kinds=("vm",),
                match_names=("app-vm-01",),
                properties=_LINK_PROPERTIES,
            ),
        ),
        discovered_at=datetime.now(UTC),
    )


async def _seed_dns_estate(tenant_id: uuid.UUID) -> Target:
    """A tenant with a DNS target and a VM of another target that the link names."""
    now = datetime.now(UTC)
    dns_target = _target(tenant_id, "dns-01", "dns")
    vc_target = _target(tenant_id, "vc-01", "vmware")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"dns-{tenant_id.hex[:8]}", name="DNS"))
        session.add_all([dns_target, vc_target])
        await session.flush()
        session.add(
            GraphNode(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                target_id=vc_target.id,
                kind="vm",
                name="app-vm-01",
                source="auto",
                properties={},
                discovered_by="vmware",
                first_seen=now,
                last_seen=now,
            )
        )
    return dns_target


async def _link_edge(tenant_id: uuid.UUID) -> GraphEdge:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(GraphEdge).where(
                    GraphEdge.tenant_id == tenant_id, GraphEdge.kind == "resolves-to"
                )
            )
        ).scalar_one()


async def _edge_history_kinds(edge_id: uuid.UUID) -> list[str]:
    async with get_sessionmaker()() as session:
        rows = (
            await session.execute(
                select(GraphEdgeHistory.change_kind)
                .where(GraphEdgeHistory.edge_id == edge_id)
                .order_by(GraphEdgeHistory.history_id)
            )
        ).scalars()
        return list(rows)


@pytest.mark.asyncio
async def test_switch_off_dns_refresh_twice_keeps_released_edges_and_history() -> None:
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    dns_target = await _seed_dns_estate(tenant_id)

    with _connector_returning(_dns_hints()):
        first = await refresh_target_topology(dns_target, op)
        second = await refresh_target_topology(dns_target, op)

    assert first.added_edges == 1
    assert (second.added_edges, second.updated_edges, second.removed_edges) == (0, 0, 0)

    edge = await _link_edge(tenant_id)
    # The stored edge carries its owner record; no answer shows it.
    assert edge.properties == {**_LINK_PROPERTIES, "link_owner_target_id": str(dns_target.id)}
    assert await _edge_history_kinds(edge.id) == ["created"]

    answer = await _query_topology_handler(op, {"kind": "edges"})
    (shown,) = answer["edges"]
    assert shown["kind"] == "resolves-to"
    assert shown["properties"] == _LINK_PROPERTIES

    history = await _query_topology_handler(
        op,
        {
            "kind": "history",
            "target": "app.example.com",
            "node_kind": "dns-record",
            "include_edges": True,
        },
    )
    edge_rows = [row for row in history["rows"] if row["source"] == "edge"]
    assert [row["change_kind"] for row in edge_rows] == ["created"]
    assert edge_rows[0]["snapshot"]["after"]["properties"] == _LINK_PROPERTIES


@pytest.mark.asyncio
async def test_switch_off_link_edges_with_no_owner_record_behave_as_released() -> None:
    """Edges a release wrote carry no owner record: only ``resolves-to`` counts as a link."""
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    dns_target = await _seed_dns_estate(tenant_id)
    with _connector_returning(
        TopologyHints(nodes=_dns_hints().nodes, edges=(), discovered_at=datetime.now(UTC))
    ):
        await refresh_target_topology(dns_target, op)
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        record_id, vm_id = (
            (
                await session.execute(
                    select(GraphNode.id)
                    .where(GraphNode.tenant_id == tenant_id)
                    .order_by(GraphNode.kind)
                )
            )
            .scalars()
            .all()
        )
        released = [
            GraphEdge(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                from_node_id=record_id,
                to_node_id=vm_id,
                kind=kind,
                source="auto",
                properties=properties,
                discovered_by="dns",
                first_seen=now,
                last_seen=now,
            )
            for kind, properties in (("resolves-to", _LINK_PROPERTIES), ("depends-on", {}))
        ]
        session.add_all(released)
    resolves_to = released[0]

    # The link is reported again: only the owner record is added, with no history row.
    with _connector_returning(_dns_hints()):
        again = await refresh_target_topology(dns_target, op)
    assert (again.added_edges, again.updated_edges, again.removed_edges) == (0, 0, 0)
    assert await _edge_history_kinds(resolves_to.id) == []
    answer = await _query_topology_handler(op, {"kind": "edges", "kind_filter": "resolves-to"})
    assert [edge["properties"] for edge in answer["edges"]] == [_LINK_PROPERTIES]

    # The link goes away: the resolves-to edge is marked gone, the other edge stays.
    with _connector_returning(
        TopologyHints(nodes=_dns_hints().nodes, edges=(), discovered_at=datetime.now(UTC))
    ):
        gone = await refresh_target_topology(dns_target, op)
    assert gone.removed_edges == 1
    async with get_sessionmaker()() as session:
        live = {
            edge.kind: edge.last_seen is not None
            for edge in (
                await session.execute(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id))
            ).scalars()
        }
    assert live == {"resolves-to": False, "depends-on": True}


@pytest.mark.asyncio
async def test_switch_off_hides_data_a_refresh_stored_while_the_switch_was_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    dns_target = await _seed_dns_estate(tenant_id)

    node_props = {
        "internal_ip": "192.0.2.81",
        "provider_id": "cloud://node-1",
        "external_ip": "198.51.100.81",
    }
    hints = _dns_hints()
    hints = TopologyHints(
        nodes=(
            *hints.nodes,
            NodeHint(kind="node", name="worker-01.example.com", properties=node_props),
        ),
        edges=hints.edges,
        links=hints.links,
        discovered_at=hints.discovered_at,
    )

    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    with _connector_returning(hints):
        await refresh_target_topology(dns_target, op)
    edge = await _link_edge(tenant_id)
    assert edge.properties == {
        **_LINK_PROPERTIES,
        "source_link_hint": True,
        "link_owner_target_id": str(dns_target.id),
    }
    on_answer = await _query_topology_handler(op, {"kind": "edges"})
    assert on_answer["edges"][0]["properties"]["source_link_hint"] is True

    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "false")
    get_settings.cache_clear()
    off_answer = await _query_topology_handler(op, {"kind": "edges"})
    assert off_answer["edges"][0]["properties"] == _LINK_PROPERTIES
    node_history = await _query_topology_handler(
        op, {"kind": "history", "target": "worker-01.example.com", "node_kind": "node"}
    )
    (created,) = node_history["rows"]
    assert created["snapshot"]["after"]["properties"] == node_props


@pytest.mark.asyncio
async def test_sensor_named_by_target_alias_counts_in_inspect_health(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    now = datetime.now(UTC)
    vc_target = _target(tenant_id, "vc-02", "vmware", aliases=["vc-second"])
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"alias-{tenant_id.hex[:8]}", name="Alias"))
        session.add(vc_target)
        await session.flush()
        session.add(
            GraphNode(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                target_id=vc_target.id,
                kind="target",
                name="vc-02",
                source="auto",
                properties={},
                discovered_by="vmware",
                first_seen=now,
                last_seen=now,
            )
        )
        session.add(
            Sensor(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name="vc-alias-check",
                connector_id="vmware-rest-8.0",
                op_id="vmware.vm.list",
                # The sensor service stores the target as the caller named it.
                target={"name": "vc-second"},
                graph_node_id=None,
                params={},
                assertion={
                    "select": {"path": "$.ok"},
                    "compare": {"type": "equals", "value": True},
                },
                status="active",
                cadence_kind="interval",
                interval_seconds=60,
                severity="critical",
                last_state="critical",
                created_by_sub="topology-test-operator",
            )
        )

    answer = await _query_topology_handler(
        op, {"kind": "inspect", "target": "vc-02", "node_kind": "target"}
    )
    assert answer["health"]["sensor_count"] == 1
    assert answer["health"]["critical_count"] == 1
    assert answer["health"]["state"] == "critical"


async def _stitch_two_targets(monkeypatch: pytest.MonkeyPatch, op: Operator) -> None:
    """With the switch on, two refreshes stitch a VM of one target to a host of another."""
    outer = _target(op.tenant_id, "vc-outer", "vmware")
    inner = _target(op.tenant_id, "vc-inner", "vmware")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=op.tenant_id, slug=f"stitch-{op.tenant_id.hex[:8]}", name="Stitch"))
        session.add_all([outer, inner])

    def _one_node(kind: str, name: str) -> TopologyHints:
        return TopologyHints(
            nodes=(NodeHint(kind=kind, name=name, properties={"fqdn": "esxi-01.example.com"}),),
            edges=(),
            discovered_at=datetime.now(UTC),
        )

    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    with _connector_returning(_one_node("vm", "nested-esxi-vm")):
        await refresh_target_topology(outer, op)
    with _connector_returning(_one_node("host", "esxi-01.example.com")):
        await refresh_target_topology(inner, op)


def _switch_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "false")
    get_settings.cache_clear()


def _edge_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in rows if row["source"] == "edge"]


@pytest.mark.asyncio
async def test_switch_off_history_holds_no_row_of_a_stitched_edge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    op = _op(uuid.uuid4())
    await _stitch_two_targets(monkeypatch, op)
    history_args = {
        "kind": "history",
        "target": "nested-esxi-vm",
        "node_kind": "vm",
        "include_edges": True,
    }
    on_rows = (await _query_topology_handler(op, history_args))["rows"]
    stitched = [
        row
        for row in _edge_rows(on_rows)
        if row["snapshot"]["after"]["properties"].get("stitched_by")
    ]
    assert stitched, "the switch-on refresh stitches the two nodes"

    _switch_off(monkeypatch)
    off_rows = (await _query_topology_handler(op, history_args))["rows"]
    assert _edge_rows(off_rows) == []
    assert "stitched_by" not in str(off_rows)
    assert "matched_value" not in str(off_rows)


@pytest.mark.asyncio
async def test_switch_off_timeline_holds_no_row_of_a_stitched_edge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    op = _op(uuid.uuid4())
    await _stitch_two_targets(monkeypatch, op)
    on_rows = (await _query_topology_handler(op, {"kind": "timeline"}))["rows"]
    assert _edge_rows(on_rows), "the switch-on timeline shows the stitched edge"

    _switch_off(monkeypatch)
    off_rows = (await _query_topology_handler(op, {"kind": "timeline"}))["rows"]
    assert _edge_rows(off_rows) == []
    assert {row["source"] for row in off_rows} == {"node"}


@pytest.mark.asyncio
async def test_switch_off_diff_holds_no_entry_of_a_stitched_edge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    op = _op(uuid.uuid4())
    before = datetime.now(UTC) - timedelta(minutes=1)
    await _stitch_two_targets(monkeypatch, op)
    window = {
        "kind": "diff",
        "ts1": before.isoformat(),
        "ts2": (datetime.now(UTC) + timedelta(minutes=1)).isoformat(),
    }
    on_entries = (await _query_topology_handler(op, window))["entries"]
    assert _edge_rows(on_entries), "the switch-on diff shows the stitched edge"

    _switch_off(monkeypatch)
    off_entries = (await _query_topology_handler(op, window))["entries"]
    assert _edge_rows(off_entries) == []
    assert {entry["source"] for entry in off_entries} == {"node"}


@pytest.mark.asyncio
async def test_switch_off_shows_a_same_as_edge_that_a_connector_reports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the stitcher's own edges are hidden; a reported same-as edge stays, as released."""
    op = _op(uuid.uuid4())
    vc_target = _target(op.tenant_id, "vc-same", "vmware")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=op.tenant_id, slug=f"same-{op.tenant_id.hex[:8]}", name="Same"))
        session.add(vc_target)
    hints = TopologyHints(
        nodes=(NodeHint(kind="vm", name="vm-same"), NodeHint(kind="host", name="host-same")),
        edges=(
            EdgeHint(
                from_kind="vm",
                from_name="vm-same",
                to_kind="host",
                to_name="host-same",
                kind="same-as",
            ),
        ),
        discovered_at=datetime.now(UTC),
    )
    _switch_off(monkeypatch)
    with _connector_returning(hints):
        await refresh_target_topology(vc_target, op)

    (edge,) = (await _query_topology_handler(op, {"kind": "edges"}))["edges"]
    assert edge["kind"] == "same-as"
    history = await _query_topology_handler(
        op, {"kind": "history", "target": "vm-same", "node_kind": "vm", "include_edges": True}
    )
    assert [row["change_kind"] for row in _edge_rows(history["rows"])] == ["created"]
    timeline = await _query_topology_handler(op, {"kind": "timeline"})
    assert len(_edge_rows(timeline["rows"])) == 1


def _hide_rule(statement: TextClause) -> str:
    """The stitched-edge hide rule of one edge history statement, on one line."""
    sql = " ".join(statement.text.split())
    start = sql.index("AND ( CAST(:show_stitched_marker AS text) IS NOT NULL")
    depth = 0
    for pos in range(start + len("AND "), len(sql)):
        depth += {"(": 1, ")": -1}.get(sql[pos], 0)
        if depth == 0:
            return sql[start : pos + 1]
    raise AssertionError("the hide rule has no closing parenthesis")


def test_edge_history_statements_hold_one_owner_rule() -> None:
    rules = {_hide_rule(sql) for sql in (_TIMELINE_EDGE_SQL, _HISTORY_EDGE_SQL, _DIFF_EDGE_SQL)}
    assert rules == {
        "AND ( CAST(:show_stitched_marker AS text) IS NOT NULL OR NOT ("
        " COALESCE(h.snapshot->'after'->>'source', h.snapshot->'before'->>'source', '')"
        " = 'auto' AND COALESCE( h.snapshot->'after'->>'discovered_by',"
        " h.snapshot->'before'->>'discovered_by', '' ) = 'stitcher' ) )"
    }
