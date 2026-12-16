# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for agent-native topology features:

1. Sensor node-binding (``graph_node_id`` & ``graph_node`` name/identity resolution,
   cross-tenant isolation, and mutual-exclusion validation).
2. ``meho_topology_refresh`` MCP tool (happy path + unknown target + read-scope).
3. ``build_operation_topology_advisory`` (param anchor resolution, target fallback,
   blast-radius summary, high-risk & unhealthy upstream surfacing).
4. ``graph.py`` ``group_label`` stamping for client-side compound target boxes.
"""

from __future__ import annotations

import importlib
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest
import structlog
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.checks.schemas import SensorCreate
from meho_backplane.checks.service import (
    SensorGraphNodeNotFoundError,
    resolve_sensor_graph_node_id,
)
from meho_backplane.connectors.schemas import EdgeHint, NodeHint, TopologyHints
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Sensor, Target, Tenant
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.mcp.tools.topology_refresh import _refresh_handler
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.topology.advisory import build_operation_topology_advisory
from meho_backplane.topology.observe import upsert_observed_topology
from meho_backplane.topology.query import TopologyNodeListEntry
from meho_backplane.topology.refresh import RefreshResult
from meho_backplane.topology.refresh_read_scope import RefreshReadScopeDeniedError
from meho_backplane.ui.routes.topology.graph import _build_elements


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://auth.example.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-api")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.test")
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


def test_sensor_create_rejects_both_graph_node_id_and_graph_node() -> None:
    with pytest.raises(ValueError, match="not both"):
        SensorCreate.model_validate(
            {
                "name": "s1",
                "connector_id": "vmware-rest-8.0",
                "op_id": "vmware.vm.list",
                "graph_node_id": str(uuid.uuid4()),
                "graph_node": "ds-nvme-01",
                "assertion": {
                    "select": {"path": "$.ok"},
                    "compare": {"type": "equals", "value": True},
                },
                "cadence_kind": "interval",
                "interval_seconds": 60,
            }
        )


@pytest.mark.asyncio
async def test_resolve_sensor_graph_node_and_advisory_end_to_end() -> None:
    now = datetime.now(UTC)
    tenant_id = uuid.uuid4()
    other_tenant_id = uuid.uuid4()
    vc_target_id = uuid.uuid4()

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add_all(
            [
                Tenant(id=tenant_id, slug="agent-native-t1", name="T1"),
                Tenant(id=other_tenant_id, slug="agent-native-t2", name="T2"),
            ]
        )
        session.add(
            Target(
                id=vc_target_id,
                tenant_id=tenant_id,
                name="vc-site-01",
                product="vmware",
                host="vc-x.example.com",
                port=443,
                secret_ref="vault:secret/data/vc-x",
                auth_model="shared_service_account",
                high_risk=True,
            )
        )
        await session.flush()

        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=vc_target_id,
            discovered_by="vmware",
            target_host="vc-x.example.com",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="vc-site-01"),
                    NodeHint(
                        kind="datastore",
                        name="ds-nvme-01",
                        properties={"used_pct": 94.0},
                    ),
                    NodeHint(
                        kind="vm",
                        name="payments-01",
                        properties={"guest_ips": ["192.0.2.50"]},
                    ),
                ),
                edges=(
                    EdgeHint(
                        from_kind="datastore",
                        from_name="ds-nvme-01",
                        to_kind="target",
                        to_name="vc-site-01",
                        kind="belongs-to",
                    ),
                    EdgeHint(
                        from_kind="vm",
                        from_name="payments-01",
                        to_kind="datastore",
                        to_name="ds-nvme-01",
                        kind="mounts",
                    ),
                ),
                discovered_at=now,
            ),
        )

        # 1. Resolve by friendly node name & by canonical IP
        ds_id = await resolve_sensor_graph_node_id(session, tenant_id, graph_node="ds-nvme-01")
        assert ds_id is not None
        vm_id = await resolve_sensor_graph_node_id(session, tenant_id, graph_node="192.0.2.50")
        assert vm_id is not None
        assert ds_id != vm_id

        # 2. Cross-tenant IDOR fails closed
        with pytest.raises(SensorGraphNodeNotFoundError):
            await resolve_sensor_graph_node_id(session, other_tenant_id, graph_node_id=ds_id)
        with pytest.raises(SensorGraphNodeNotFoundError):
            await resolve_sensor_graph_node_id(session, tenant_id, graph_node="no-such-node")

        # Pin a critical sensor onto ds-nvme-01
        session.add(
            Sensor(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name="ds-cap",
                connector_id="vmware-rest-8.0",
                op_id="vmware.datastore.get",
                target={"id": str(vc_target_id), "name": "vc-site-01"},
                graph_node_id=ds_id,
                params={},
                assertion={
                    "select": {"path": "$.used_pct"},
                    "compare": {"type": "lt", "value": 90},
                },
                status="active",
                cadence_kind="interval",
                interval_seconds=60,
                severity="critical",
                last_state="critical",
                last_value=94.0,
                created_by_sub="topology-test-operator",
            )
        )

    # 3. Operation blast-radius advisory picks datastore anchor from params when allowed
    advisory = await build_operation_topology_advisory(
        tenant_id,
        target_name="vc-site-01",
        params={"datastore": "ds-nvme-01"},
        allow_param_anchor=True,
    )
    assert advisory is not None
    assert advisory["anchor"]["name"] == "ds-nvme-01"
    assert advisory["anchor"]["target_name"] == "vc-site-01"
    assert advisory["dependent_count"] == 1
    assert advisory["dependents_by_kind"] == {"vm": 1}
    assert "Affects 1 downstream asset(s)" in advisory["summary"]
    assert advisory["topology_url"] == "/ui/topology?view=graph&from=ds-nvme-01&from_kind=datastore"

    # Approval-modal mode (default allow_param_anchor=False) ignores agent-supplied params
    # so an agent cannot steer the approver's blast-radius banner.
    modal_adv = await build_operation_topology_advisory(
        tenant_id,
        target_name="vc-site-01",
        params={"datastore": "ds-nvme-01"},
    )
    assert modal_adv is not None
    assert modal_adv["anchor"]["name"] == "vc-site-01"
    assert modal_adv["anchor"]["kind"] == "target"

    # Cross-target isolation: a same-named resource on another target must never be resolved
    vc2_target_id = uuid.uuid4()
    async with maker() as session, session.begin():
        session.add(
            Target(
                id=vc2_target_id,
                tenant_id=tenant_id,
                name="vc-site-02",
                product="vmware",
                host="vc-y.example.com",
                port=443,
                secret_ref="vault:secret/data/vc-site-02",
                auth_model="shared_service_account",
            )
        )
        await session.flush()
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=vc2_target_id,
            discovered_by="vmware",
            target_host="vc-y.example.com",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(NodeHint(kind="target", name="vc-site-02"),),
                edges=(),
                discovered_at=now,
            ),
        )
    cross_adv = await build_operation_topology_advisory(
        tenant_id,
        target_name="vc-site-02",
        params={"datastore": "ds-nvme-01"},
        allow_param_anchor=True,
    )
    assert cross_adv is not None
    # ds-nvme-01 only exists on vc-site-01, so vc-site-02 must fall back to vc-site-02 root
    assert cross_adv["anchor"]["name"] == "vc-site-02"
    assert cross_adv["dependent_count"] == 0

    # And falls back to target root when params carry no specific asset
    fallback_adv = await build_operation_topology_advisory(
        tenant_id,
        target_name="vc-site-01",
        params={},
        allow_param_anchor=True,
    )
    assert fallback_adv is not None
    assert fallback_adv["anchor"]["name"] == "vc-site-01"


@pytest.mark.asyncio
async def test_meho_topology_refresh_mcp_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE, all_tools_for, eager_import_mcp_modules

    eager_import_mcp_modules()
    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    op = _op(tenant_id).model_copy(update={"scopes": frozenset({MCP_ADMIN_SCOPE})})

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="mcp-refresh-t", name="MCP Refresh"))
        session.add(
            Target(
                id=target_id,
                tenant_id=tenant_id,
                name="vc-refresh-01",
                product="vmware",
                host="vc-refresh.local",
                port=443,
                secret_ref="vault:secret/data/vc-refresh",
                auth_model="shared_service_account",
            )
        )

    # Off by default: hidden from tools/list and refused on direct call
    assert "meho_topology_refresh" not in {t.name for t in all_tools_for(op)}
    with pytest.raises(McpPermissionDeniedError):
        await _refresh_handler(op, {"target": "vc-refresh-01"})

    # Turn switch on: visible and callable
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    assert "meho_topology_refresh" in {t.name for t in all_tools_for(op)}

    fake_res = RefreshResult(
        target_id=target_id,
        added_nodes=5,
        added_edges=7,
        updated_nodes=1,
        updated_edges=0,
        removed_nodes=0,
        removed_edges=0,
        duration_ms=123.4,
    )
    with (
        patch(
            "meho_backplane.mcp.tools.topology_refresh.refresh_target_topology",
            new=AsyncMock(return_value=fake_res),
        ),
        bound_target_view(WHOLE_TENANT),
    ):
        out = await _refresh_handler(op, {"target": "vc-refresh-01"})
    assert out["target"] == "vc-refresh-01"
    assert out["added_nodes"] == 5
    assert out["added_edges"] == 7

    with pytest.raises(McpInvalidParamsError), bound_target_view(WHOLE_TENANT):
        await _refresh_handler(op, {"target": "nonexistent-target"})

    with (
        patch(
            "meho_backplane.mcp.tools.topology_refresh.refresh_target_topology",
            new=AsyncMock(side_effect=RefreshReadScopeDeniedError("out of scope")),
        ),
        pytest.raises(McpPermissionDeniedError),
        bound_target_view(WHOLE_TENANT),
    ):
        await _refresh_handler(op, {"target": "vc-refresh-01"})


@pytest.mark.asyncio
async def test_meho_topology_refresh_audit_row_carries_the_mcp_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from meho_backplane.db.models import AuditLog

    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)
    target = Target(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="vc-session-01",
        product="vmware",
        host="vc-session.example.test",
        port=443,
        secret_ref="vault:secret/data/vc-session",
        auth_model="shared_service_account",
    )
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"sess-{tenant_id.hex[:8]}", name="Session"))
        session.add(target)

    class _Connector:
        topology_requires_estate_graph_switch = False

        async def discover_topology(self, _target: object) -> TopologyHints:
            return TopologyHints(
                nodes=(NodeHint(kind="vm", name="vm-session-01"),),
                edges=(),
                discovered_at=datetime.now(UTC),
            )

    mcp_session_id = uuid.uuid4()
    # The MCP server binds the session of the call like this.
    structlog.contextvars.bind_contextvars(mcp_session_id=str(mcp_session_id))
    try:
        with (
            patch("meho_backplane.topology.refresh.resolve_connector", return_value=_Connector),
            patch(
                "meho_backplane.topology.refresh.get_or_create_connector_instance",
                return_value=_Connector(),
            ),
            patch("meho_backplane.topology.refresh.ensure_refresh_in_read_scope", new=AsyncMock()),
            patch("meho_backplane.topology.refresh.forget_target_if_changed", new=AsyncMock()),
            bound_target_view(WHOLE_TENANT),
        ):
            out = await _refresh_handler(op, {"target": "vc-session-01"})
    finally:
        structlog.contextvars.unbind_contextvars("mcp_session_id")
    assert out["added_nodes"] == 1

    async with get_sessionmaker()() as session:
        (row,) = (
            await session.execute(select(AuditLog).where(AuditLog.tenant_id == tenant_id))
        ).scalars()
    assert row.path == "topology.refresh"
    assert row.agent_session_id == mcp_session_id


def test_build_elements_stamps_group_label_from_target_nodes() -> None:
    tid = uuid.uuid4()
    t_node = TopologyNodeListEntry(
        id=uuid.uuid4(),
        kind="target",
        name="vc-outer",
        source="auto",
        target_id=tid,
        discovered_by="vmware",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        children_count=1,
    )
    vm_node = TopologyNodeListEntry(
        id=uuid.uuid4(),
        kind="vm",
        name="nested-esxi-01",
        source="auto",
        target_id=tid,
        discovered_by="vmware",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        children_count=0,
    )
    els = _build_elements([t_node, vm_node], [])
    assert all(e["data"]["group_label"] == "vc-outer" for e in els)  # type: ignore[index]


def test_review_regressions_identity_and_sensor_unbind() -> None:
    from meho_backplane.checks.sensor_edit import SensorUpdate
    from meho_backplane.topology.identity import normalize_identity

    # Unroutable IP literals must never fall through into fqdn
    for bad_ip in ("127.0.0.1", "0.0.0.0", "169.254.169.254", "224.0.0.1", "::1"):
        assert normalize_identity("fqdn", bad_ip) is None
        assert normalize_identity("hostname", bad_ip) is None
    # Generic SMBIOS placeholder serials must be filtered
    assert normalize_identity("serial", "To Be Filled By O.E.M.") is None
    assert normalize_identity("serial", "Default string") is None
    assert normalize_identity("serial", "ABC123XYZ") == ("serial", "abc123xyz")

    # Go CLI sends explicit nulls for unset nullable fields on pause/resume/edit.
    # Those nulls must NEVER count as field changes or silently clear graph_node_id.
    pause_patch = SensorUpdate.model_validate(
        {
            "status": "paused",
            "graph_node": None,
            "graph_node_id": None,
            "clear_graph_node": None,
        }
    )
    assert pause_patch.status == "paused"
    assert pause_patch.clear_graph_node is None

    rename_patch = SensorUpdate.model_validate(
        {
            "name": "renamed-sensor",
            "graph_node": None,
            "graph_node_id": None,
            "clear_graph_node": False,
        }
    )
    assert rename_patch.name == "renamed-sensor"

    # Explicit clear_graph_node=True unbinds and cannot be combined with status or node pin
    unbind = SensorUpdate.model_validate({"clear_graph_node": True})
    assert unbind.clear_graph_node is True
    with pytest.raises(ValueError, match="status cannot be changed together"):
        SensorUpdate.model_validate({"status": "paused", "clear_graph_node": True})
    with pytest.raises(ValueError, match="clear_graph_node"):
        SensorUpdate.model_validate({"clear_graph_node": True, "graph_node": "ds-nvme-01"})


@pytest.mark.asyncio
async def test_private_ip_alone_never_stitches_across_targets() -> None:
    """Two unrelated machines sharing only a private RFC1918 IP must not be auto-stitched."""
    now = datetime.now(UTC)
    tenant_id = uuid.uuid4()
    t1_id = uuid.uuid4()
    t2_id = uuid.uuid4()

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="priv-ip-t", name="Priv IP"))
        session.add_all(
            [
                Target(
                    id=t1_id,
                    tenant_id=tenant_id,
                    name="vc-site-a",
                    product="vmware",
                    host="vc-a.local",
                    port=443,
                    secret_ref="vault:secret/data/vc-a",
                    auth_model="shared_service_account",
                ),
                Target(
                    id=t2_id,
                    tenant_id=tenant_id,
                    name="vc-site-b",
                    product="vmware",
                    host="vc-b.local",
                    port=443,
                    secret_ref="vault:secret/data/vc-b",
                    auth_model="shared_service_account",
                ),
            ]
        )
        await session.flush()

        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=t1_id,
            discovered_by="vmware",
            target_host="vc-a.local",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(NodeHint(kind="vm", name="vm-a", properties={"guest_ips": ["192.0.2.5"]}),),
                edges=(),
                discovered_at=now,
            ),
        )
        res = await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=t2_id,
            discovered_by="vmware",
            target_host="vc-b.local",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(
                        kind="host",
                        name="host-b",
                        properties={"management_ip": "192.0.2.5"},
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )
        assert res.stitched_edges == 0


@pytest.mark.asyncio
async def test_observe_scrubs_secret_properties_before_persisting() -> None:
    """Defense in depth: secret-shaped properties must be hidden before hitting graph_node."""
    from sqlalchemy import select

    from meho_backplane.db.models import GraphNode

    now = datetime.now(UTC)
    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    secret_val = "test-api-secret-value-0001"

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="secret-scrub-t", name="Secret Scrub"))
        session.add(
            Target(
                id=target_id,
                tenant_id=tenant_id,
                name="vc-scrub-01",
                product="vmware",
                host="vc-scrub.local",
                port=443,
                secret_ref="vault:secret/data/vc-scrub",
                auth_model="shared_service_account",
            )
        )
        await session.flush()

        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=target_id,
            discovered_by="vmware",
            target_host="vc-scrub.local",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(
                        kind="vm",
                        name="app-01",
                        properties={
                            "api_token": secret_val,
                            "power_state": "POWERED_ON",
                        },
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )

    async with maker() as session:
        node = (
            await session.execute(
                select(GraphNode).where(
                    GraphNode.tenant_id == tenant_id,
                    GraphNode.name == "app-01",
                )
            )
        ).scalar_one()
        assert secret_val not in str(node.properties)
        assert node.properties["power_state"] == "POWERED_ON"


@pytest.mark.asyncio
async def test_query_topology_estate_graph_switch_and_bounded_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Estate-graph facets stay hidden when switch is off and spill to a handle when large."""
    from meho_backplane.mcp.registry import eager_import_mcp_modules, get_tool, tool_for_settings
    from meho_backplane.mcp.tools.topology import _query_topology_handler

    eager_import_mcp_modules()
    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    op = _op(tenant_id)

    qt_entry = get_tool("query_topology")
    sc_entry = get_tool("meho_sensor_create")
    assert qt_entry is not None and sc_entry is not None

    # Switch OFF by default: no estate-graph facets or sensor graph_node inputs
    qt_off = tool_for_settings(qt_entry[0], op)
    assert "search" not in qt_off.inputSchema["properties"]["kind"]["enum"]
    assert "q" not in qt_off.inputSchema["properties"]
    sc_off = tool_for_settings(sc_entry[0], op)
    assert "graph_node" not in sc_off.inputSchema["properties"]
    assert "graph_node_id" not in sc_off.inputSchema["properties"]
    with pytest.raises(McpInvalidParamsError):
        await _query_topology_handler(op, {"kind": "search"})

    # Switch ON: facets exposed and large search spills behind a stored result handle
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    qt_on = tool_for_settings(qt_entry[0], op)
    assert {"search", "inspect", "impact"} <= set(qt_on.inputSchema["properties"]["kind"]["enum"])
    sc_on = tool_for_settings(sc_entry[0], op)
    assert "graph_node" in sc_on.inputSchema["properties"]
    assert "graph_node_id" in sc_on.inputSchema["properties"]

    now = datetime.now(UTC)
    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="bounded-topo-t", name="Bounded Topo"))
        session.add(
            Target(
                id=target_id,
                tenant_id=tenant_id,
                name="vc-big-01",
                product="vmware",
                host="vc-big.local",
                port=443,
                secret_ref="vault:secret/data/vc-big",
                auth_model="shared_service_account",
            )
        )
        await session.flush()
        big_nodes = tuple(
            NodeHint(
                kind="vm",
                name=f"worker-vm-{idx:03d}",
                properties={"cluster": "prod-cluster", "notes": "x" * 120},
            )
            for idx in range(75)
        )
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=target_id,
            discovered_by="vmware",
            target_host="vc-big.local",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(nodes=big_nodes, edges=(), discovered_at=now),
        )

    search_out = await _query_topology_handler(op, {"kind": "search", "limit": 100})
    assert search_out["kind"] == "search"
    assert "handle" in search_out
    assert "nodes" not in search_out
    assert "completeness" in search_out
    assert "data_notice" in search_out

    inspect_out = await _query_topology_handler(op, {"kind": "inspect", "target": "worker-vm-001"})
    assert inspect_out["kind"] == "inspect"
    assert inspect_out["node"]["name"] == "worker-vm-001"
    assert "completeness" in inspect_out

    impact_out = await _query_topology_handler(op, {"kind": "impact", "target": "worker-vm-001"})
    assert impact_out["kind"] == "impact"
    assert impact_out["root"]["name"] == "worker-vm-001"
    assert "completeness" in impact_out


@pytest.mark.asyncio
async def test_public_nat_ip_alone_never_stitches_across_targets() -> None:
    """Two hosts sharing only a public NAT IP (e.g. external_ip) must never auto-stitch."""
    now = datetime.now(UTC)
    tenant_id = uuid.uuid4()
    t1_id = uuid.uuid4()
    t2_id = uuid.uuid4()

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="pub-nat-ip-t", name="Public NAT IP"))
        session.add_all(
            [
                Target(
                    id=t1_id,
                    tenant_id=tenant_id,
                    name="vc-site-nat-a",
                    product="vmware",
                    host="vc-nat-a.example.test",
                    port=443,
                    secret_ref="vault:secret/data/vc-nat-a",
                    auth_model="shared_service_account",
                ),
                Target(
                    id=t2_id,
                    tenant_id=tenant_id,
                    name="edr-site-nat-b",
                    product="falcon",
                    host="edr-nat-b.example.test",
                    port=443,
                    secret_ref="vault:secret/data/edr-nat-b",
                    auth_model="shared_service_account",
                ),
            ]
        )
        await session.flush()

        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=t1_id,
            discovered_by="vmware",
            target_host="vc-nat-a.example.test",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(
                        kind="vm",
                        name="vm-nat-a",
                        properties={"external_ip": "203.0.113.34"},
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )
        res = await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=t2_id,
            discovered_by="falcon",
            target_host="edr-nat-b.example.test",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(
                        kind="security-agent",
                        name="agent-nat-b",
                        properties={"external_ip": "203.0.113.34"},
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )
        assert res.stitched_edges == 0


@pytest.mark.asyncio
async def test_refresh_switch_off_skips_stitching_and_gated_populators(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With TOPOLOGY_ESTATE_GRAPH=false, refresh neither stitches nor runs gated populators."""
    from sqlalchemy import select

    from meho_backplane.connectors.keycloak.connector import KeycloakConnector
    from meho_backplane.connectors.proxmox.connector import ProxmoxConnector
    from meho_backplane.db.models import GraphEdge, GraphNodeIdentity
    from meho_backplane.topology.refresh import _has_populator, refresh_target_topology

    # Switch OFF: Keycloak & Proxmox report no populator
    assert _has_populator(KeycloakConnector) is False
    assert _has_populator(ProxmoxConnector) is False

    tenant_id = uuid.uuid4()
    t1_id = uuid.uuid4()
    t2_id = uuid.uuid4()
    op = _op(tenant_id)
    now = datetime.now(UTC)

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="refresh-gate-t", name="Refresh Gate"))
        t1 = Target(
            id=t1_id,
            tenant_id=tenant_id,
            name="vc-refresh-a",
            product="vmware",
            host="vc-ra.example.test",
            port=443,
            secret_ref="vault:secret/data/vc-ra",
            auth_model="shared_service_account",
        )
        t2 = Target(
            id=t2_id,
            tenant_id=tenant_id,
            name="vc-refresh-b",
            product="vmware",
            host="vc-rb.example.test",
            port=443,
            secret_ref="vault:secret/data/vc-rb",
            auth_model="shared_service_account",
        )
        session.add_all([t1, t2])
        await session.flush()
        # Seed a peer node on t1 with a matching BIOS UUID
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=t1_id,
            discovered_by="vmware",
            target_host="vc-ra.example.test",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(
                        kind="vm",
                        name="nested-vm-01",
                        properties={"bios_uuid": "422eaaaa-1111-2222-3333-444455556666"},
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )

    fake_hints = TopologyHints(
        nodes=(
            NodeHint(
                kind="host",
                name="nested-host-01",
                properties={"hardware_uuid": "422eaaaa-1111-2222-3333-444455556666"},
            ),
        ),
        edges=(),
        discovered_at=now,
    )

    class _DummyConnector:
        topology_requires_estate_graph_switch = False

        async def discover_topology(self, target: object) -> TopologyHints:
            return fake_hints

    with (
        patch("meho_backplane.topology.refresh.resolve_connector", return_value=_DummyConnector),
        patch(
            "meho_backplane.topology.refresh.get_or_create_connector_instance",
            return_value=_DummyConnector(),
        ),
        patch("meho_backplane.topology.refresh.ensure_refresh_in_read_scope", new=AsyncMock()),
        patch("meho_backplane.topology.refresh.forget_target_if_changed", new=AsyncMock()),
    ):
        # Switch OFF: refresh writes node, does NOT write identities or stitch edges
        res_off = await refresh_target_topology(t2, op)
        assert res_off.added_nodes == 1
        assert res_off.added_edges == 0

        async with maker() as session:
            stitched_off = (
                (
                    await session.execute(
                        select(GraphEdge).where(
                            GraphEdge.tenant_id == tenant_id,
                            GraphEdge.discovered_by == "stitcher",
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert stitched_off == []

        # Switch ON: populators activate and refresh syncs identities + stitches!
        monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
        get_settings.cache_clear()
        assert _has_populator(KeycloakConnector) is True
        assert _has_populator(ProxmoxConnector) is True

        res_on = await refresh_target_topology(t2, op)
        assert res_on.added_edges == 1

        async with maker() as session:
            idents = (
                (
                    await session.execute(
                        select(GraphNodeIdentity).where(GraphNodeIdentity.tenant_id == tenant_id)
                    )
                )
                .scalars()
                .all()
            )
            assert len(idents) >= 2


@pytest.mark.asyncio
async def test_dispatcher_passive_harvest_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    """Passive harvest skips when switch is off, secret is revealed, or op is credential."""
    from types import SimpleNamespace

    import meho_backplane.connectors.kubernetes.op_classes  # noqa: F401
    from meho_backplane.connectors.schemas import OperationResult
    from meho_backplane.op_classes import CREDENTIAL_OP_CLASSES
    from meho_backplane.operations.dispatcher import _maybe_harvest_topology_read

    op = _op(uuid.uuid4())
    target = SimpleNamespace(id=uuid.uuid4(), name="vc-01", product="vmware")
    safe_desc = SimpleNamespace(
        op_id="vmware.vm.list", safety_level="safe", effect="read", op_class="read"
    )
    cred_desc = SimpleNamespace(
        op_id="vault.kv.read",
        safety_level="safe",
        effect="read",
        op_class=next(iter(CREDENTIAL_OP_CLASSES)),
    )
    k8s_secret_compare_desc = SimpleNamespace(
        op_id="k8s.secret.compare_to_ref",
        safety_level="safe",
        effect="read",
        op_class=None,
    )
    ok_res = OperationResult(
        status="ok",
        op_id="vmware.vm.list",
        result={"vms": []},
        duration_ms=1.0,
    )
    audit_id = uuid.uuid4()

    mock_harvest = AsyncMock()
    with patch("meho_backplane.topology.observe.harvest_read_operation", new=mock_harvest):
        # 1. Switch OFF -> never harvests
        await _maybe_harvest_topology_read(
            op_result=ok_res,
            secret_view="hidden",
            target=target,
            descriptor=safe_desc,  # type: ignore[arg-type]
            operator=op,
            op_id="vmware.vm.list",
            payload={"vms": []},
            audit_id=audit_id,
        )
        assert mock_harvest.await_count == 0

        # 2. Switch ON + secret_view="revealed" -> NEVER harvests revealed secrets
        monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
        get_settings.cache_clear()
        await _maybe_harvest_topology_read(
            op_result=ok_res,
            secret_view="revealed",
            target=target,
            descriptor=safe_desc,  # type: ignore[arg-type]
            operator=op,
            op_id="vmware.vm.list",
            payload={"secret": "plaintext"},
            audit_id=audit_id,
        )
        assert mock_harvest.await_count == 0

        # 3. Switch ON + credential op_class -> NEVER harvests
        await _maybe_harvest_topology_read(
            op_result=ok_res,
            secret_view="hidden",
            target=target,
            descriptor=cred_desc,  # type: ignore[arg-type]
            operator=op,
            op_id="vault.kv.read",
            payload={},
            audit_id=audit_id,
        )
        assert mock_harvest.await_count == 0

        # 3b. Switch ON + op-ID-declared credential read with op_class=None -> NEVER harvests
        await _maybe_harvest_topology_read(
            op_result=ok_res,
            secret_view="hidden",
            target=target,
            descriptor=k8s_secret_compare_desc,  # type: ignore[arg-type]
            operator=op,
            op_id="k8s.secret.compare_to_ref",
            payload={"match": True},
            audit_id=audit_id,
        )
        assert mock_harvest.await_count == 0

        # 4. Switch ON + secret_view="hidden" + safe non-credential read -> harvests!
        await _maybe_harvest_topology_read(
            op_result=ok_res,
            secret_view="hidden",
            target=target,
            descriptor=safe_desc,  # type: ignore[arg-type]
            operator=op,
            op_id="vmware.vm.list",
            payload={"vms": []},
            audit_id=audit_id,
        )
        assert mock_harvest.await_count == 1


@pytest.mark.asyncio
async def test_preview_operation_topology_impact_respects_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """preview_operation includes topology_impact only when TOPOLOGY_ESTATE_GRAPH=true."""
    import meho_backplane.connectors.vault  # noqa: F401
    from meho_backplane.operations._target_connector_limit import connector_limit
    from meho_backplane.operations.meta_tools import preview_operation

    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    op = _op(tenant_id)
    now = datetime.now(UTC)

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="preview-topo-t", name="Preview Topo"))
        session.add(
            Target(
                id=target_id,
                tenant_id=tenant_id,
                name="vault-prev-01",
                product="vault",
                version="1.18.0",
                host="vault-prev.example.test",
                port=8200,
                secret_ref="vault:secret/data/vault-prev",
                auth_model="shared_service_account",
            )
        )
        await session.flush()
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=target_id,
            discovered_by="vault",
            target_host="vault-prev.example.test",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="vault-prev-01"),
                    NodeHint(kind="datastore", name="ds-prev-01"),
                    NodeHint(kind="vm", name="vm-prev-01"),
                ),
                edges=(
                    EdgeHint(
                        from_kind="datastore",
                        from_name="ds-prev-01",
                        to_kind="target",
                        to_name="vault-prev-01",
                        kind="belongs-to",
                    ),
                    EdgeHint(
                        from_kind="vm",
                        from_name="vm-prev-01",
                        to_kind="datastore",
                        to_name="ds-prev-01",
                        kind="mounts",
                    ),
                ),
                discovered_at=now,
            ),
        )

    args = {
        "connector_id": "vault-1.x",
        "op_id": "vault.sys.mounts.delete",
        "params": {"datastore": "ds-prev-01"},
        "target": "vault-prev-01",
    }
    with patch(
        "meho_backplane.operations.meta_tools.preview_dispatch",
        new=AsyncMock(
            side_effect=lambda **_kw: {
                "status": "ok",
                "method": "DELETE",
                "resolved_path": "/v1/sys/mounts/ds-prev-01",
                "policy_verdict": "auto-execute",
            }
        ),
    ):
        # Switch OFF: no topology_impact key emitted
        prev_off = await preview_operation(op, args)
        assert "topology_impact" not in prev_off

        # Switch ON: target-scoped topology_impact included
        monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
        get_settings.cache_clear()
        prev_on = await preview_operation(op, args)
        assert "topology_impact" in prev_on
        assert prev_on["topology_impact"]["anchor"]["name"] == "ds-prev-01"
        assert prev_on["topology_impact"]["dependent_count"] == 1

        # A call the policy refuses gets no dependent names and no health.
        with patch(
            "meho_backplane.operations.meta_tools.preview_dispatch",
            new=AsyncMock(return_value={"status": "ok", "policy_verdict": "deny"}),
        ):
            prev_denied = await preview_operation(op, args)
        assert prev_denied["policy_verdict"] == "deny"
        assert "topology_impact" not in prev_denied

        # Hosted agent connector-list limit + AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST=true
        # must omit topology_impact completely so restricted assets never leak.
        monkeypatch.setenv("AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST", "true")
        get_settings.cache_clear()
        with connector_limit(frozenset({"vault-1.x"})):
            prev_limited = await preview_operation(op, args)
        assert prev_limited["status"] == "ok"
        assert "topology_impact" not in prev_limited


@pytest.mark.parametrize(
    ("scope_pattern", "shown"), [("other-system", False), ("vault-scope-*", True)]
)
@pytest.mark.asyncio
async def test_preview_topology_note_needs_the_read_scope_whatever_the_verdict(
    monkeypatch: pytest.MonkeyPatch, scope_pattern: str, shown: bool
) -> None:
    """A service login gets the note only for a target its read scope covers."""
    from meho_backplane.auth.operator import PrincipalKind
    from meho_backplane.db.models import ServicePrincipalReadScope
    from meho_backplane.operations.meta_tools import preview_operation

    importlib.import_module("meho_backplane.connectors.vault")
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    op = _op(tenant_id).model_copy(
        update={"sub": "svc-scoped", "principal_kind": PrincipalKind.SERVICE}
    )
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"scope-{tenant_id.hex[:8]}", name="Scope"))
        session.add(
            Target(
                id=target_id,
                tenant_id=tenant_id,
                name="vault-scope-01",
                product="vault",
                version="1.18.0",
                host="vault-scope.example.test",
                port=8200,
                secret_ref="vault:secret/data/vault-scope",
                auth_model="shared_service_account",
            )
        )
        session.add(
            ServicePrincipalReadScope(
                tenant_id=tenant_id,
                principal_sub="svc-scoped",
                entries=[{"target_name_pattern": scope_pattern}],
                set_by_sub="person-admin",
                set_at=datetime.now(UTC),
            )
        )
        await session.flush()
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=target_id,
            discovered_by="vault",
            target_host="vault-scope.example.test",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="vault-scope-01"),
                    NodeHint(kind="vm", name="vm-scope-01"),
                ),
                edges=(
                    EdgeHint(
                        from_kind="vm",
                        from_name="vm-scope-01",
                        to_kind="target",
                        to_name="vault-scope-01",
                        kind="belongs-to",
                    ),
                ),
                discovered_at=datetime.now(UTC),
            ),
        )

    # A write preview that waits for approval: the gate does not check the read scope.
    with patch(
        "meho_backplane.operations.meta_tools.preview_dispatch",
        new=AsyncMock(return_value={"status": "ok", "policy_verdict": "needs-approval"}),
    ):
        preview = await preview_operation(
            op,
            {
                "connector_id": "vault-1.x",
                "op_id": "vault.sys.mounts.delete",
                "params": {},
                "target": "vault-scope-01",
            },
        )
    assert preview["policy_verdict"] == "needs-approval"
    assert ("topology_impact" in preview) is shown


@pytest.mark.asyncio
async def test_mcp_handle_tools_call_rejects_switched_off_topology_refresh() -> None:
    """Calling meho_topology_refresh via handle_tools_call with switch off raises unknown tool."""
    from meho_backplane.mcp.handlers import handle_tools_call
    from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE, eager_import_mcp_modules

    eager_import_mcp_modules()
    admin_op = _op(uuid.uuid4()).model_copy(update={"scopes": frozenset({MCP_ADMIN_SCOPE})})
    with pytest.raises(McpInvalidParamsError, match="unknown tool"):
        await handle_tools_call(
            admin_op,
            {"name": "meho_topology_refresh", "arguments": {"target": "vc-01"}},
        )


def test_rest_sensor_graph_node_422_and_edit_bind_preserve_clear(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REST POST/PATCH /api/v1/sensors: 422 on unknown node, bind, preserve on null, clear.

    The answers show ``graph_node_id`` with ``TOPOLOGY_ESTATE_GRAPH`` on and
    leave it out with the switch off.
    """
    import asyncio

    import respx
    from fastapi.testclient import TestClient

    from meho_backplane.main import app
    from tests._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
    from tests.test_checks_edit import _TENANT_A, _TENANT_B, _headers, _seed_sensor, _setup

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("SCHEDULER_ENABLED", "false")
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()

    asyncio.run(_setup())
    sensor_id = asyncio.run(_seed_sensor(tenant_id=_TENANT_A, name="topo-bind-sensor"))

    # Seed one topology node in _TENANT_A and one in _TENANT_B
    node_a_id: uuid.UUID
    node_b_id: uuid.UUID

    async def _seed_nodes() -> tuple[uuid.UUID, uuid.UUID]:
        now = datetime.now(UTC)
        maker = get_sessionmaker()
        async with maker() as session, session.begin():
            from meho_backplane.db.models import GraphNode

            na = GraphNode(
                id=uuid.uuid4(),
                tenant_id=_TENANT_A,
                kind="datastore",
                name="ds-rest-a",
                source="auto",
                properties={},
                discovered_by="vmware",
                first_seen=now,
                last_seen=now,
            )
            nb = GraphNode(
                id=uuid.uuid4(),
                tenant_id=_TENANT_B,
                kind="datastore",
                name="ds-rest-b",
                source="auto",
                properties={},
                discovered_by="vmware",
                first_seen=now,
                last_seen=now,
            )
            session.add_all([na, nb])
            return na.id, nb.id

    node_a_id, node_b_id = asyncio.run(_seed_nodes())
    key = make_rsa_keypair("kid-sensor-topo")
    with respx.mock as r, TestClient(app) as client:
        mock_discovery_and_jwks(r, public_jwks(key))
        hdrs = _headers(key, tenant_id=_TENANT_A)

        # 0. Unknown graph_node on POST -> HTTP 422 with sensor_graph_node_not_found
        r_post_unknown = client.post(
            "/api/v1/sensors",
            json={
                "name": "post-bad-node-sensor",
                "connector_id": "vmware-rest-9.0",
                "op_id": "vmware.vm.list",
                "graph_node": "nonexistent-datastore",
                "assertion": {
                    "select": {"path": "$.count"},
                    "compare": {"type": "threshold", "op": "lt", "critical": 10},
                },
                "cadence_kind": "interval",
                "interval_seconds": 60,
            },
            headers=hdrs,
        )
        assert r_post_unknown.status_code == 422
        assert r_post_unknown.json()["detail"][0]["type"] == "sensor_graph_node_not_found"

        # 1. Unknown graph_node on PATCH -> HTTP 422
        r_unknown = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={"graph_node": "nonexistent-datastore"},
            headers=hdrs,
        )
        assert r_unknown.status_code == 422
        assert r_unknown.json()["detail"][0]["type"] == "sensor_graph_node_not_found"

        # 2. Cross-tenant graph_node_id on PATCH -> HTTP 422
        r_cross = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={"graph_node_id": str(node_b_id)},
            headers=hdrs,
        )
        assert r_cross.status_code == 422
        assert r_cross.json()["detail"][0]["type"] == "sensor_graph_node_not_found"

        # 3. Bind valid graph_node by name -> HTTP 200 and persisted
        r_bind = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={"graph_node": "ds-rest-a"},
            headers=hdrs,
        )
        assert r_bind.status_code == 200
        assert r_bind.json()["graph_node_id"] == str(node_a_id)

        # 3b. Blank/whitespace graph_node on PATCH -> HTTP 422 and preserves existing binding
        r_blank = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={"graph_node": "   "},
            headers=hdrs,
        )
        assert r_blank.status_code == 422
        assert r_blank.json()["detail"][0]["type"] == "sensor_graph_node_not_found"
        r_list_after_blank = client.get("/api/v1/sensors", headers=hdrs)
        assert r_list_after_blank.status_code == 200
        matched_sensor = next(
            s for s in r_list_after_blank.json()["items"] if s["id"] == str(sensor_id)
        )
        assert matched_sensor["graph_node_id"] == str(node_a_id)

        # 4. Go CLI pause payload (explicit nulls) -> HTTP 200 and preserves graph_node_id
        r_pause = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={
                "status": "paused",
                "graph_node": None,
                "graph_node_id": None,
                "clear_graph_node": None,
            },
            headers=hdrs,
        )
        assert r_pause.status_code == 200
        assert r_pause.json()["status"] == "paused"
        assert r_pause.json()["graph_node_id"] == str(node_a_id)

        # 4b. Go CLI resume payload (explicit nulls) -> HTTP 200 and preserves graph_node_id
        r_resume = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={
                "status": "active",
                "graph_node": None,
                "graph_node_id": None,
                "clear_graph_node": None,
            },
            headers=hdrs,
        )
        assert r_resume.status_code == 200
        assert r_resume.json()["status"] == "active"
        assert r_resume.json()["graph_node_id"] == str(node_a_id)

        # 5. Name-only edit with explicit nulls -> HTTP 200 and preserves graph_node_id
        r_rename = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={
                "name": "topo-bind-sensor-renamed",
                "graph_node": None,
                "graph_node_id": None,
                "clear_graph_node": False,
            },
            headers=hdrs,
        )
        assert r_rename.status_code == 200
        assert r_rename.json()["name"] == "topo-bind-sensor-renamed"
        assert r_rename.json()["graph_node_id"] == str(node_a_id)

        # 6. Explicit clear_graph_node: true -> HTTP 200 and unbinds graph_node_id
        r_clear = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={"clear_graph_node": True},
            headers=hdrs,
        )
        assert r_clear.status_code == 200
        assert r_clear.json()["graph_node_id"] is None

        # 7. Switch off: the released answer, with no graph_node_id key
        r_rebind = client.patch(
            f"/api/v1/sensors/{sensor_id}",
            json={"graph_node": "ds-rest-a"},
            headers=hdrs,
        )
        assert r_rebind.status_code == 200
        monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "false")
        get_settings.cache_clear()
        r_list_off = client.get("/api/v1/sensors", headers=hdrs)
        assert r_list_off.status_code == 200
        assert r_list_off.json()["items"]
        assert all("graph_node_id" not in item for item in r_list_off.json()["items"])


@pytest.mark.asyncio
async def test_mcp_sensor_list_omits_graph_node_id_when_switch_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """meho_sensor_list omits graph_node_id when switch is off and includes it when on."""
    from meho_backplane.db.models import GraphNode
    from meho_backplane.mcp.tools.sensors import _list_handler

    now = datetime.now(UTC)
    tenant_id = uuid.uuid4()
    node_id = uuid.uuid4()
    op = _op(tenant_id)

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="mcp-sensor-switch-t", name="MCP Sensor Switch"))
        session.add(
            GraphNode(
                id=node_id,
                tenant_id=tenant_id,
                kind="datastore",
                name="ds-mcp-01",
                source="auto",
                properties={},
                discovered_by="vmware",
                first_seen=now,
                last_seen=now,
            )
        )
        await session.flush()
        session.add(
            Sensor(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name="mcp-ds-check",
                connector_id="vmware-rest-8.0",
                op_id="vmware.datastore.get",
                target=None,
                graph_node_id=node_id,
                params={},
                assertion={
                    "select": {"path": "$.used_pct"},
                    "compare": {"type": "lt", "value": 90},
                },
                status="active",
                cadence_kind="interval",
                interval_seconds=60,
                severity="critical",
                created_by_sub="topology-test-operator",
            )
        )

    # Switch OFF (default): graph_node_id omitted from MCP sensor rows
    off_out = await _list_handler(op, {})
    assert len(off_out["sensors"]) == 1
    assert "graph_node_id" not in off_out["sensors"][0]

    # Switch ON: graph_node_id included
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    on_out = await _list_handler(op, {})
    assert len(on_out["sensors"]) == 1
    assert on_out["sensors"][0]["graph_node_id"] == str(node_id)


@pytest.mark.asyncio
async def test_query_topology_inspect_sensor_rows_inline_for_admin_and_never_stored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sensor rows: at most 50 inline for mcp:admin, never in a stored result.

    An admin ``inspect`` of a node with 60 sensors and 60 neighbors returns
    50 sensor rows and the count 60; the neighbors go behind a handle. A
    working session of the same user reads that handle and gets no sensor
    row. A working session's ``inspect`` gets counts and states only.
    """
    from meho_backplane.connectors import result_handle_store as store_mod
    from meho_backplane.db.models import GraphEdge, GraphNode
    from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
    from meho_backplane.mcp.tools.topology import _query_topology_handler
    from meho_backplane.operations import jsonflux_reducer as reducer_mod
    from meho_backplane.operations import result_query as rq
    from tests._result_store_helpers import MemoryResultStore

    memory_store = MemoryResultStore()
    monkeypatch.setattr(store_mod, "get_result_handle_store", lambda: memory_store)
    monkeypatch.setattr(reducer_mod, "get_result_handle_store", lambda: memory_store)
    monkeypatch.setattr(rq, "get_result_handle_store", lambda: memory_store)
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()

    now = datetime.now(UTC)
    tenant_id = uuid.uuid4()
    small_node_id = uuid.uuid4()
    big_node_id = uuid.uuid4()
    working_op = _op(tenant_id).model_copy(update={"scopes": frozenset()})
    admin_op = _op(tenant_id).model_copy(update={"scopes": frozenset({MCP_ADMIN_SCOPE})})

    def _sensor(name: str, node_id: uuid.UUID, last_state: str) -> Sensor:
        return Sensor(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            name=name,
            connector_id="vmware-rest-8.0",
            op_id="vmware.vm.get",
            target=None,
            graph_node_id=node_id,
            params={},
            assertion={
                "select": {"path": "$.ok"},
                "compare": {"type": "equals", "value": True},
            },
            status="active",
            cadence_kind="interval",
            interval_seconds=60,
            severity="critical",
            last_state=last_state,
            created_by_sub="topology-test-operator",
        )

    def _node(node_id: uuid.UUID, name: str) -> GraphNode:
        return GraphNode(
            id=node_id,
            tenant_id=tenant_id,
            kind="vm",
            name=name,
            source="auto",
            properties={},
            discovered_by="vmware",
            first_seen=now,
            last_seen=now,
        )

    neighbor_ids = [uuid.uuid4() for _ in range(60)]
    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="inspect-scope-t", name="Inspect Scope"))
        session.add_all(
            [
                _node(small_node_id, "small-sensor-vm"),
                _node(big_node_id, "busy-60-sensor-vm"),
                *(_node(nid, f"neighbor-vm-{idx:03d}") for idx, nid in enumerate(neighbor_ids)),
            ]
        )
        await session.flush()
        session.add(_sensor("small-check-00", small_node_id, "critical"))
        session.add_all(_sensor(f"bulk-check-{idx:03d}", big_node_id, "ok") for idx in range(60))
        session.add_all(
            GraphEdge(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                from_node_id=nid,
                to_node_id=big_node_id,
                kind="runs-on",
                source="auto",
                properties={},
                discovered_by="vmware",
                first_seen=now,
                last_seen=now,
            )
            for nid in neighbor_ids
        )

    # Working session: counts and states only.
    small_working = await _query_topology_handler(
        working_op, {"kind": "inspect", "target": "small-sensor-vm"}
    )
    assert small_working["health"]["sensor_count"] == 1
    assert small_working["health"]["state"] == "critical"
    assert "sensors" not in small_working["health"]

    # Admin session: the sensor rows inline.
    small_admin = await _query_topology_handler(
        admin_op, {"kind": "inspect", "target": "small-sensor-vm"}
    )
    assert [row["name"] for row in small_admin["health"]["sensors"]] == ["small-check-00"]
    assert small_admin["health"]["sensors_truncated"] is False

    big_working = await _query_topology_handler(
        working_op, {"kind": "inspect", "target": "busy-60-sensor-vm"}
    )
    assert big_working["health"]["sensor_count"] == 60
    assert "sensors" not in big_working["health"]

    big_admin = await _query_topology_handler(
        admin_op, {"kind": "inspect", "target": "busy-60-sensor-vm"}
    )
    assert big_admin["health"]["sensor_count"] == 60
    assert len(big_admin["health"]["sensors"]) == 50
    assert big_admin["health"]["sensors_truncated"] is True
    assert "handle" in big_admin
    assert big_admin["completeness"]["found"] == 60

    # The same user in a working session reads every stored row: no sensor row.
    handle_id = uuid.UUID(big_admin["handle"]["handle_id"])
    queried = await rq.run_result_query(working_op, handle_id, rq.ResultQuerySpec(limit=500))
    assert len(queried["rows"]) == 60
    assert {row.get("section") for row in queried["rows"]} == {"neighbor"}
    assert not any("op_id" in row or "last_value" in row for row in queried["rows"])


async def _real_dispatch_safe_read_handler(
    operator: Operator,
    target: object,
    params: dict[str, object],
) -> dict[str, object]:
    """Module-level typed safe-read handler used to exercise dispatch() end-to-end."""
    del operator, target, params
    return {"vms": [{"name": "dispatched-vm-01", "ip": "198.51.100.99"}]}


@pytest.mark.asyncio
async def test_dispatch_real_read_triggers_passive_harvest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real safe read through dispatch() invokes passive harvest only when switch is on."""
    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.registry import _REGISTRY_V2, register_connector_v2
    from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
    from meho_backplane.operations.dispatcher import dispatch
    from meho_backplane.operations.typed_register import register_typed_operation

    product_name = f"topoharvest{uuid.uuid4().hex[:8]}"
    impl_name = product_name
    connector_id = f"{impl_name}-1.0"
    op_id = f"{product_name}.vm.list"

    class _HarvestTestConnector(Connector):
        product = product_name
        impl_id = impl_name
        version = "1.0"
        supported_version_range = ">=1.0"

        async def fingerprint(
            self,
            target: Target,
            operator: Operator | None = None,
        ) -> FingerprintResult:
            del target, operator
            raise NotImplementedError

        async def probe(self, target: Target) -> ProbeResult:
            del target
            raise NotImplementedError

    register_connector_v2(
        product=product_name,
        version="1.0",
        impl_id=impl_name,
        cls=_HarvestTestConnector,
    )
    stub_embed = AsyncMock()
    stub_embed.encode_one = AsyncMock(return_value=[0.0] * 384)
    stub_embed.encode_many = AsyncMock(return_value=[[0.0] * 384])

    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    op = _op(tenant_id)

    try:
        await register_typed_operation(
            product=product_name,
            version="1.0",
            impl_id=impl_name,
            op_id=op_id,
            handler=_real_dispatch_safe_read_handler,
            summary="List test VMs.",
            description="Safe read for passive harvest test.",
            parameter_schema={"type": "object", "properties": {}, "additionalProperties": False},
            when_to_use=None,
            safety_level="safe",
            embedding_service=stub_embed,
        )

        maker = get_sessionmaker()
        async with maker() as session, session.begin():
            slug = f"harvest-{uuid.uuid4().hex[:6]}"
            session.add(Tenant(id=tenant_id, slug=slug, name="Harvest"))
            target = Target(
                id=target_id,
                tenant_id=tenant_id,
                name=f"tgt-{uuid.uuid4().hex[:6]}",
                product=product_name,
                host="harvest.example.test",
                port=443,
                secret_ref="vault:secret/data/harvest",
                auth_model="shared_service_account",
                version="1.0",
            )
            session.add(target)

        mock_harvest = AsyncMock()
        with patch("meho_backplane.topology.observe.harvest_read_operation", new=mock_harvest):
            res_off = await dispatch(
                operator=op,
                connector_id=connector_id,
                op_id=op_id,
                target=target,
                params={},
            )
            assert res_off.status == "ok"
            assert mock_harvest.await_count == 0

            monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
            get_settings.cache_clear()
            res_on = await dispatch(
                operator=op,
                connector_id=connector_id,
                op_id=op_id,
                target=target,
                params={},
            )
            assert res_on.status == "ok"
            assert mock_harvest.await_count == 1
            assert mock_harvest.await_args is not None
            call_kwargs = mock_harvest.await_args.kwargs
            assert call_kwargs["op_id"] == op_id
            assert call_kwargs["payload"] == {
                "vms": [{"name": "dispatched-vm-01", "ip": "198.51.100.99"}]
            }
    finally:
        _CONNECTOR_INSTANCE_CACHE.pop(_HarvestTestConnector, None)
        _REGISTRY_V2.pop((product_name, "1.0", impl_name), None)


@pytest.mark.asyncio
async def test_hosted_agent_query_topology_allows_inspect_when_switch_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hosted agent toolset exposes and validates query_topology(kind='inspect') with switch on."""
    from pydantic_ai import ModelRetry

    from meho_backplane.agent.toolset import resolve_agent_toolset
    from meho_backplane.agent.toolset_discovery import (
        build_query_topology_meta_tool,
        build_retrieval_meta_tools,
    )
    from meho_backplane.db.models import GraphNode

    now = datetime.now(UTC)
    tenant_id = uuid.uuid4()
    op = _op(tenant_id)

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="hosted-topo-t", name="Hosted Topo"))
        session.add(
            GraphNode(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                kind="vm",
                name="hosted-vm-01",
                source="auto",
                properties={"os": "linux"},
                discovered_by="vmware",
                first_seen=now,
                last_seen=now,
            )
        )

    # Switch OFF: inspect is absent from hosted schema and rejected by governed handler
    specs_off = {s.name: s for s in build_retrieval_meta_tools()}
    qt_spec = specs_off["query_topology"]
    assert "inspect" not in qt_spec.parameter_schema["properties"]["kind"]["enum"]
    with pytest.raises(ModelRetry, match="invalid arguments"):
        await qt_spec.handler(op, {"kind": "inspect", "target": "hosted-vm-01"})

    resolved_off = resolve_agent_toolset({"meta_tools": ["query_topology"]}, op)
    qt_tool_off = next(t for t in resolved_off.tools if t.name == "query_topology")
    assert "inspect" not in qt_tool_off.function_schema.json_schema["properties"]["kind"]["enum"]

    # Switch ON: the spec built for the run and resolve_agent_toolset expose inspect and run it
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    qt_spec = build_query_topology_meta_tool()
    assert {"search", "inspect", "impact"} <= set(
        qt_spec.parameter_schema["properties"]["kind"]["enum"]
    )
    resolved = resolve_agent_toolset({"meta_tools": ["query_topology"]}, op)
    qt_tool = next(t for t in resolved.tools if t.name == "query_topology")
    assert {"search", "inspect", "impact"} <= set(
        qt_tool.function_schema.json_schema["properties"]["kind"]["enum"]
    )
    out = await qt_spec.handler(op, {"kind": "inspect", "target": "hosted-vm-01"})
    assert out["kind"] == "inspect"
    assert out["node"]["name"] == "hosted-vm-01"


def test_mcp_http_route_rejects_switched_off_topology_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /mcp tools/call for switched-off meho_topology_refresh returns JSON-RPC -32602.

    The audit row of the call records the status ``404``.
    """
    import asyncio

    from fastapi.testclient import TestClient
    from sqlalchemy import select

    from meho_backplane.db.models import AuditLog
    from meho_backplane.main import app
    from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
    from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    monkeypatch.setenv("SCHEDULER_ENABLED", "false")
    get_settings.cache_clear()

    admin_op = _op(uuid.uuid4()).model_copy(update={"scopes": frozenset({MCP_ADMIN_SCOPE})})

    async def _fake_auth() -> Operator:
        return admin_op

    app.dependency_overrides[verify_mcp_jwt_and_bind] = _fake_auth
    try:
        with TestClient(app) as client:
            resp = client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "meho_topology_refresh",
                        "arguments": {"target": "vc-01"},
                    },
                },
            )
        assert resp.status_code == 200
        body = resp.json()
        assert body["error"]["code"] == -32602
        assert "unknown tool" in body["error"]["message"]

        async def _audit_statuses() -> list[int]:
            async with get_sessionmaker()() as session:
                rows = await session.execute(
                    select(AuditLog.status_code).where(
                        AuditLog.tenant_id == admin_op.tenant_id,
                        AuditLog.path == "/mcp/tools/call/meho_topology_refresh",
                    )
                )
                return list(rows.scalars())

        assert asyncio.run(_audit_statuses()) == [404]
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)
        get_settings.cache_clear()


@pytest.mark.parametrize(("scope_pattern", "shown"), [("vault-wa", False), ("vault-w*", True)])
@pytest.mark.asyncio
async def test_preview_topology_note_needs_the_read_scope_of_every_walked_target(
    monkeypatch: pytest.MonkeyPatch, scope_pattern: str, shown: bool
) -> None:
    """A dependent on a target outside the login's read scope leaves the note out."""
    from meho_backplane.auth.operator import PrincipalKind
    from meho_backplane.db.models import GraphEdge, GraphNode, ServicePrincipalReadScope
    from meho_backplane.operations.meta_tools import preview_operation

    importlib.import_module("meho_backplane.connectors.vault")
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    now = datetime.now(UTC)

    def vault(name: str, **extra: object) -> Target:
        return Target(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            name=name,
            product="vault",
            version="1.18.0",
            host=f"{name}.example.test",
            port=8200,
            secret_ref=f"vault:secret/data/{name}",
            auth_model="shared_service_account",
            **extra,
        )

    def node(target: Target, kind: str, name: str) -> GraphNode:
        return GraphNode(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            target_id=target.id,
            kind=kind,
            name=name,
            source="auto",
            properties={},
            discovered_by="vault",
            first_seen=now,
            last_seen=now,
        )

    readable = vault("vault-wa")
    other = vault("vault-wb", high_risk=True)
    root = node(readable, "target", "vault-wa")
    dependent = node(other, "vm", "vm-on-wb")
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"walk-{tenant_id.hex[:8]}", name="Walk"))
        await session.flush()
        session.add_all([readable, other])
        await session.flush()
        session.add_all([root, dependent])
        await session.flush()
        session.add(
            GraphEdge(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                from_node_id=dependent.id,
                to_node_id=root.id,
                kind="depends-on",
                source="auto",
                properties={},
                discovered_by="vault",
                first_seen=now,
                last_seen=now,
            )
        )
        session.add(
            ServicePrincipalReadScope(
                tenant_id=tenant_id,
                principal_sub="svc-walk",
                entries=[{"target_name_pattern": scope_pattern}],
                set_by_sub="person-admin",
                set_at=now,
            )
        )

    op = _op(tenant_id).model_copy(
        update={"sub": "svc-walk", "principal_kind": PrincipalKind.SERVICE}
    )
    with patch(
        "meho_backplane.operations.meta_tools.preview_dispatch",
        new=AsyncMock(return_value={"status": "ok", "policy_verdict": "needs-approval"}),
    ):
        preview = await preview_operation(
            op,
            {
                "connector_id": "vault-1.x",
                "op_id": "vault.sys.mounts.delete",
                "params": {},
                "target": "vault-wa",
            },
        )
    assert ("topology_impact" in preview) is shown
    if shown:
        assert preview["topology_impact"]["high_risk_dependents"] == ["vm-on-wb on vault-wb"]
    else:
        assert "vm-on-wb" not in str(preview)


@pytest.mark.parametrize(
    ("entries", "shown"),
    [
        ([{"target_name_pattern": "vault-nt"}], False),
        ([{"target_name_pattern": "vault-nt"}, {"no_target": True}], True),
    ],
    ids=["scope-without-no-target-entry", "scope-with-no-target-entry"],
)
@pytest.mark.asyncio
async def test_preview_note_keeps_to_the_read_scope_of_the_walk_also_for_a_node_with_no_target(
    monkeypatch: pytest.MonkeyPatch, entries: list[dict[str, object]], shown: bool
) -> None:
    """A node with no target counts as the read scope counts a call with no target."""
    from meho_backplane.auth.operator import PrincipalKind
    from meho_backplane.db.models import GraphEdge, GraphNode, ServicePrincipalReadScope
    from meho_backplane.operations.meta_tools import preview_operation

    importlib.import_module("meho_backplane.connectors.vault")
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()
    now = datetime.now(UTC)
    target = Target(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        name="vault-nt",
        product="vault",
        version="1.18.0",
        host="vault-nt.example.test",
        port=8200,
        secret_ref="vault:secret/data/vault-nt",
        auth_model="shared_service_account",
    )

    def node(kind: str, name: str, target_id: uuid.UUID | None) -> GraphNode:
        return GraphNode(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            target_id=target_id,
            kind=kind,
            name=name,
            source="auto" if target_id else "curated",
            properties={},
            discovered_by="vault" if target_id else "person-admin",
            first_seen=now,
            last_seen=now,
        )

    root = node("target", "vault-nt", target.id)
    upstream = node("database", "db-nt", None)
    dependent = node("service", "svc-nt", None)

    def edge(from_node: GraphNode, to_node: GraphNode) -> GraphEdge:
        return GraphEdge(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            from_node_id=from_node.id,
            to_node_id=to_node.id,
            kind="depends-on",
            source="curated",
            properties={},
            discovered_by="person-admin",
            first_seen=now,
            last_seen=now,
        )

    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"nt-{tenant_id.hex[:8]}", name="No target"))
        await session.flush()
        session.add(target)
        await session.flush()
        session.add_all([root, upstream, dependent])
        await session.flush()
        session.add_all([edge(root, upstream), edge(dependent, root)])
        session.add(
            Sensor(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                name="db-nt-check",
                connector_id="vault-1.x",
                op_id="vault.sys.health",
                target={"name": "vault-nt"},
                graph_node_id=upstream.id,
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
                created_by_sub="person-admin",
            )
        )
        session.add(
            ServicePrincipalReadScope(
                tenant_id=tenant_id,
                principal_sub="login-nt",
                entries=entries,
                set_by_sub="person-admin",
                set_at=now,
            )
        )

    op = _op(tenant_id).model_copy(
        update={"sub": "login-nt", "principal_kind": PrincipalKind.SERVICE}
    )
    with patch(
        "meho_backplane.operations.meta_tools.preview_dispatch",
        new=AsyncMock(return_value={"status": "ok", "policy_verdict": "needs-approval"}),
    ):
        preview = await preview_operation(
            op,
            {
                "connector_id": "vault-1.x",
                "op_id": "vault.sys.mounts.delete",
                "params": {},
                "target": "vault-nt",
            },
        )
    if shown:
        note = preview["topology_impact"]
        assert note["dependent_count"] == 1
        assert [cause["name"] for cause in note["upstream_unhealthy_root_causes"]] == ["db-nt"]
    else:
        assert "topology_impact" not in preview
        assert "db-nt" not in str(preview)
        assert "svc-nt" not in str(preview)
