# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit & DB tests for declarative topology projections, contract assertions,
expanded cross-layer stitch rules, and Hetzner/Kubernetes identity enrichment.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.hetzner_robot._topology import (
    build_topology_hints as build_hetzner_hints,
)
from meho_backplane.connectors.kubernetes._topology import (
    build_topology_hints as build_k8s_hints,
)
from meho_backplane.connectors.schemas import EdgeHint, LinkHint, NodeHint, TopologyHints
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import GraphEdge, GraphNode, Target, Tenant
from meho_backplane.settings import get_settings
from meho_backplane.topology import declarative, observe
from meho_backplane.topology.declarative import (
    DeclarativeProjectionRule,
    EdgeProjectionSpec,
    IdentityProjectionSpec,
    NodeProjectionSpec,
    clear_declarative_rules_for_testing,
    extract_values,
    load_declarative_rules_from_yaml,
    merge_topology_hints,
    project_payload_with_rule,
    register_declarative_rule,
)
from meho_backplane.topology.identity import extract_node_identities
from meho_backplane.topology.observe import (
    clear_read_projectors_for_testing,
    harvest_read_operation,
    upsert_observed_topology,
)
from meho_backplane.topology.testing import assert_valid_topology_hints


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://auth.example.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-api")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _restore_rule_registries() -> Iterator[None]:
    """Put the registered rules and read projectors back after a test cleared them."""
    rules = list(declarative._DECLARATIVE_RULES)
    projectors = list(observe._PROJECTORS)
    yield
    declarative._DECLARATIVE_RULES[:] = rules
    observe._PROJECTORS[:] = projectors


def test_declarative_yaml_projection_and_contract_helper(tmp_path: Path) -> None:
    yaml_file = tmp_path / "avi_rules.yaml"
    yaml_file.write_text(
        """
rules:
  - product: avi
    op_id_prefix: avi.virtualservice.list
    items_path: results
    node:
      kind: virtual-service
      name_path: name
      skip_if_truthy: disabled
      properties:
        vip_ips: vip[*].ip_address.addr
        fqdn: dns_info[*].fqdn
      identities:
        - key_type: ip
          path: vip[*].ip_address.addr
        - key_type: fqdn
          path: dns_info[*].fqdn
      edges:
        - kind: belongs-to
          to_target_root: true
        - kind: routes-through
          to_kind: pool
          to_name_path: pool_name
          emit_stub_peer: true
""",
        encoding="utf-8",
    )

    rules = load_declarative_rules_from_yaml(yaml_file)
    assert len(rules) == 1
    target = SimpleNamespace(name="avi-01", product="avi", host="avi.vcf.example.com", port=443)
    payload = {
        "results": [
            {
                "name": "vs-payments-https",
                "disabled": False,
                "vip": [{"ip_address": {"addr": "192.0.2.100"}}],
                "dns_info": [{"fqdn": "payments.vcf.example.com"}],
                "pool_name": "pool-payments-443",
            },
            {
                "name": "vs-skipped",
                "disabled": True,
                "vip": [{"ip_address": {"addr": "192.0.2.199"}}],
            },
        ]
    }
    hints = project_payload_with_rule(rules[0], target, payload)
    assert hints is not None
    assert_valid_topology_hints(hints, require_target_root=True)
    node_names = {(n.kind, n.name) for n in hints.nodes}
    assert ("target", "avi-01") in node_names
    assert ("virtual-service", "vs-payments-https") in node_names
    assert ("pool", "pool-payments-443") in node_names
    assert ("virtual-service", "vs-skipped") not in node_names
    vs_node = next(n for n in hints.nodes if n.kind == "virtual-service")
    assert extract_node_identities(vs_node) == {
        ("ip", "192.0.2.100"),
        ("fqdn", "payments.vcf.example.com"),
    }
    assert extract_values(payload, "results[*].vip[*].ip_address.addr") == [
        "192.0.2.100",
        "192.0.2.199",
    ]

    # merge_topology_hints deduplicates nodes & edges cleanly
    merged = merge_topology_hints(target, [hints, hints])
    assert_valid_topology_hints(merged, require_target_root=True)
    assert len(merged.nodes) == len(hints.nodes)
    assert len(merged.edges) == len(hints.edges)

    # Contract helper catches dangling edges
    bad = TopologyHints(
        nodes=(NodeHint(kind="vm", name="vm-1"),),
        edges=(
            EdgeHint(
                from_kind="vm",
                from_name="vm-1",
                to_kind="host",
                to_name="missing-host",
                kind="runs-on",
            ),
        ),
        discovered_at=datetime.now(UTC),
    )
    with pytest.raises(AssertionError, match="missing from nodes"):
        assert_valid_topology_hints(bad)


@pytest.mark.asyncio
async def test_expanded_stitch_rules_baremetal_lb_edr_backup_and_k8s() -> None:
    """Verify full cross-layer stitching across Hetzner, vSphere, K8s, Avi, Falcon & NetWorker."""
    now = datetime.now(UTC)
    tenant_id = uuid.uuid4()
    hetzner_tid = uuid.uuid4()
    vsphere_tid = uuid.uuid4()
    k8s_tid = uuid.uuid4()
    avi_tid = uuid.uuid4()
    falcon_tid = uuid.uuid4()
    nw_tid = uuid.uuid4()
    sddc_tid = uuid.uuid4()

    k8s_vm_uuid = "422e9999-1111-2222-3333-444455556666"

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug="wave-a-stitch", name="Wave A Stitch"))
        for tid, name, prod, host in [
            (hetzner_tid, "hetzner-prod", "hetzner", "robot-ws.your-server.de"),
            (vsphere_tid, "vc-mgmt", "vmware", "vc-mgmt.example.com"),
            (k8s_tid, "k8s-workload", "kubernetes", "k8s-api.example.com"),
            (avi_tid, "avi-ctrl", "avi", "avi.example.com"),
            (falcon_tid, "crowdstrike-eu", "falcon", "api.eu-1.crowdstrike.com"),
            (nw_tid, "networker-01", "networker", "nw.example.com"),
            (sddc_tid, "sddc-mgr", "sddc_manager", "sddc.example.com"),
        ]:
            session.add(
                Target(
                    id=tid,
                    tenant_id=tenant_id,
                    name=name,
                    product=prod,
                    host=host,
                    port=443,
                    secret_ref=f"vault:secret/data/{name}",
                    auth_model="shared_service_account",
                )
            )
        await session.flush()

        # 1. Hetzner bare-metal server (kind="baremetal") + vSphere host + VM
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=hetzner_tid,
            discovered_by="hetzner",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="hetzner-prod"),
                    NodeHint(
                        kind="baremetal",
                        name="ax102-01",
                        properties={"server_ip": "198.51.100.111", "fqdn": "esxi-01.example.com"},
                    ),
                ),
                edges=(
                    EdgeHint(
                        from_kind="baremetal",
                        from_name="ax102-01",
                        to_kind="target",
                        to_name="hetzner-prod",
                        kind="belongs-to",
                    ),
                ),
                discovered_at=now,
            ),
        )

        # 2. vSphere: host on 198.51.100.111 + K8s worker VM + app VM
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=vsphere_tid,
            discovered_by="vmware",
            target_host="vc-mgmt.example.com",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="vc-mgmt"),
                    NodeHint(
                        kind="host",
                        name="esxi-01.example.com",
                        properties={
                            "management_ip": "198.51.100.111",
                            "fqdn": "esxi-01.example.com",
                        },
                    ),
                    NodeHint(
                        kind="vm",
                        name="k8s-worker-01 (vm-201)",
                        properties={
                            "bios_uuid": k8s_vm_uuid,
                            "guest_ips": ["192.0.2.131"],
                            "fqdn": "k8s-worker-01.example.com",
                        },
                    ),
                ),
                edges=(
                    EdgeHint(
                        from_kind="host",
                        from_name="esxi-01.example.com",
                        to_kind="target",
                        to_name="vc-mgmt",
                        kind="belongs-to",
                    ),
                    EdgeHint(
                        from_kind="vm",
                        from_name="k8s-worker-01 (vm-201)",
                        to_kind="host",
                        to_name="esxi-01.example.com",
                        kind="runs-on",
                    ),
                ),
                discovered_at=now,
            ),
        )

        # 3. Kubernetes node with vsphere:// provider_id
        k8s_node = SimpleNamespace(
            metadata=SimpleNamespace(
                name="k8s-worker-01.example.com",
                labels={"node-role.kubernetes.io/worker": ""},
                creation_timestamp=now,
            ),
            spec=SimpleNamespace(provider_id=f"vsphere://{k8s_vm_uuid}", taints=[]),
            status=SimpleNamespace(
                conditions=[SimpleNamespace(type="Ready", status="True")],
                addresses=[SimpleNamespace(type="InternalIP", address="192.0.2.131")],
                node_info=SimpleNamespace(
                    kubelet_version="v1.31.2",
                    kernel_version="6.8.0",
                    operating_system="linux",
                    os_image="Ubuntu 24.04",
                    architecture="amd64",
                    system_uuid=k8s_vm_uuid,
                ),
                capacity={"cpu": "8", "memory": "32Gi"},
            ),
        )
        k8s_hints = build_k8s_hints("k8s-workload", None, [], [k8s_node], now=now)
        assert_valid_topology_hints(k8s_hints, require_target_root=True)
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=k8s_tid,
            discovered_by="kubernetes",
            audit_id=uuid.uuid4(),
            hints=k8s_hints,
        )

        # 4. Avi pool-member, CrowdStrike security-agent, NetWorker backup-client, SDDC appliance
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=avi_tid,
            discovered_by="avi",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="avi-ctrl"),
                    NodeHint(
                        kind="pool-member",
                        name="pool-k8s:192.0.2.131:443",
                        properties={"fqdn": "k8s-worker-01.example.com", "ip": "192.0.2.131"},
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=falcon_tid,
            discovered_by="falcon",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="crowdstrike-eu"),
                    NodeHint(
                        kind="security-agent",
                        name="aid-worker-01",
                        properties={"bios_uuid": k8s_vm_uuid},
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=nw_tid,
            discovered_by="networker",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="networker-01"),
                    NodeHint(
                        kind="backup-client",
                        name="nw-client-k8s-worker-01",
                        properties={"fqdn": "k8s-worker-01.example.com"},
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )
        await upsert_observed_topology(
            session,
            tenant_id=tenant_id,
            target_id=sddc_tid,
            discovered_by="sddc_manager",
            audit_id=uuid.uuid4(),
            hints=TopologyHints(
                nodes=(
                    NodeHint(kind="target", name="sddc-mgr"),
                    NodeHint(
                        kind="appliance",
                        name="vc-mgmt.example.com",
                        properties={"fqdn": "vc-mgmt.example.com"},
                    ),
                ),
                edges=(),
                discovered_at=now,
            ),
        )

        # Verify all 6 stitched cross-layer edges exist!
        nodes_by_id = {
            n.id: n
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
        stitched_triples = {
            (
                nodes_by_id[e.from_node_id].name,
                e.kind,
                nodes_by_id[e.to_node_id].name,
            )
            for e in edges
            if e.discovered_by == "stitcher"
        }
        assert ("esxi-01.example.com", "runs-on", "ax102-01") in stitched_triples
        worker_triple = ("k8s-worker-01.example.com", "runs-on", "k8s-worker-01 (vm-201)")
        assert worker_triple in stitched_triples
        assert (
            "pool-k8s:192.0.2.131:443",
            "routes-through",
            "k8s-worker-01 (vm-201)",
        ) in stitched_triples
        assert (
            "aid-worker-01",
            "same-as",
            "k8s-worker-01 (vm-201)",
        ) in stitched_triples
        assert (
            "nw-client-k8s-worker-01",
            "protects",
            "k8s-worker-01 (vm-201)",
        ) in stitched_triples
        assert ("vc-mgmt", "same-as", "vc-mgmt.example.com") in stitched_triples

    # Also verify Hetzner Robot identity hints pass contract validation
    hetzner_hints = build_hetzner_hints(
        "hetzner-prod",
        [
            {
                "server_number": 123456,
                "server_name": "node-01.example.test",
                "server_ip": "198.51.100.10",
                "product": "AX102",
                "dc": "dc-01",
                "status": "ready",
            }
        ],
        [],
        [],
        now=now,
    )
    assert_valid_topology_hints(hetzner_hints, require_target_root=True)
    server_node = next(n for n in hetzner_hints.nodes if n.kind == "host")
    assert ("ip", "198.51.100.10") in extract_node_identities(server_node)
    assert ("fqdn", "node-01.example.test") in extract_node_identities(server_node)
    assert ("cloud-id", "hetzner-server:123456") in extract_node_identities(server_node)


@pytest.mark.asyncio
async def test_declarative_rule_harvests_via_read_operation() -> None:
    """Registering a DeclarativeProjectionRule wires passive read harvesting end-to-end."""
    clear_declarative_rules_for_testing()
    clear_read_projectors_for_testing()
    try:
        register_declarative_rule(
            DeclarativeProjectionRule(
                product="proxmox",
                op_id_prefix="proxmox.vm.list",
                items_path="vms",
                node=NodeProjectionSpec(
                    kind="vm",
                    name_path="name",
                    properties={"status": "status", "guest_ip": "ip"},
                    identities=(IdentityProjectionSpec(key_type="ip", path="ip"),),
                    edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
                ),
            )
        )
        tenant_id = uuid.uuid4()
        target_id = uuid.uuid4()
        target = Target(
            id=target_id,
            tenant_id=tenant_id,
            name="pve-site-01",
            product="proxmox",
            host="pve01.example.com",
            port=8006,
            secret_ref="vault:secret/data/pve01",
            auth_model="shared_service_account",
        )
        maker = get_sessionmaker()
        async with maker() as session, session.begin():
            session.add(Tenant(id=tenant_id, slug="pve-harvest", name="PVE Harvest"))
            session.add(target)

        op = Operator(
            sub="topology-test-operator",
            raw_jwt="tok",
            tenant_id=tenant_id,
            tenant_role=TenantRole.OPERATOR,
            in_code_kind="person",
        )
        res = await harvest_read_operation(
            operator=op,
            target=target,
            op_id="proxmox.vm.list",
            payload={"vms": [{"name": "pve-web-01", "status": "running", "ip": "203.0.113.50"}]},
            audit_id=uuid.uuid4(),
        )
        assert res is not None
        assert res.added_nodes == 2  # target root + vm
        assert res.added_edges == 1
    finally:
        clear_declarative_rules_for_testing()
        clear_read_projectors_for_testing()


def test_merge_topology_hints_preserves_and_deduplicates_links_in_order() -> None:
    """Merging snapshots (e.g. DNS hints) preserves ``links`` in order without duplicates."""
    now = datetime.now(UTC)
    target = SimpleNamespace(name="dns-01", product="dns", host="dns.example.test", port=53)
    link_fqdn = LinkHint(
        from_kind="dns-record",
        from_name="app.example.test",
        kind="resolves-to",
        to_kinds=("vm", "host"),
        match_names=("app.example.test",),
        properties={"record_type": "A"},
    )
    link_short = LinkHint(
        from_kind="dns-record",
        from_name="app.example.test",
        kind="resolves-to",
        to_kinds=("vm", "host"),
        match_names=("app",),
        properties={"record_type": "A"},
    )
    link_other = LinkHint(
        from_kind="dns-record",
        from_name="db.example.test",
        kind="resolves-to",
        to_kinds=("vm",),
        match_names=("db.example.test",),
    )

    dns_snapshot_a = TopologyHints(
        nodes=(
            NodeHint(kind="dns-record", name="app.example.test"),
            NodeHint(kind="dns-record", name="db.example.test"),
        ),
        edges=(),
        links=(link_fqdn, link_short),
        discovered_at=now,
    )
    dns_snapshot_b = TopologyHints(
        nodes=(NodeHint(kind="dns-record", name="db.example.test"),),
        edges=(),
        links=(link_short, link_other),
        discovered_at=now,
    )

    merged = merge_topology_hints(target, [dns_snapshot_a, None, dns_snapshot_b], discovered_at=now)
    assert_valid_topology_hints(merged, require_target_root=True)
    assert merged.links == (link_fqdn, link_short, link_other)
