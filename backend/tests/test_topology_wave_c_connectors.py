# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Comprehensive unit tests for Wave C declarative topology projection rules.

Covers all twelve in-tree connectors: argocd, harbor, rke2, azure, gcloud,
postgres, mongodb, rabbitmq, phpipam (declarative + discover_topology),
freeipa, vault, and prometheus.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.argocd._topology import (
    TOPOLOGY_RULES as ARGOCD_RULES,
)
from meho_backplane.connectors.azure._topology import (
    TOPOLOGY_RULES as AZURE_RULES,
)
from meho_backplane.connectors.freeipa._topology import (
    TOPOLOGY_RULES as FREEIPA_RULES,
)
from meho_backplane.connectors.gcloud._topology import (
    TOPOLOGY_RULES as GCLOUD_RULES,
)
from meho_backplane.connectors.harbor._topology import (
    TOPOLOGY_RULES as HARBOR_RULES,
)
from meho_backplane.connectors.mongodb._topology import (
    TOPOLOGY_RULES as MONGODB_RULES,
)
from meho_backplane.connectors.phpipam._common import Subnet
from meho_backplane.connectors.phpipam._errors import PhpipamApiError
from meho_backplane.connectors.phpipam._topology import (
    _MAX_DISCOVERY_SUBNETS,
    build_phpipam_topology_hints,
)
from meho_backplane.connectors.phpipam._topology import (
    TOPOLOGY_RULES as PHPIPAM_RULES,
)
from meho_backplane.connectors.phpipam._topology import (
    register_topology_rules as register_phpipam_rules,
)
from meho_backplane.connectors.phpipam.connector import PhpipamConnector
from meho_backplane.connectors.postgres._topology import (
    TOPOLOGY_RULES as POSTGRES_RULES,
)
from meho_backplane.connectors.prometheus._topology import (
    TOPOLOGY_RULES as PROMETHEUS_RULES,
)
from meho_backplane.connectors.prometheus._topology import (
    register_topology_rules as register_prometheus_rules,
)
from meho_backplane.connectors.rabbitmq._topology import (
    TOPOLOGY_RULES as RABBITMQ_RULES,
)
from meho_backplane.connectors.rke2._topology import (
    TOPOLOGY_RULES as RKE2_RULES,
)
from meho_backplane.connectors.schemas import TopologyHints
from meho_backplane.connectors.vault._topology import (
    TOPOLOGY_RULES as VAULT_RULES,
)
from meho_backplane.connectors.vault._topology import (
    register_topology_rules as register_vault_rules,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import GraphNode, GraphNodeIdentity, Target, Tenant
from meho_backplane.settings import get_settings
from meho_backplane.topology.declarative import (
    DeclarativeProjectionRule,
    NodeProjectionSpec,
    project_payload_with_rule,
)
from meho_backplane.topology.identity import (
    _extract_endpoint_host,
    extract_node_identities,
    normalize_identity,
)
from meho_backplane.topology.observe import harvest_read_operation
from meho_backplane.topology.refresh import _has_populator
from meho_backplane.topology.scope_repair import stage as scope_repair_stage
from meho_backplane.topology.testing import assert_valid_topology_hints

_NOW = datetime(2026, 12, 6, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://auth.example.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-api")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _rule(rules: tuple[DeclarativeProjectionRule, ...], op_id: str) -> DeclarativeProjectionRule:
    for rule in rules:
        if rule.op_id_prefix == op_id:
            return rule
    raise AssertionError(f"Rule for {op_id!r} not found")


def _target(name: str, product: str, host: str = "api.example.test") -> SimpleNamespace:
    return SimpleNamespace(name=name, product=product, host=host, port=443)


def _node_set(hints: Any) -> set[tuple[str, str]]:
    return {(n.kind, n.name) for n in hints.nodes}


def _edge_set(hints: Any) -> set[tuple[str, str, str, str, str]]:
    return {(e.from_kind, e.from_name, e.kind, e.to_kind, e.to_name) for e in hints.edges}


def _find_node(hints: Any, kind: str, name: str) -> Any:
    return next(n for n in hints.nodes if n.kind == kind and n.name == name)


def test_identity_normalization_handles_host_port_and_urls() -> None:
    assert normalize_identity("fqdn", "node01.example.test:9100") == ("fqdn", "node01.example.test")
    assert normalize_identity("fqdn", "203.0.113.10:9100") == ("ip", "203.0.113.10")
    assert normalize_identity("fqdn", "https://k8s-prod.example.test:6443") == (
        "fqdn",
        "k8s-prod.example.test",
    )
    assert normalize_identity("ip", "10.20.30.40:8201") == ("ip", "10.20.30.40")
    assert normalize_identity("ip", "[2001:db8::5]:9100") == ("ip", "2001:db8::5")
    assert normalize_identity("ip", "127.0.0.1:9100") is None
    assert normalize_identity("fqdn", "localhost:8080") is None
    # Malformed URLs never raise ValueError
    assert _extract_endpoint_host("https://[::1/bad") == ""
    assert _extract_endpoint_host("https://foo]bar:8080") == ""
    assert normalize_identity("fqdn", "https://[::1/bad") is None
    assert normalize_identity("fqdn", "https://foo]bar:8080") is None
    # Userinfo, Erlang node names, wildcards, and stray colons are rejected as FQDNs
    assert normalize_identity("fqdn", "user:pass@host.example.test") is None
    assert normalize_identity("fqdn", "rabbit@rmq-01.example.test") is None
    assert normalize_identity("fqdn", "*.example.test") is None
    assert normalize_identity("fqdn", "host.example.test:notaport") is None


def test_argocd_topology_rules() -> None:
    target = _target("argocd-prod", "argocd", "argocd.example.test")

    app_payload = {
        "items": [
            {
                "name": "payments-api",
                "sync_status": "Synced",
                "health_status": "Healthy",
                "metadata": {"name": "payments-api"},
                "spec": {
                    "project": "core-platform",
                    "source": {
                        "repoURL": "https://git.example.test/platform/manifests.git",
                        "targetRevision": "main",
                        "path": "apps/payments",
                    },
                    "destination": {
                        "server": "https://k8s-prod.example.test:6443",
                        "namespace": "payments",
                    },
                },
            }
        ]
    }
    hints = project_payload_with_rule(
        _rule(ARGOCD_RULES, "argocd.app.list"), target, app_payload, discovered_at=_NOW
    )
    assert hints is not None
    assert_valid_topology_hints(hints, require_target_root=True)
    assert ("application", "payments-api") in _node_set(hints)
    edges = _edge_set(hints)
    assert ("application", "payments-api", "belongs-to", "target", "argocd-prod") in edges
    assert ("application", "payments-api", "belongs-to", "project", "core-platform") in edges
    assert (
        "application",
        "payments-api",
        "depends-on",
        "cluster",
        "https://k8s-prod.example.test:6443",
    ) in edges
    assert (
        "application",
        "payments-api",
        "depends-on",
        "repository",
        "https://git.example.test/platform/manifests.git",
    ) in edges

    app_get_hints = project_payload_with_rule(
        _rule(ARGOCD_RULES, "argocd.app.get"),
        target,
        {
            "metadata": {"name": "billing-api"},
            "spec": {
                "project": "core-platform",
                "source": {"repoURL": "https://git.example.test/platform/billing.git"},
                "destination": {"server": "https://k8s-prod.example.test:6443"},
            },
            "status": {"sync": {"status": "OutOfSync"}, "health": {"status": "Degraded"}},
        },
        discovered_at=_NOW,
    )
    assert app_get_hints is not None
    assert_valid_topology_hints(app_get_hints, require_target_root=True)
    assert _find_node(app_get_hints, "application", "billing-api").properties["sync_status"] == (
        "OutOfSync"
    )

    proj_hints = project_payload_with_rule(
        _rule(ARGOCD_RULES, "argocd.appproject.list"),
        target,
        {"items": [{"metadata": {"name": "core-platform"}, "spec": {"description": "Core"}}]},
        discovered_at=_NOW,
    )
    assert proj_hints is not None
    assert_valid_topology_hints(proj_hints, require_target_root=True)
    assert ("project", "core-platform") in _node_set(proj_hints)

    cluster_hints = project_payload_with_rule(
        _rule(ARGOCD_RULES, "argocd.cluster.list"),
        target,
        {
            "items": [
                {
                    "server": "https://k8s-prod.example.test:6443",
                    "name": "prod-eu",
                    "serverVersion": "1.31",
                    "connectionState": {"status": "Successful"},
                    "info": {"applicationsCount": 14},
                    "config": {"bearerToken": "should-never-appear"},
                },
                {
                    "server": "https://kubernetes.default.svc",
                    "name": "in-cluster",
                    "serverVersion": "1.31",
                    "connectionState": {"status": "Successful"},
                },
            ]
        },
        discovered_at=_NOW,
    )
    assert cluster_hints is not None
    assert_valid_topology_hints(cluster_hints, require_target_root=True)
    c_node = _find_node(cluster_hints, "cluster", "https://k8s-prod.example.test:6443")
    assert ("fqdn", "k8s-prod.example.test") in extract_node_identities(c_node)
    assert "should-never-appear" not in str(dict(c_node.properties))
    in_cluster = _find_node(cluster_hints, "cluster", "https://kubernetes.default.svc")
    assert ("fqdn", "kubernetes.default.svc") not in extract_node_identities(in_cluster)

    repo_hints = project_payload_with_rule(
        _rule(ARGOCD_RULES, "argocd.repo.list"),
        target,
        {
            "items": [
                {
                    "repo": "https://git.example.test/platform/manifests.git",
                    "type": "git",
                    "connectionState": {"status": "Successful"},
                    "password": "secret-value",
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert repo_hints is not None
    assert_valid_topology_hints(repo_hints, require_target_root=True)
    r_node = _find_node(repo_hints, "repository", "https://git.example.test/platform/manifests.git")
    assert "secret-value" not in str(dict(r_node.properties))


def test_harbor_topology_rules() -> None:
    target = _target("harbor-eu", "harbor", "registry.example.test")

    proj_hints = project_payload_with_rule(
        _rule(HARBOR_RULES, "harbor.project.list"),
        target,
        [{"project_id": 2, "name": "platform", "owner_name": "admin", "repo_count": 7}],
        discovered_at=_NOW,
    )
    assert proj_hints is not None
    assert_valid_topology_hints(proj_hints, require_target_root=True)
    assert ("project", "platform") in _node_set(proj_hints)

    proj_info = project_payload_with_rule(
        _rule(HARBOR_RULES, "harbor.project.info"),
        target,
        {"project_id": 2, "name": "platform", "metadata": {"public": "false", "auto_scan": "true"}},
        discovered_at=_NOW,
    )
    assert proj_info is not None
    assert_valid_topology_hints(proj_info, require_target_root=True)

    repo_hints = project_payload_with_rule(
        _rule(HARBOR_RULES, "harbor.repository.list"),
        target,
        [{"id": 9, "project_id": 2, "name": "platform/api", "artifact_count": 5, "pull_count": 88}],
        discovered_at=_NOW,
    )
    assert repo_hints is not None
    assert_valid_topology_hints(repo_hints, require_target_root=True)
    assert ("repository", "platform/api") in _node_set(repo_hints)

    repo_info = project_payload_with_rule(
        _rule(HARBOR_RULES, "harbor.repository.info"),
        target,
        {"id": 9, "project_id": 2, "name": "platform/api", "artifact_count": 5},
        discovered_at=_NOW,
    )
    assert repo_info is not None
    assert_valid_topology_hints(repo_info, require_target_root=True)

    robot_hints = project_payload_with_rule(
        _rule(HARBOR_RULES, "harbor.robot.list"),
        target,
        [
            {
                "id": 4,
                "name": "robot$ci-puller",
                "level": "system",
                "disable": False,
                "secret": "top-secret-robot-token",
                "permissions": [{"namespace": "platform"}],
            }
        ],
        discovered_at=_NOW,
    )
    assert robot_hints is not None
    assert_valid_topology_hints(robot_hints, require_target_root=True)
    p_node = _find_node(robot_hints, "principal", "robot$ci-puller")
    assert "top-secret-robot-token" not in str(dict(p_node.properties))


def test_rke2_topology_rules() -> None:
    target = _target("rke2-cp-01", "rke2", "rke2-cp-01.example.test")

    about_hints = project_payload_with_rule(
        _rule(RKE2_RULES, "rke2.about"),
        target,
        {
            "vendor": "rancher",
            "product": "rke2",
            "version": "v1.31.2+rke2r1",
            "node_os": "Ubuntu 24.04 LTS",
        },
        discovered_at=_NOW,
    )
    assert about_hints is not None
    assert_valid_topology_hints(about_hints, require_target_root=True)
    assert ("node", "rke2-cp-01") in _node_set(about_hints)

    cfg_hints = project_payload_with_rule(
        _rule(RKE2_RULES, "rke2.node.config.get"),
        target,
        {
            "path": "/etc/rancher/rke2/config.yaml",
            "content": {
                "node-name": "rke2-cp-01.example.test",
                "node-ip": "10.30.0.11",
                "node-external-ip": "203.0.113.11",
                "tls-san": ["k8s-api.example.test"],
                "server": "https://k8s-api.example.test:9345",
                "token": "***redacted***",
            },
            "redacted_keys": ["token"],
        },
        discovered_at=_NOW,
    )
    assert cfg_hints is not None
    assert_valid_topology_hints(cfg_hints, require_target_root=True)
    n_node = _find_node(cfg_hints, "node", "rke2-cp-01")
    idents = extract_node_identities(n_node)
    assert ("ip", "10.30.0.11") in idents
    assert ("ip", "203.0.113.11") in idents
    assert ("fqdn", "rke2-cp-01.example.test") in idents
    # tls-san stays in properties only so shared HA VIP SANs never falsely stitch nodes
    assert ("fqdn", "k8s-api.example.test") not in idents
    assert n_node.properties["tls_san"] == ["k8s-api.example.test"]
    assert "redacted" not in str(dict(n_node.properties))
    assert (
        "node",
        "rke2-cp-01",
        "depends-on",
        "cluster",
        "https://k8s-api.example.test:9345",
    ) in _edge_set(cfg_hints)

    svc_hints = project_payload_with_rule(
        _rule(RKE2_RULES, "rke2.node.service.status"),
        target,
        {
            "units": [
                {
                    "unit": "rke2-server",
                    "load_state": "loaded",
                    "active_state": "active",
                    "sub_state": "running",
                    "restart_count": 0,
                },
                {
                    "unit": "rke2-agent",
                    "load_state": "not-found",
                    "active_state": None,
                    "sub_state": None,
                    "restart_count": None,
                },
            ]
        },
        discovered_at=_NOW,
    )
    assert svc_hints is not None
    assert_valid_topology_hints(svc_hints, require_target_root=True)
    assert ("service", "rke2-cp-01/rke2-server", "runs-on", "node", "rke2-cp-01") in _edge_set(
        svc_hints
    )
    assert ("service", "rke2-cp-01/rke2-agent") not in _node_set(svc_hints)


def test_azure_topology_rules() -> None:
    target = _target("azure-prod-sub", "azure", "management.azure.com")
    vm_arm_id = (
        "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app"
        "/providers/Microsoft.Compute/virtualMachines/vm-web-01"
    )
    bios = "422e9999-1111-2222-3333-444455556666"

    vm_list = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.vm.list"),
        target,
        {
            "value": [
                {
                    "name": "vm-web-01",
                    "id": vm_arm_id,
                    "resource_group": "rg-app",
                    "location": "westeurope",
                    "size": "Standard_D4s_v5",
                    "power_state": "running",
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert vm_list is not None
    assert_valid_topology_hints(vm_list, require_target_root=True)
    assert ("cloud-id", vm_arm_id.lower()) in extract_node_identities(
        _find_node(vm_list, "vm", "rg-app/vm-web-01")
    )
    assert ("vm", "rg-app/vm-web-01", "belongs-to", "resource-group", "rg-app") in _edge_set(
        vm_list
    )

    vm_show = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.vm.show"),
        target,
        {
            "name": "vm-web-01",
            "id": vm_arm_id,
            "vm_id": bios,
            "computer_name": "vm-web-01.example.test",
            "resource_group": "rg-app",
            "os_disk": {"name": "vm-web-01-osdisk"},
            "data_disks": [{"name": "vm-web-01-data0"}],
        },
        discovered_at=_NOW,
    )
    assert vm_show is not None
    assert_valid_topology_hints(vm_show, require_target_root=True)
    vm_idents = extract_node_identities(_find_node(vm_show, "vm", "rg-app/vm-web-01"))
    assert ("bios-uuid", bios) in vm_idents
    assert ("fqdn", "vm-web-01.example.test") in vm_idents
    assert ("vm", "rg-app/vm-web-01", "mounts", "volume", "vm-web-01-osdisk") in _edge_set(vm_show)
    assert ("vm", "rg-app/vm-web-01", "mounts", "volume", "vm-web-01-data0") in _edge_set(vm_show)

    aks_arm_id = (
        "/subscriptions/sub1/resourceGroups/rg-k8s"
        "/providers/Microsoft.ContainerService/managedClusters/aks-prod"
    )
    vnet_arm_id = (
        "/subscriptions/sub1/resourceGroups/rg-net"
        "/providers/Microsoft.Network/virtualNetworks/vnet-prod"
    )
    pip_arm_id = (
        "/subscriptions/sub1/resourceGroups/rg-net"
        "/providers/Microsoft.Network/publicIPAddresses/pip-ingress"
    )
    lb_arm_id = (
        "/subscriptions/sub1/resourceGroups/rg-net"
        "/providers/Microsoft.Network/loadBalancers/lb-internal"
    )

    aks_list = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.aks.cluster.list"),
        target,
        {
            "value": [
                {
                    "name": "aks-prod",
                    "id": aks_arm_id,
                    "resource_group": "rg-k8s",
                    "kubernetes_version": "1.31.2",
                    "node_count": 6,
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert aks_list is not None
    assert_valid_topology_hints(aks_list, require_target_root=True)
    assert ("cluster", "rg-k8s/aks-prod") in _node_set(aks_list)

    aks_show = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.aks.cluster.show"),
        target,
        {
            "name": "aks-prod",
            "id": aks_arm_id,
            "resource_group": "rg-k8s",
            "fqdn": "aks-prod.example.test",
            "private_fqdn": "aks-prod.privatelink.example.test",
        },
        discovered_at=_NOW,
    )
    assert aks_show is not None
    assert_valid_topology_hints(aks_show, require_target_root=True)
    aks_idents = extract_node_identities(_find_node(aks_show, "cluster", "rg-k8s/aks-prod"))
    assert ("fqdn", "aks-prod.example.test") in aks_idents
    assert ("fqdn", "aks-prod.privatelink.example.test") in aks_idents

    vnet_list = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.network.vnet.list"),
        target,
        {
            "value": [
                {
                    "name": "vnet-prod",
                    "id": vnet_arm_id,
                    "resource_group": "rg-net",
                    "address_prefixes": ["10.50.0.0/16"],
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert vnet_list is not None
    assert_valid_topology_hints(vnet_list, require_target_root=True)
    assert ("network", "rg-net/vnet-prod") in _node_set(vnet_list)

    vnet_show = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.network.vnet.show"),
        target,
        {
            "name": "vnet-prod",
            "resource_group": "rg-net",
            "subnets": [{"name": "snet-aks", "address_prefixes": ["10.50.1.0/24"]}],
        },
        discovered_at=_NOW,
    )
    assert vnet_show is not None
    assert_valid_topology_hints(vnet_show, require_target_root=True)
    assert ("subnet", "rg-net/vnet-prod/snet-aks") in _node_set(vnet_show)
    assert (
        "subnet",
        "rg-net/vnet-prod/snet-aks",
        "belongs-to",
        "network",
        "rg-net/vnet-prod",
    ) in _edge_set(vnet_show)

    pip_list = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.network.publicip.list"),
        target,
        {
            "value": [
                {
                    "name": "pip-ingress",
                    "id": pip_arm_id,
                    "resource_group": "rg-net",
                    "ip_address": "198.51.100.10",
                    "dns_fqdn": "ingress.example.test",
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert pip_list is not None
    assert_valid_topology_hints(pip_list, require_target_root=True)
    pip_idents = extract_node_identities(_find_node(pip_list, "vip", "rg-net/pip-ingress"))
    assert ("ip", "198.51.100.10") in pip_idents
    assert ("fqdn", "ingress.example.test") in pip_idents

    lb_list = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.network.lb.list"),
        target,
        {
            "value": [
                {
                    "name": "lb-internal",
                    "id": lb_arm_id,
                    "resource_group": "rg-net",
                    "private_ip_addresses": ["10.50.1.4"],
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert lb_list is not None
    assert_valid_topology_hints(lb_list, require_target_root=True)
    assert ("ip", "10.50.1.4") in extract_node_identities(
        _find_node(lb_list, "load-balancer", "rg-net/lb-internal")
    )

    sa_list = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.storage.account.list"),
        target,
        {
            "value": [
                {
                    "name": "stprodbackups01",
                    "resource_group": "rg-data",
                    "location": "westeurope",
                    "kind": "StorageV2",
                    "sku": "Standard_ZRS",
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert sa_list is not None
    assert_valid_topology_hints(sa_list, require_target_root=True)
    assert ("datastore", "stprodbackups01") in _node_set(sa_list)


def test_azure_same_name_in_two_resource_groups_gives_two_nodes() -> None:
    """Two load balancers named alike in two resource groups stay two nodes."""
    target = _target("azure-prod-sub", "azure", "management.azure.com")
    ids = {
        rg: f"/subscriptions/sub1/resourceGroups/{rg}"
        "/providers/Microsoft.Network/loadBalancers/kubernetes"
        for rg in ("mc_aks-a", "mc_aks-b")
    }
    hints = project_payload_with_rule(
        _rule(AZURE_RULES, "azure.network.lb.list"),
        target,
        {
            "value": [
                {"name": "kubernetes", "id": arm_id, "resource_group": rg}
                for rg, arm_id in ids.items()
            ]
        },
        discovered_at=_NOW,
    )
    assert hints is not None
    assert_valid_topology_hints(hints, require_target_root=True)
    lbs = {node.name: node for node in hints.nodes if node.kind == "load-balancer"}
    assert set(lbs) == {"mc_aks-a/kubernetes", "mc_aks-b/kubernetes"}
    for rg, arm_id in ids.items():
        node = lbs[f"{rg}/kubernetes"]
        assert node.properties["cloud_id"] == arm_id
        assert ("cloud-id", arm_id.lower()) in extract_node_identities(node)
        assert (
            "load-balancer",
            f"{rg}/kubernetes",
            "belongs-to",
            "resource-group",
            rg,
        ) in _edge_set(hints)


def test_gcloud_topology_rules() -> None:
    target = _target("gcp-prod", "gcloud", "googleapis.com")

    inst_hints = project_payload_with_rule(
        _rule(GCLOUD_RULES, "gcloud.compute.instances.list"),
        target,
        {
            "rows": [
                {
                    "zone": "europe-west3-a",
                    "name": "gce-worker-01.example.test",
                    "machine_type": "n2-standard-4",
                    "status": "RUNNING",
                    "internal_ips": ["10.60.0.12"],
                    "external_ips": ["203.0.113.60"],
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert inst_hints is not None
    assert_valid_topology_hints(inst_hints, require_target_root=True)
    vm_idents = extract_node_identities(_find_node(inst_hints, "vm", "gce-worker-01.example.test"))
    assert ("ip", "10.60.0.12") in vm_idents
    assert ("ip", "203.0.113.60") in vm_idents
    assert ("fqdn", "gce-worker-01.example.test") in vm_idents

    net_hints = project_payload_with_rule(
        _rule(GCLOUD_RULES, "gcloud.compute.networks.list"),
        target,
        {"rows": [{"name": "vpc-prod", "routing_mode": "GLOBAL", "mtu": 1460}]},
        discovered_at=_NOW,
    )
    assert net_hints is not None
    assert_valid_topology_hints(net_hints, require_target_root=True)
    assert ("network", "vpc-prod") in _node_set(net_hints)

    sub_hints = project_payload_with_rule(
        _rule(GCLOUD_RULES, "gcloud.compute.subnetworks.list"),
        target,
        {"rows": [{"name": "sub-eu-01", "region": "europe-west3", "cidr_range": "10.60.0.0/20"}]},
        discovered_at=_NOW,
    )
    assert sub_hints is not None
    assert_valid_topology_hints(sub_hints, require_target_root=True)
    assert ("subnet", "europe-west3/sub-eu-01") in _node_set(sub_hints)

    bkt_hints = project_payload_with_rule(
        _rule(GCLOUD_RULES, "gcloud.storage.buckets.read"),
        target,
        {"bucket": "prod-db-backups", "location": "EU", "storage_class": "STANDARD"},
        discovered_at=_NOW,
    )
    assert bkt_hints is not None
    assert_valid_topology_hints(bkt_hints, require_target_root=True)
    assert ("datastore", "prod-db-backups") in _node_set(bkt_hints)

    sa_hints = project_payload_with_rule(
        _rule(GCLOUD_RULES, "gcloud.iam.service_accounts.list"),
        target,
        {
            "rows": [
                {
                    "email": "backup-svc@proj.iam.gserviceaccount.com",
                    "unique_id": "123456789",
                    "disabled": False,
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert sa_hints is not None
    assert_valid_topology_hints(sa_hints, require_target_root=True)
    assert ("principal", "backup-svc@proj.iam.gserviceaccount.com") in _node_set(sa_hints)


def test_postgres_mongodb_and_rabbitmq_topology_rules() -> None:
    # Postgres
    pg_target = _target("pg-primary", "postgres", "pg-01.example.test")
    pg_dbs = project_payload_with_rule(
        _rule(POSTGRES_RULES, "postgres.databases"),
        pg_target,
        {"databases": [{"name": "payments", "owner": "app", "encoding": "UTF8"}]},
        discovered_at=_NOW,
    )
    assert pg_dbs is not None
    assert_valid_topology_hints(pg_dbs, require_target_root=True)
    assert ("database", "payments", "belongs-to", "target", "pg-primary") in _edge_set(pg_dbs)

    pg_repl = project_payload_with_rule(
        _rule(POSTGRES_RULES, "postgres.replication"),
        pg_target,
        {
            "in_recovery": False,
            "standbys": [
                {
                    "application_name": "pg-standby-02.example.test",
                    "client_addr": "10.70.0.22",
                    "state": "streaming",
                    "sync_state": "sync",
                },
                {
                    "application_name": "",
                    "client_addr": "10.70.0.23",
                    "state": "streaming",
                    "sync_state": "async",
                },
                {
                    "application_name": "walreceiver",
                    "client_addr": "10.70.0.24",
                    "state": "streaming",
                    "sync_state": "async",
                },
                {
                    "application_name": "walreceiver",
                    "client_addr": "10.70.0.25",
                    "state": "streaming",
                    "sync_state": "async",
                },
            ],
        },
        discovered_at=_NOW,
    )
    assert pg_repl is not None
    assert_valid_topology_hints(pg_repl, require_target_root=True)
    assert (
        "target",
        "pg-primary",
        "replicates-to",
        "database-replica",
        "pg-standby-02.example.test@10.70.0.22",
    ) in _edge_set(pg_repl)
    assert ("database-replica", "10.70.0.23") in _node_set(pg_repl)
    assert ("database-replica", "walreceiver@10.70.0.24") in _node_set(pg_repl)
    assert ("database-replica", "walreceiver@10.70.0.25") in _node_set(pg_repl)
    pg_idents = extract_node_identities(
        _find_node(pg_repl, "database-replica", "pg-standby-02.example.test@10.70.0.22")
    )
    assert ("ip", "10.70.0.22") in pg_idents
    assert ("fqdn", "pg-standby-02.example.test") in pg_idents
    wal_idents = extract_node_identities(
        _find_node(pg_repl, "database-replica", "walreceiver@10.70.0.24")
    )
    assert ("ip", "10.70.0.24") in wal_idents
    assert ("hostname", "walreceiver") not in wal_idents

    # MongoDB
    mg_target = _target("mongo-rs0", "mongodb", "mongo-01.example.test")
    mg_dbs = project_payload_with_rule(
        _rule(MONGODB_RULES, "mongodb.databases"),
        mg_target,
        {"databases": [{"name": "catalog", "sizeOnDisk": 1048576, "empty": False}]},
        discovered_at=_NOW,
    )
    assert mg_dbs is not None
    assert_valid_topology_hints(mg_dbs, require_target_root=True)
    assert ("database", "catalog") in _node_set(mg_dbs)

    mg_rs = project_payload_with_rule(
        _rule(MONGODB_RULES, "mongodb.replica_status"),
        mg_target,
        {
            "is_replica_set": True,
            "repl_set_status": {
                "set": "rs0",
                "members": [
                    {
                        "name": "mongo-01.example.test:27017",
                        "state": "PRIMARY",
                        "health": 1,
                        "sync_source_host": "",
                    },
                    {
                        "name": "mongo-02.example.test:27017",
                        "state": "SECONDARY",
                        "health": 1,
                        "sync_source_host": "mongo-01.example.test:27017",
                        "lag_seconds": 0.4,
                    },
                ],
            },
        },
        discovered_at=_NOW,
    )
    assert mg_rs is not None
    assert_valid_topology_hints(mg_rs, require_target_root=True)
    assert (
        "node",
        "mongo-01.example.test:27017",
        "replicates-to",
        "node",
        "mongo-02.example.test:27017",
    ) in _edge_set(mg_rs)
    assert ("fqdn", "mongo-02.example.test") in extract_node_identities(
        _find_node(mg_rs, "node", "mongo-02.example.test:27017")
    )

    # RabbitMQ
    rmq_target = _target("rmq-cluster", "rabbitmq", "rmq.example.test")
    for op_id, payload, expected in [
        (
            "rabbitmq.nodes",
            [{"name": "rabbit@rmq-01.example.test", "running": True, "type": "disc"}],
            ("node", "rabbit@rmq-01.example.test"),
        ),
        ("rabbitmq.vhosts", [{"name": "/prod", "tracing": False}], ("vhost", "/prod")),
        (
            "rabbitmq.queues",
            [
                {
                    "name": "orders",
                    "vhost": "/prod",
                    "node": "rabbit@rmq-01.example.test",
                    "state": "running",
                },
                {
                    "name": "default-orders",
                    "vhost": "/",
                    "node": "rabbit@rmq-01.example.test",
                    "state": "running",
                },
            ],
            ("queue", "/prod:orders"),
        ),
        (
            "rabbitmq.exchanges",
            [{"name": "events", "vhost": "/prod", "type": "topic"}],
            ("exchange", "/prod:events"),
        ),
    ]:
        rmq_hints = project_payload_with_rule(
            _rule(RABBITMQ_RULES, op_id), rmq_target, payload, discovered_at=_NOW
        )
        assert rmq_hints is not None
        assert_valid_topology_hints(rmq_hints, require_target_root=True)
        assert expected in _node_set(rmq_hints)
        if op_id == "rabbitmq.queues":
            assert ("queue", "/:default-orders") in _node_set(rmq_hints)
            assert (
                "queue",
                "/prod:orders",
                "runs-on",
                "node",
                "rabbit@rmq-01.example.test",
            ) in _edge_set(rmq_hints)


@pytest.mark.asyncio
async def test_phpipam_freeipa_vault_and_prometheus_rules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # phpIPAM declarative rules + discover_topology
    ipam_target = _target("phpipam-core", "phpipam", "ipam.example.test")
    ipam_sub = project_payload_with_rule(
        _rule(PHPIPAM_RULES, "phpipam.subnet.list"),
        ipam_target,
        {
            "subnets": [
                {
                    "id": 10,
                    "cidr": "10.80.10.0/24",
                    "description": "Prod VLAN 10",
                    "used": 12,
                    "free": 242,
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert ipam_sub is not None
    assert_valid_topology_hints(ipam_sub, require_target_root=True)
    assert ("network", "10.80.10.0/24") in _node_set(ipam_sub)

    ipam_free = project_payload_with_rule(
        _rule(PHPIPAM_RULES, "phpipam.subnet.free_addresses"),
        ipam_target,
        {"subnet_id": 10, "cidr": "10.80.10.0/24", "free_count": 242, "addresses": []},
        discovered_at=_NOW,
    )
    assert ipam_free is not None
    assert_valid_topology_hints(ipam_free, require_target_root=True)

    subnet = Subnet.from_row({"id": 10, "subnet": "10.80.10.0", "mask": "24", "description": "App"})
    assert subnet is not None
    ipam_disc = build_phpipam_topology_hints(
        "phpipam-core",
        [subnet],
        {10: [{"ip": "10.80.10.5", "hostname": "app01.example.test", "mac": "00:50:56:AA:BB:CC"}]},
        target_host="ipam.example.test",
        now=_NOW,
    )
    assert_valid_topology_hints(ipam_disc, require_target_root=True)
    alloc_idents = extract_node_identities(_find_node(ipam_disc, "ip-allocation", "10.80.10.5"))
    assert ("ip", "10.80.10.5") in alloc_idents
    assert ("fqdn", "app01.example.test") in alloc_idents
    assert ("mac", "00:50:56:aa:bb:cc") in alloc_idents

    connector = PhpipamConnector()

    async def fake_api_call(
        _target: Any, _operator: Any, _method: str, path: str, *_args: Any, **_kwargs: Any
    ) -> dict[str, Any]:
        if path.endswith("/addresses/"):
            return {"data": [{"ip": "10.80.10.5", "hostname": "app01.example.test"}]}
        return {"data": [{"id": 10, "subnet": "10.80.10.0", "mask": "24"}]}

    monkeypatch.setattr(connector, "api_call", fake_api_call)
    try:
        discovered = await connector.discover_topology(ipam_target)
    finally:
        await connector.aclose()
    assert_valid_topology_hints(discovered, require_target_root=True)
    assert ("ip-allocation", "10.80.10.5") in _node_set(discovered)

    # FreeIPA
    ipa_target = _target("ipa-prod", "freeipa", "ipa.example.test")
    ipa_hosts = project_payload_with_rule(
        _rule(FREEIPA_RULES, "freeipa.host.list"),
        ipa_target,
        {
            "rows": [
                {
                    "fqdn": ["web01.example.test"],
                    "macaddress": ["00:50:56:11:22:33"],
                    "ip_address": ["10.80.10.20"],
                    "memberof_hostgroup": ["webservers"],
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert ipa_hosts is not None
    assert_valid_topology_hints(ipa_hosts, require_target_root=True)
    host_idents = extract_node_identities(_find_node(ipa_hosts, "host", "web01.example.test"))
    assert ("fqdn", "web01.example.test") in host_idents
    assert ("mac", "00:50:56:11:22:33") in host_idents
    assert ("ip", "10.80.10.20") in host_idents
    assert ("host", "web01.example.test", "belongs-to", "hostgroup", "webservers") in _edge_set(
        ipa_hosts
    )

    ipa_show = project_payload_with_rule(
        _rule(FREEIPA_RULES, "freeipa.host.show"),
        ipa_target,
        {"entry": {"fqdn": ["web01.example.test"], "memberof_hostgroup": ["webservers"]}},
        discovered_at=_NOW,
    )
    assert ipa_show is not None
    assert_valid_topology_hints(ipa_show, require_target_root=True)

    ipa_hg = project_payload_with_rule(
        _rule(FREEIPA_RULES, "freeipa.hostgroup.list"),
        ipa_target,
        {"rows": [{"cn": ["webservers"], "member_host": ["web01.example.test"]}]},
        discovered_at=_NOW,
    )
    assert ipa_hg is not None
    assert_valid_topology_hints(ipa_hg, require_target_root=True)
    assert ("host", "web01.example.test", "belongs-to", "hostgroup", "webservers") in _edge_set(
        ipa_hg
    )

    ipa_hg_show = project_payload_with_rule(
        _rule(FREEIPA_RULES, "freeipa.hostgroup.show"),
        ipa_target,
        {"entry": {"cn": ["webservers"], "member_host": ["web01.example.test"]}},
        discovered_at=_NOW,
    )
    assert ipa_hg_show is not None
    assert_valid_topology_hints(ipa_hg_show, require_target_root=True)

    ipa_hbac = project_payload_with_rule(
        _rule(FREEIPA_RULES, "freeipa.hbacrule.list"),
        ipa_target,
        {
            "rows": [
                {
                    "cn": ["allow-ssh-web"],
                    "ipaenabledflag": ["TRUE"],
                    "memberhost_hostgroup": ["webservers"],
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert ipa_hbac is not None
    assert_valid_topology_hints(ipa_hbac, require_target_root=True)
    assert (
        "access-policy",
        "allow-ssh-web",
        "policy-binds",
        "hostgroup",
        "webservers",
    ) in _edge_set(ipa_hbac)

    # Vault
    v_target = _target("vault-prod", "vault", "vault.example.test")
    v_mounts = project_payload_with_rule(
        _rule(VAULT_RULES, "vault.sys.mounts.list"),
        v_target,
        {
            "mounts": {
                "secret/": {"type": "kv", "accessor": "kv_01", "options": {"version": "2"}},
                "pki/": {"type": "pki", "accessor": "pki_01"},
            }
        },
        discovered_at=_NOW,
    )
    assert v_mounts is not None
    assert_valid_topology_hints(v_mounts, require_target_root=True)
    assert ("vault-mount", "secret/") in _node_set(v_mounts)
    assert ("vault-mount", "pki/") in _node_set(v_mounts)

    v_auth = project_payload_with_rule(
        _rule(VAULT_RULES, "vault.sys.auth.list"),
        v_target,
        {"auth_methods": {"jwt/": {"type": "jwt", "accessor": "auth_jwt_01"}}},
        discovered_at=_NOW,
    )
    assert v_auth is not None
    assert_valid_topology_hints(v_auth, require_target_root=True)
    assert ("auth-method", "jwt/") in _node_set(v_auth)

    v_ha = project_payload_with_rule(
        _rule(VAULT_RULES, "vault.sys.ha_status"),
        v_target,
        {
            "nodes": [
                {
                    "hostname": "vault-0.example.test",
                    "api_address": "https://vault-lb.example.test:8200",
                    "active_node": True,
                    "version": "1.18.2",
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert v_ha is not None
    assert_valid_topology_hints(v_ha, require_target_root=True)
    ha_node = _find_node(v_ha, "node", "vault-0.example.test")
    ha_idents = extract_node_identities(ha_node)
    assert ("fqdn", "vault-0.example.test") in ha_idents
    # api_address stays in properties only so an LB VIP never falsely stitches to the node
    assert ("fqdn", "vault-lb.example.test") not in ha_idents
    assert ha_node.properties["api_address"] == "https://vault-lb.example.test:8200"

    v_raft = project_payload_with_rule(
        _rule(VAULT_RULES, "vault.sys.raft.autopilot_state"),
        v_target,
        {
            "healthy": True,
            "servers": [
                {
                    "id": "vault-0",
                    "name": "vault-0.example.test",
                    "address": "10.90.0.10:8201",
                    "status": "leader",
                    "healthy": True,
                }
            ],
        },
        discovered_at=_NOW,
    )
    assert v_raft is not None
    assert_valid_topology_hints(v_raft, require_target_root=True)
    raft_idents = extract_node_identities(_find_node(v_raft, "node", "vault-0.example.test"))
    assert ("ip", "10.90.0.10") in raft_idents
    assert ("fqdn", "vault-0.example.test") in raft_idents

    # Prometheus
    p_target = _target("prom-prod", "prometheus", "prom.example.test")
    p_hints = project_payload_with_rule(
        _rule(PROMETHEUS_RULES, "prometheus.targets"),
        p_target,
        {
            "target_health": [
                {
                    "health": "up",
                    "job": "node-exporter",
                    "instance": "10.90.0.25:9100",
                    "scrape_pool": "node-exporter",
                    "scrape_url": "http://10.90.0.25:9100/metrics",
                    "has_last_error": False,
                }
            ]
        },
        discovered_at=_NOW,
    )
    assert p_hints is not None
    assert_valid_topology_hints(p_hints, require_target_root=True)
    st_node = _find_node(p_hints, "scrape-target", "node-exporter/10.90.0.25:9100")
    assert ("ip", "10.90.0.25") in extract_node_identities(st_node)
    assert (
        "scrape-target",
        "node-exporter/10.90.0.25:9100",
        "belongs-to",
        "scrape-job",
        "node-exporter",
    ) in _edge_set(p_hints)


@pytest.mark.asyncio
async def test_wave_c_end_to_end_passive_harvest() -> None:
    """Re-registering Prometheus rules harvests live read payloads into graph tables."""
    register_prometheus_rules()
    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    target = Target(
        id=target_id,
        tenant_id=tenant_id,
        name="prom-harvest",
        product="prometheus",
        host="prom.example.test",
        port=9090,
        secret_ref="vault:secret/data/prom",
        auth_model="shared_service_account",
    )
    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"wave-c-{tenant_id.hex[:8]}", name="Wave C"))
        session.add(target)

    op = Operator(
        sub="wave-c-operator",
        raw_jwt="tok",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        in_code_kind="person",
    )
    res = await harvest_read_operation(
        operator=op,
        target=target,
        op_id="prometheus.targets",
        payload={
            "target_health": [
                {
                    "health": "up",
                    "job": "postgres-exporter",
                    "instance": "pg-01.example.test:9187",
                    "scrape_pool": "postgres-exporter",
                    "scrape_url": "http://pg-01.example.test:9187/metrics",
                    "has_last_error": False,
                }
            ]
        },
        audit_id=uuid.uuid4(),
    )
    assert res is not None
    assert res.added_nodes == 3  # target root + scrape-target + scrape-job
    assert res.added_edges == 2


def test_phpipam_populator_respects_estate_graph_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    """PhpipamConnector active discovery is gated behind TOPOLOGY_ESTATE_GRAPH."""
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "false")
    get_settings.cache_clear()
    assert _has_populator(PhpipamConnector) is False

    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    assert _has_populator(PhpipamConnector) is True


@pytest.mark.asyncio
async def test_phpipam_scope_repair_with_switch_off_reads_nothing_from_phpipam(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With TOPOLOGY_ESTATE_GRAPH off, the scope repair makes no phpIPAM call."""
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "false")
    get_settings.cache_clear()
    ipam_target = Target(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        name="phpipam-core",
        product="phpipam",
        host="ipam.example.test",
    )
    connector = PhpipamConnector()
    api_paths: list[str] = []

    async def fake_api_call(
        _target: Any, _operator: Any, _method: str, path: str, *_args: Any, **_kwargs: Any
    ) -> dict[str, Any]:
        api_paths.append(path)
        return {"data": []}

    monkeypatch.setattr(connector, "api_call", fake_api_call)
    stored = TopologyHints(nodes=(), edges=(), discovered_at=_NOW)
    try:
        with (
            patch.object(scope_repair_stage, "resolve_connector", return_value=PhpipamConnector),
            patch.object(
                scope_repair_stage, "get_or_create_connector_instance", return_value=connector
            ),
            patch.object(scope_repair_stage, "forget_target_if_changed", new=AsyncMock()),
            patch.object(
                scope_repair_stage, "_stored_hints", new=AsyncMock(return_value=stored), create=True
            ),
        ):
            without_session = await scope_repair_stage._discover_one(ipam_target)
            assert api_paths == []
            with_session = await scope_repair_stage._discover_one(ipam_target, session=AsyncMock())
    finally:
        await connector.aclose()

    assert api_paths == []
    assert without_session.failure is None
    assert without_session.hints is not None
    assert (without_session.hints.nodes, without_session.hints.edges) == ((), ())
    assert with_session.failure is None
    assert with_session.stored is True
    assert with_session.hints == stored


@pytest.mark.asyncio
async def test_phpipam_discover_topology_fail_closed_supernets_multihomed_and_scrubbing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """phpIPAM discovery skips supernets, keeps multi-homed IPs, scrubs secrets, fails closed."""
    made_up_value = "".join(("abc123", "def456", "ghi789"))
    ipam_target = _target("phpipam-core", "phpipam", "ipam.example.test")

    # 1. Supernet skipped from /addresses/, multi-homed host preserved, secret descriptions scrubbed
    queried_subnet_ids: list[int] = []
    connector = PhpipamConnector()

    async def fake_api_call(
        _target: Any,
        _operator: Any,
        _method: str,
        path: str,
        values: dict[str, object] | None = None,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        if path.endswith("/addresses/"):
            sid = int(str((values or {})["subnet_id"]))
            queried_subnet_ids.append(sid)
            if sid == 101:
                return {
                    "data": [
                        {
                            "ip": "10.80.1.5",
                            "hostname": "db01.example.test",
                            "mac": "00:50:56:AA:BB:01",
                            "description": "password: super-secret-db-pass",
                        }
                    ]
                }
            if sid == 102:
                return {
                    "data": [
                        {
                            "ip": "10.80.2.5",
                            "hostname": "db01.example.test",
                            "mac": "00:50:56:AA:BB:02",
                            "description": f"api_key={made_up_value}",
                        }
                    ]
                }
            raise AssertionError(f"Unexpected subnet address lookup for id={sid}")
        return {
            "data": [
                {
                    "id": 100,
                    "subnet": "10.80.0.0",
                    "mask": "16",
                    "masterSubnetId": "0",
                    "description": "Supernet token: top-secret-tok",
                },
                {
                    "id": 101,
                    "subnet": "10.80.1.0",
                    "mask": "24",
                    "masterSubnetId": "100",
                    "description": "Prod A",
                },
                {
                    "id": 102,
                    "subnet": "10.80.2.0",
                    "mask": "24",
                    "masterSubnetId": "100",
                    "description": "Prod B",
                },
            ]
        }

    monkeypatch.setattr(connector, "api_call", fake_api_call)
    try:
        hints = await connector.discover_topology(ipam_target)
    finally:
        await connector.aclose()

    assert_valid_topology_hints(hints, require_target_root=True)
    # Parent supernet (100) was NOT queried for /addresses/
    assert sorted(queried_subnet_ids) == [101, 102]
    assert ("network", "10.80.0.0/16") in _node_set(hints)
    # Multi-homed host preserves BOTH IP allocations keyed by IP
    assert ("ip-allocation", "10.80.1.5") in _node_set(hints)
    assert ("ip-allocation", "10.80.2.5") in _node_set(hints)
    n1 = _find_node(hints, "ip-allocation", "10.80.1.5")
    n2 = _find_node(hints, "ip-allocation", "10.80.2.5")
    supernet_node = _find_node(hints, "network", "10.80.0.0/16")
    assert "super-secret-db-pass" not in str(n1.properties.get("description", ""))
    assert made_up_value not in str(n2.properties.get("description", ""))
    assert "top-secret-tok" not in str(supernet_node.properties.get("description", ""))

    # 2. Fail closed on 403 / 500 API errors (both /subnets/ and per-subnet /addresses/)
    for status in (403, 500):
        err_conn = PhpipamConnector()

        async def _raise_api_error(*_args: Any, _status: int = status, **_kwargs: Any) -> Any:
            raise PhpipamApiError(f"HTTP {_status}", http_status=_status, upstream_message=None)

        monkeypatch.setattr(err_conn, "api_call", _raise_api_error)
        try:
            with pytest.raises(PhpipamApiError):
                await err_conn.discover_topology(ipam_target)
        finally:
            await err_conn.aclose()

    addr_err_conn = PhpipamConnector()

    async def _raise_on_addresses(
        _target: Any, _operator: Any, _method: str, path: str, *_args: Any, **_kwargs: Any
    ) -> dict[str, Any]:
        if path.endswith("/addresses/"):
            raise PhpipamApiError("HTTP 500", http_status=500, upstream_message="upstream error")
        return {"data": [{"id": 10, "subnet": "10.80.10.0", "mask": "24", "masterSubnetId": "0"}]}

    monkeypatch.setattr(addr_err_conn, "api_call", _raise_on_addresses)
    try:
        with pytest.raises(PhpipamApiError):
            await addr_err_conn.discover_topology(ipam_target)
    finally:
        await addr_err_conn.aclose()

    # 3. Fail closed when leaf subnet count exceeds ceiling (no silent truncation)
    big_conn = PhpipamConnector()

    async def _many_subnets(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {
            "data": [
                {
                    "id": idx + 1,
                    "subnet": f"10.{(idx // 256) % 256}.{idx % 256}.0",
                    "mask": "24",
                    "masterSubnetId": "0",
                }
                for idx in range(_MAX_DISCOVERY_SUBNETS + 1)
            ]
        }

    monkeypatch.setattr(big_conn, "api_call", _many_subnets)
    try:
        with pytest.raises(RuntimeError, match="failing closed"):
            await big_conn.discover_topology(ipam_target)
    finally:
        await big_conn.aclose()


def test_declarative_map_key_field_preserves_outer_key() -> None:
    """Outer map key takes precedence over an inner field with the same name."""
    rule = DeclarativeProjectionRule(
        product="vault",
        op_id_prefix="vault.sys.mounts.list",
        items_path="mounts",
        map_key_field="path",
        node=NodeProjectionSpec(kind="vault-mount", name_path="path"),
    )
    hints = project_payload_with_rule(
        rule,
        _target("vault-prod", "vault"),
        {"mounts": {"secret/": {"path": "clobbered/", "type": "kv"}}},
        discovered_at=_NOW,
    )
    assert hints is not None
    assert ("vault-mount", "secret/") in _node_set(hints)
    assert ("vault-mount", "clobbered/") not in _node_set(hints)


@pytest.mark.asyncio
async def test_vault_ha_and_raft_merge_into_single_node_without_duplicate_fqdn() -> None:
    """Harvesting vault.sys.ha_status and vault.sys.raft.autopilot_state merges into one node."""
    register_vault_rules()
    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    target = Target(
        id=target_id,
        tenant_id=tenant_id,
        name="vault-ha-test",
        product="vault",
        host="vault-lb.example.test",
        port=8200,
        secret_ref="vault:secret/data/vault",
        auth_model="shared_service_account",
    )
    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"vault-ha-{tenant_id.hex[:8]}", name="Vault HA"))
        session.add(target)

    op = Operator(
        sub="vault-operator",
        raw_jwt="tok",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        in_code_kind="person",
    )
    await harvest_read_operation(
        operator=op,
        target=target,
        op_id="vault.sys.ha_status",
        payload={
            "nodes": [
                {
                    "hostname": "vault-0.example.test",
                    "api_address": "https://vault-lb.example.test:8200",
                    "active_node": True,
                    "version": "1.18.2",
                }
            ]
        },
        audit_id=uuid.uuid4(),
    )
    await harvest_read_operation(
        operator=op,
        target=target,
        op_id="vault.sys.raft.autopilot_state",
        payload={
            "healthy": True,
            "servers": [
                {
                    "id": "vault-0",
                    "name": "vault-0.example.test",
                    "address": "10.90.0.10:8201",
                    "status": "leader",
                    "healthy": True,
                }
            ],
        },
        audit_id=uuid.uuid4(),
    )

    async with maker() as session:
        nodes = (
            (
                await session.execute(
                    select(GraphNode).where(
                        GraphNode.tenant_id == tenant_id,
                        GraphNode.kind == "node",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(nodes) == 1
        assert nodes[0].name == "vault-0.example.test"
        assert nodes[0].properties["active_node"] is True
        assert nodes[0].properties["raft_status"] == "leader"

        ident_rows = (
            (
                await session.execute(
                    select(GraphNodeIdentity).where(
                        GraphNodeIdentity.tenant_id == tenant_id,
                        GraphNodeIdentity.node_id == nodes[0].id,
                    )
                )
            )
            .scalars()
            .all()
        )
        ident_pairs = {(r.key_type, r.key_value) for r in ident_rows}
        assert ("fqdn", "vault-0.example.test") in ident_pairs
        assert ("ip", "10.90.0.10") in ident_pairs
        assert ("fqdn", "vault-lb.example.test") not in ident_pairs


@pytest.mark.asyncio
async def test_passive_harvest_scrubs_secrets_in_observe_path() -> None:
    """harvest_read_operation scrubs secrets from harvested properties before DB write."""
    register_phpipam_rules()
    tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()
    target = Target(
        id=target_id,
        tenant_id=tenant_id,
        name="phpipam-scrub-test",
        product="phpipam",
        host="ipam.example.test",
        port=443,
        secret_ref="vault:secret/data/phpipam",
        auth_model="shared_service_account",
    )
    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"scrub-{tenant_id.hex[:8]}", name="Scrub"))
        session.add(target)

    op = Operator(
        sub="scrub-operator",
        raw_jwt="tok",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        in_code_kind="person",
    )
    res = await harvest_read_operation(
        operator=op,
        target=target,
        op_id="phpipam.subnet.list",
        payload={
            "subnets": [
                {
                    "id": 55,
                    "cidr": "10.99.0.0/24",
                    "description": "password: leaked-inline-secret",
                    "used": 1,
                    "free": 253,
                }
            ]
        },
        audit_id=uuid.uuid4(),
    )
    assert res is not None
    assert res.added_nodes == 2  # target root + network

    async with maker() as session:
        net = (
            await session.execute(
                select(GraphNode).where(
                    GraphNode.tenant_id == tenant_id,
                    GraphNode.kind == "network",
                    GraphNode.name == "10.99.0.0/24",
                )
            )
        ).scalar_one()
        assert "leaked-inline-secret" not in str(net.properties.get("description", ""))
        assert "[REDACTED:param_name]" in str(net.properties.get("description", ""))
