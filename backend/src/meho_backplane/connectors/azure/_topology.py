# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`AzureConnector`.

Passively harvests Azure VMs, AKS clusters, VNets/subnets, public IPs,
load balancers, and storage accounts from standard ARM read operations
with canonical ``cloud-id``, ``bios-uuid``, ``ip``, and ``fqdn`` identities:

* ``azure.vm.list`` / ``azure.vm.show`` -> ``vm`` nodes linked to target,
  ``resource-group``, and attached ``volume`` disks.
* ``azure.aks.cluster.list`` / ``azure.aks.cluster.show`` -> ``cluster``
  nodes with ``cloud-id`` and public/private ``fqdn`` identities.
* ``azure.network.vnet.list`` / ``azure.network.vnet.show`` -> ``network``
  and ``subnet`` nodes.
* ``azure.network.publicip.list`` -> ``vip`` nodes with ``ip`` and ``fqdn``
  identities.
* ``azure.network.lb.list`` -> ``load-balancer`` nodes with frontend ``ip``
  identities.
* ``azure.storage.account.list`` -> ``datastore`` nodes (no keys or SAS
  tokens are returned or projected).
"""

from __future__ import annotations

from meho_backplane.topology.declarative import (
    DeclarativeProjectionRule,
    EdgeProjectionSpec,
    IdentityProjectionSpec,
    NodeProjectionSpec,
    register_declarative_rules,
)

__all__ = ["TOPOLOGY_RULES", "register_topology_rules"]

_RG_EDGES: tuple[EdgeProjectionSpec, ...] = (
    EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
    EdgeProjectionSpec(
        kind="belongs-to",
        to_kind="resource-group",
        to_name_path="resource_group",
        emit_stub_peer=True,
    ),
)

TOPOLOGY_RULES: tuple[DeclarativeProjectionRule, ...] = (
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.vm.list",
        items_path="value",
        node=NodeProjectionSpec(
            kind="vm",
            name_template="{resource_group}/{name}",
            name_path="name",
            properties={
                "cloud_id": "id",
                "resource_group": "resource_group",
                "location": "location",
                "size": "size",
                "os_type": "os_type",
                "power_state": "power_state",
                "provisioning_state": "provisioning_state",
                "zones": "zones",
            },
            identities=(IdentityProjectionSpec(key_type="cloud-id", path="id"),),
            edges=_RG_EDGES,
        ),
    ),
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.vm.show",
        items_path="",
        node=NodeProjectionSpec(
            kind="vm",
            name_template="{resource_group}/{name}",
            name_path="name",
            properties={
                "cloud_id": "id",
                "bios_uuid": "vm_id",
                "hostname": "computer_name",
                "resource_group": "resource_group",
                "location": "location",
                "size": "size",
                "os_type": "os_type",
                "os_name": "os_name",
                "power_state": "power_state",
                "provisioning_state": "provisioning_state",
            },
            identities=(
                IdentityProjectionSpec(key_type="cloud-id", path="id"),
                IdentityProjectionSpec(key_type="bios-uuid", path="vm_id"),
                IdentityProjectionSpec(key_type="fqdn", path="computer_name"),
            ),
            edges=(
                *_RG_EDGES,
                EdgeProjectionSpec(
                    kind="mounts",
                    to_kind="volume",
                    to_name_path="os_disk.name",
                    emit_stub_peer=True,
                ),
                EdgeProjectionSpec(
                    kind="mounts",
                    to_kind="volume",
                    to_name_path="data_disks[*].name",
                    emit_stub_peer=True,
                ),
            ),
        ),
    ),
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.aks.cluster.list",
        items_path="value",
        node=NodeProjectionSpec(
            kind="cluster",
            name_template="{resource_group}/{name}",
            name_path="name",
            properties={
                "cloud_id": "id",
                "resource_group": "resource_group",
                "location": "location",
                "kubernetes_version": "kubernetes_version",
                "power_state": "power_state",
                "provisioning_state": "provisioning_state",
                "node_count": "node_count",
                "network_plugin": "network_plugin",
                "private_cluster": "private_cluster",
            },
            identities=(IdentityProjectionSpec(key_type="cloud-id", path="id"),),
            edges=_RG_EDGES,
        ),
    ),
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.aks.cluster.show",
        items_path="",
        node=NodeProjectionSpec(
            kind="cluster",
            name_template="{resource_group}/{name}",
            name_path="name",
            properties={
                "cloud_id": "id",
                "fqdn": "fqdn",
                "private_fqdn": "private_fqdn",
                "resource_group": "resource_group",
                "location": "location",
                "kubernetes_version": "kubernetes_version",
                "power_state": "power_state",
                "node_count": "node_count",
            },
            identities=(
                IdentityProjectionSpec(key_type="cloud-id", path="id"),
                IdentityProjectionSpec(key_type="fqdn", path="fqdn"),
                IdentityProjectionSpec(key_type="fqdn", path="private_fqdn"),
            ),
            edges=_RG_EDGES,
        ),
    ),
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.network.vnet.list",
        items_path="value",
        node=NodeProjectionSpec(
            kind="network",
            name_template="{resource_group}/{name}",
            name_path="name",
            properties={
                "cloud_id": "id",
                "resource_group": "resource_group",
                "location": "location",
                "address_prefixes": "address_prefixes",
                "dns_servers": "dns_servers",
                "subnet_count": "subnet_count",
                "provisioning_state": "provisioning_state",
            },
            identities=(IdentityProjectionSpec(key_type="cloud-id", path="id"),),
            edges=_RG_EDGES,
        ),
    ),
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.network.vnet.show",
        items_path="subnets",
        node=NodeProjectionSpec(
            kind="subnet",
            name_template="{$root.resource_group}/{$root.name}/{name}",
            properties={
                "subnet_name": "name",
                "address_prefixes": "address_prefixes",
                "delegations": "delegations",
            },
            edges=(
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
                EdgeProjectionSpec(
                    kind="belongs-to",
                    to_kind="network",
                    to_name_template="{$root.resource_group}/{$root.name}",
                    emit_stub_peer=True,
                ),
            ),
        ),
    ),
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.network.publicip.list",
        items_path="value",
        node=NodeProjectionSpec(
            kind="vip",
            name_template="{resource_group}/{name}",
            name_path="name",
            properties={
                "cloud_id": "id",
                "ip_address": "ip_address",
                "fqdn": "dns_fqdn",
                "resource_group": "resource_group",
                "location": "location",
                "allocation": "allocation",
                "attached_to": "attached_to",
            },
            identities=(
                IdentityProjectionSpec(key_type="cloud-id", path="id"),
                IdentityProjectionSpec(key_type="ip", path="ip_address"),
                IdentityProjectionSpec(key_type="fqdn", path="dns_fqdn"),
            ),
            edges=_RG_EDGES,
        ),
    ),
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.network.lb.list",
        items_path="value",
        node=NodeProjectionSpec(
            kind="load-balancer",
            name_template="{resource_group}/{name}",
            name_path="name",
            properties={
                "cloud_id": "id",
                "resource_group": "resource_group",
                "location": "location",
                "sku": "sku",
                "vip_ips": "private_ip_addresses",
                "backend_pool_count": "backend_pool_count",
            },
            identities=(
                IdentityProjectionSpec(key_type="cloud-id", path="id"),
                IdentityProjectionSpec(key_type="ip", path="private_ip_addresses[*]"),
            ),
            edges=_RG_EDGES,
        ),
    ),
    DeclarativeProjectionRule(
        product="azure",
        op_id_prefix="azure.storage.account.list",
        items_path="value",
        node=NodeProjectionSpec(
            kind="datastore",
            name_path="name",
            properties={
                "resource_group": "resource_group",
                "location": "location",
                "storage_kind": "kind",
                "sku": "sku",
                "access_tier": "access_tier",
                "public_network_access": "public_network_access",
            },
            edges=_RG_EDGES,
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative Azure topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
