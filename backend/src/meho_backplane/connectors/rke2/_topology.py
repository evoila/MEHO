# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`Rke2SshConnector`.

Passively harvests RKE2 cluster nodes (with node IP and node-name FQDN
identities so they auto-stitch onto backing VMware/Proxmox/Hetzner VMs and
hosts) and installed RKE2 systemd services from read-only SSH operations:

* ``rke2.about`` -> ``node`` representing the target node with RKE2 release
  and OS version (``belongs-to`` target).
* ``rke2.node.config.get`` -> enriches the ``node`` with ``node-ip``,
  ``node-external-ip``, and ``node-name`` identities (keeping ``tls-san`` in
  properties only so shared HA API VIP SANs never falsely stitch nodes
  together), and links agent/server nodes to their upstream ``cluster`` URL
  via ``depends-on``. Join tokens and S3 credentials are redacted by the
  handler and never projected.
* ``rke2.node.service.status`` -> ``service`` nodes for installed
  ``rke2-server`` / ``rke2-agent`` units (skipping ``load_state: not-found``
  phantom units) linked via ``runs-on`` to the ``node`` and ``belongs-to``
  the target.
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

TOPOLOGY_RULES: tuple[DeclarativeProjectionRule, ...] = (
    DeclarativeProjectionRule(
        product="rke2",
        op_id_prefix="rke2.about",
        items_path="",
        node=NodeProjectionSpec(
            kind="node",
            name_template="{$target}",
            properties={
                "vendor": "vendor",
                "product": "product",
                "version": "version",
                "node_os": "node_os",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="rke2",
        op_id_prefix="rke2.node.config.get",
        items_path="",
        node=NodeProjectionSpec(
            kind="node",
            name_template="{$target}",
            skip_if_truthy="error",
            properties={
                "node_name": "content.node-name",
                "internal_ip": "content.node-ip",
                "external_ip": "content.node-external-ip",
                "tls_san": "content.tls-san",
                "server_url": "content.server",
                "cluster_cidr": "content.cluster-cidr",
                "service_cidr": "content.service-cidr",
            },
            identities=(
                IdentityProjectionSpec(key_type="ip", path="content.node-ip"),
                IdentityProjectionSpec(key_type="ip", path="content.node-external-ip"),
                IdentityProjectionSpec(key_type="fqdn", path="content.node-name"),
            ),
            edges=(
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
                EdgeProjectionSpec(
                    kind="depends-on",
                    to_kind="cluster",
                    to_name_path="content.server",
                    emit_stub_peer=True,
                ),
            ),
        ),
    ),
    DeclarativeProjectionRule(
        product="rke2",
        op_id_prefix="rke2.node.service.status",
        items_path="units",
        node=NodeProjectionSpec(
            kind="service",
            name_template="{$target}/{unit}",
            exclude_values={"load_state": ("not-found",)},
            properties={
                "unit": "unit",
                "load_state": "load_state",
                "active_state": "active_state",
                "sub_state": "sub_state",
                "restart_count": "restart_count",
            },
            edges=(
                EdgeProjectionSpec(
                    kind="runs-on",
                    to_kind="node",
                    to_name_template="{$target}",
                    emit_stub_peer=True,
                ),
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
            ),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative RKE2 topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
