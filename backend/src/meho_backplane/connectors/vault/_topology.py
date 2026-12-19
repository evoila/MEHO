# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`VaultConnector`.

Passively harvests HashiCorp Vault / OpenBao secret mounts, auth methods,
and HA / Raft cluster peer nodes from read-only ``vault.sys.*`` operations:

* ``vault.sys.mounts.list`` -> ``vault-mount`` nodes keyed by mount path
  (``belongs-to`` target; metadata only, never secret contents).
* ``vault.sys.auth.list`` -> ``auth-method`` nodes keyed by auth path
  (``belongs-to`` target).
* ``vault.sys.ha_status`` -> ``node`` nodes for HA cluster members with
  ``fqdn`` identity from ``hostname`` (``api_address`` is kept as a property
  only so a shared load-balancer VIP never falsely stitches to the node).
* ``vault.sys.raft.autopilot_state`` -> ``node`` nodes for integrated
  storage Raft peers keyed by ``name`` (falling back to ``id``) so they
  align with ``vault.sys.ha_status`` nodes without creating duplicate
  ``kind="node"`` rows, carrying ``fqdn``/``ip`` identities from ``address``
  and ``name``.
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
        product="vault",
        op_id_prefix="vault.sys.mounts.list",
        items_path="mounts",
        map_key_field="path",
        node=NodeProjectionSpec(
            kind="vault-mount",
            name_path="path",
            properties={
                "mount_type": "type",
                "description": "description",
                "accessor": "accessor",
                "version": "options.version",
                "local": "local",
                "seal_wrap": "seal_wrap",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="vault",
        op_id_prefix="vault.sys.auth.list",
        items_path="auth_methods",
        map_key_field="path",
        node=NodeProjectionSpec(
            kind="auth-method",
            name_path="path",
            properties={
                "auth_type": "type",
                "description": "description",
                "accessor": "accessor",
                "local": "local",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="vault",
        op_id_prefix="vault.sys.ha_status",
        items_path="nodes",
        node=NodeProjectionSpec(
            kind="node",
            name_path="hostname",
            properties={
                "api_address": "api_address",
                "cluster_address": "cluster_address",
                "active_node": "active_node",
                "version": "version",
            },
            identities=(IdentityProjectionSpec(key_type="fqdn", path="hostname"),),
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="vault",
        op_id_prefix="vault.sys.raft.autopilot_state",
        items_path="servers",
        node=NodeProjectionSpec(
            kind="node",
            name_paths=("name", "id"),
            properties={
                "server_id": "id",
                "server_name": "name",
                "address": "address",
                "raft_status": "status",
                "node_status": "node_status",
                "node_type": "node_type",
                "healthy": "healthy",
                "version": "version",
            },
            identities=(
                IdentityProjectionSpec(key_type="fqdn", path="address"),
                IdentityProjectionSpec(key_type="fqdn", path="name"),
            ),
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative Vault topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
