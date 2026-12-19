# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`MongoDbConnector`.

Passively harvests MongoDB databases and replica-set members from
read-only command operations:

* ``mongodb.databases`` -> ``database`` nodes (``belongs-to`` target).
* ``mongodb.replica_status`` -> ``node`` entries from
  ``repl_set_status.members`` with ``fqdn`` / ``ip`` identities derived
  from ``host:port`` member names, linked via ``belongs-to`` target and
  ``sync_source --replicates-to--> member`` edges.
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
        product="mongodb",
        op_id_prefix="mongodb.databases",
        items_path="databases",
        node=NodeProjectionSpec(
            kind="database",
            name_path="name",
            properties={
                "size_on_disk": "sizeOnDisk",
                "empty": "empty",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="mongodb",
        op_id_prefix="mongodb.replica_status",
        items_path="repl_set_status.members",
        node=NodeProjectionSpec(
            kind="node",
            name_path="name",
            properties={
                "state": "state",
                "health": "health",
                "uptime": "uptime",
                "sync_source_host": "sync_source_host",
                "lag_seconds": "lag_seconds",
            },
            identities=(IdentityProjectionSpec(key_type="fqdn", path="name"),),
            edges=(
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
                EdgeProjectionSpec(
                    kind="replicates-to",
                    to_kind="node",
                    to_name_path="sync_source_host",
                    direction="incoming",
                    emit_stub_peer=True,
                ),
            ),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative MongoDB topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
