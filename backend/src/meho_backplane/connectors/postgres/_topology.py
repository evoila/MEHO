# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`PostgresConnector`.

Passively harvests PostgreSQL databases and streaming replication standbys
from read-only catalog operations:

* ``postgres.databases`` -> ``database`` nodes (``belongs-to`` target).
* ``postgres.replication`` -> ``database-replica`` nodes for each standby
  in ``standbys`` with client ``ip`` / ``fqdn`` identities, linked via
  ``target --replicates-to--> database-replica`` and ``belongs-to`` target.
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
        product="postgres",
        op_id_prefix="postgres.databases",
        items_path="databases",
        node=NodeProjectionSpec(
            kind="database",
            name_path="name",
            properties={
                "owner": "owner",
                "encoding": "encoding",
                "allow_connections": "allow_connections",
                "size_bytes": "size_bytes",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="postgres",
        op_id_prefix="postgres.replication",
        items_path="standbys",
        node=NodeProjectionSpec(
            kind="database-replica",
            name_template="{application_name}@{client_addr}",
            name_paths=("client_addr", "application_name"),
            properties={
                "application_name": "application_name",
                "client_addr": "client_addr",
                "state": "state",
                "sync_state": "sync_state",
                "sent_lsn": "sent_lsn",
                "replay_lsn": "replay_lsn",
                "replay_lag": "replay_lag",
            },
            identities=(
                IdentityProjectionSpec(key_type="ip", path="client_addr"),
                IdentityProjectionSpec(
                    key_type="fqdn",
                    path="application_name",
                    exclude_values=("walreceiver",),
                ),
            ),
            edges=(
                EdgeProjectionSpec(
                    kind="replicates-to",
                    to_target_root=True,
                    direction="incoming",
                ),
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
            ),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative PostgreSQL topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
