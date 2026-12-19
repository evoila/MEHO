# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`RabbitMqConnector`.

Passively harvests RabbitMQ cluster nodes, virtual hosts, queues, and
exchanges from standard Management API read operations:

* ``rabbitmq.nodes`` -> ``node`` nodes (``belongs-to`` target).
* ``rabbitmq.vhosts`` -> ``vhost`` nodes (``belongs-to`` target).
* ``rabbitmq.queues`` -> ``queue`` nodes named ``{vhost}:{name}`` linked
  via ``belongs-to`` (``vhost`` + target) and ``runs-on`` (``node``).
* ``rabbitmq.exchanges`` -> ``exchange`` nodes named ``{vhost}:{name}``
  linked via ``belongs-to`` (``vhost`` + target).
"""

from __future__ import annotations

from meho_backplane.topology.declarative import (
    DeclarativeProjectionRule,
    EdgeProjectionSpec,
    NodeProjectionSpec,
    register_declarative_rules,
)

__all__ = ["TOPOLOGY_RULES", "register_topology_rules"]

TOPOLOGY_RULES: tuple[DeclarativeProjectionRule, ...] = (
    DeclarativeProjectionRule(
        product="rabbitmq",
        op_id_prefix="rabbitmq.nodes",
        items_path="",
        node=NodeProjectionSpec(
            kind="node",
            name_path="name",
            properties={
                "running": "running",
                "node_type": "type",
                "erlang_version": "erlang_version",
                "mem_used": "mem_used",
                "fd_used": "fd_used",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="rabbitmq",
        op_id_prefix="rabbitmq.vhosts",
        items_path="",
        node=NodeProjectionSpec(
            kind="vhost",
            name_path="name",
            properties={
                "description": "description",
                "tracing": "tracing",
                "default_queue_type": "default_queue_type",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="rabbitmq",
        op_id_prefix="rabbitmq.queues",
        items_path="",
        node=NodeProjectionSpec(
            kind="queue",
            name_template="{vhost}:{name}",
            properties={
                "queue_name": "name",
                "vhost": "vhost",
                "queue_type": "type",
                "state": "state",
                "node": "node",
                "messages": "messages",
                "consumers": "consumers",
                "durable": "durable",
            },
            edges=(
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
                EdgeProjectionSpec(
                    kind="belongs-to",
                    to_kind="vhost",
                    to_name_path="vhost",
                    emit_stub_peer=True,
                ),
                EdgeProjectionSpec(
                    kind="runs-on",
                    to_kind="node",
                    to_name_path="node",
                    emit_stub_peer=True,
                ),
            ),
        ),
    ),
    DeclarativeProjectionRule(
        product="rabbitmq",
        op_id_prefix="rabbitmq.exchanges",
        items_path="",
        node=NodeProjectionSpec(
            kind="exchange",
            name_template="{vhost}:{name}",
            properties={
                "exchange_name": "name",
                "vhost": "vhost",
                "exchange_type": "type",
                "durable": "durable",
                "auto_delete": "auto_delete",
            },
            edges=(
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
                EdgeProjectionSpec(
                    kind="belongs-to",
                    to_kind="vhost",
                    to_name_path="vhost",
                    emit_stub_peer=True,
                ),
            ),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative RabbitMQ topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
