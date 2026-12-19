# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`PrometheusConnector`.

Passively harvests Prometheus scrape targets and scrape jobs from
``prometheus.targets`` responses (augmented with flat ``target_health``
rows by :func:`~meho_backplane.connectors.prometheus.ops_read._augment_target_health`):

* ``prometheus.targets`` -> ``scrape-target`` nodes named
  ``{job}/{instance}`` carrying normalized ``ip``/``fqdn`` identities
  extracted from ``instance`` (``host:port``), linked via ``belongs-to``
  to both the target and its ``scrape-job``.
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
        product="prometheus",
        op_id_prefix="prometheus.targets",
        items_path="target_health",
        node=NodeProjectionSpec(
            kind="scrape-target",
            name_template="{job}/{instance}",
            properties={
                "job": "job",
                "instance": "instance",
                "health": "health",
                "scrape_pool": "scrape_pool",
                "scrape_url": "scrape_url",
                "has_last_error": "has_last_error",
            },
            identities=(IdentityProjectionSpec(key_type="fqdn", path="instance"),),
            edges=(
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
                EdgeProjectionSpec(
                    kind="belongs-to",
                    to_kind="scrape-job",
                    to_name_path="job",
                    emit_stub_peer=True,
                ),
            ),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative Prometheus topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
