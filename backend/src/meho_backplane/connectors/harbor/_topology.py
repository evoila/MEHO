# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`HarborConnector`.

Passively harvests Harbor projects, container repositories, and robot
principals from standard read operations:

* ``harbor.project.list`` / ``harbor.project.info`` -> ``project`` nodes
  (``belongs-to`` target).
* ``harbor.repository.list`` / ``harbor.repository.info`` -> ``repository``
  nodes (``belongs-to`` target).
* ``harbor.robot.list`` -> ``principal`` nodes (``belongs-to`` target;
  robot secrets are never exposed on list responses and never projected).
"""

from __future__ import annotations

from meho_backplane.topology.declarative import (
    DeclarativeProjectionRule,
    EdgeProjectionSpec,
    NodeProjectionSpec,
    register_declarative_rules,
)

__all__ = ["TOPOLOGY_RULES", "register_topology_rules"]

_PROJECT_SPEC = NodeProjectionSpec(
    kind="project",
    name_path="name",
    properties={
        "project_id": "project_id",
        "owner_name": "owner_name",
        "repo_count": "repo_count",
        "public": "metadata.public",
        "auto_scan": "metadata.auto_scan",
    },
    edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
)

_REPOSITORY_SPEC = NodeProjectionSpec(
    kind="repository",
    name_path="name",
    properties={
        "repository_id": "id",
        "project_id": "project_id",
        "artifact_count": "artifact_count",
        "pull_count": "pull_count",
        "description": "description",
    },
    edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
)

TOPOLOGY_RULES: tuple[DeclarativeProjectionRule, ...] = (
    DeclarativeProjectionRule(
        product="harbor",
        op_id_prefix="harbor.project.list",
        items_path="",
        node=_PROJECT_SPEC,
    ),
    DeclarativeProjectionRule(
        product="harbor",
        op_id_prefix="harbor.project.info",
        items_path="",
        node=_PROJECT_SPEC,
    ),
    DeclarativeProjectionRule(
        product="harbor",
        op_id_prefix="harbor.repository.list",
        items_path="",
        node=_REPOSITORY_SPEC,
    ),
    DeclarativeProjectionRule(
        product="harbor",
        op_id_prefix="harbor.repository.info",
        items_path="",
        node=_REPOSITORY_SPEC,
    ),
    DeclarativeProjectionRule(
        product="harbor",
        op_id_prefix="harbor.robot.list",
        items_path="",
        node=NodeProjectionSpec(
            kind="principal",
            name_path="name",
            properties={
                "robot_id": "id",
                "level": "level",
                "disabled": "disable",
                "expires_at": "expires_at",
                "namespaces": "permissions[*].namespace",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative Harbor topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
