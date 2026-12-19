# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`ArgoCdConnector`.

Passively harvests GitOps applications, AppProjects, destination clusters,
and configured repositories whenever operators or agents invoke standard
ArgoCD read operations:

* ``argocd.app.list`` / ``argocd.app.get`` -> ``application`` nodes linked
  via ``belongs-to`` (target + ``project``) and ``depends-on`` (destination
  ``cluster`` + source ``repository``).
* ``argocd.appproject.list`` -> ``project`` nodes (``belongs-to`` target).
* ``argocd.cluster.list`` -> ``cluster`` nodes with FQDN/IP identity from
  the API server URL (``belongs-to`` target; credential ``config`` is
  stripped by the handler and never projected).
* ``argocd.repo.list`` -> ``repository`` nodes (``belongs-to`` target; no
  credential fields projected).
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

_APP_EDGES: tuple[EdgeProjectionSpec, ...] = (
    EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
    EdgeProjectionSpec(
        kind="belongs-to",
        to_kind="project",
        to_name_path="spec.project",
        emit_stub_peer=True,
    ),
    EdgeProjectionSpec(
        kind="depends-on",
        to_kind="cluster",
        to_name_path="spec.destination.server",
        emit_stub_peer=True,
    ),
    EdgeProjectionSpec(
        kind="depends-on",
        to_kind="repository",
        to_name_path="spec.source.repoURL",
        emit_stub_peer=True,
    ),
)

TOPOLOGY_RULES: tuple[DeclarativeProjectionRule, ...] = (
    DeclarativeProjectionRule(
        product="argocd",
        op_id_prefix="argocd.app.list",
        items_path="items",
        node=NodeProjectionSpec(
            kind="application",
            name_path="metadata.name",
            properties={
                "project": "spec.project",
                "repo_url": "spec.source.repoURL",
                "target_revision": "spec.source.targetRevision",
                "path": "spec.source.path",
                "dest_server": "spec.destination.server",
                "dest_namespace": "spec.destination.namespace",
                "sync_status": "sync_status",
                "health_status": "health_status",
            },
            edges=_APP_EDGES,
        ),
    ),
    DeclarativeProjectionRule(
        product="argocd",
        op_id_prefix="argocd.app.get",
        items_path="",
        node=NodeProjectionSpec(
            kind="application",
            name_path="metadata.name",
            properties={
                "project": "spec.project",
                "repo_url": "spec.source.repoURL",
                "target_revision": "spec.source.targetRevision",
                "path": "spec.source.path",
                "dest_server": "spec.destination.server",
                "dest_namespace": "spec.destination.namespace",
                "sync_status": "status.sync.status",
                "health_status": "status.health.status",
            },
            edges=_APP_EDGES,
        ),
    ),
    DeclarativeProjectionRule(
        product="argocd",
        op_id_prefix="argocd.appproject.list",
        items_path="items",
        node=NodeProjectionSpec(
            kind="project",
            name_path="metadata.name",
            properties={
                "description": "spec.description",
                "source_repos": "spec.sourceRepos",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="argocd",
        op_id_prefix="argocd.cluster.list",
        items_path="items",
        node=NodeProjectionSpec(
            kind="cluster",
            name_path="server",
            properties={
                "cluster_name": "name",
                "server_url": "server",
                "server_version": "serverVersion",
                "connection_status": "connectionState.status",
                "applications_count": "info.applicationsCount",
            },
            identities=(
                IdentityProjectionSpec(
                    key_type="fqdn",
                    path="server",
                    exclude_values=(
                        "kubernetes.default.svc",
                        "kubernetes.default.svc.cluster.local",
                    ),
                ),
            ),
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="argocd",
        op_id_prefix="argocd.repo.list",
        items_path="items",
        node=NodeProjectionSpec(
            kind="repository",
            name_path="repo",
            properties={
                "repo_type": "type",
                "repo_name": "name",
                "connection_status": "connectionState.status",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative ArgoCD topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
