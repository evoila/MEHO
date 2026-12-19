# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`GcloudConnector`.

Passively harvests GCP Compute Engine instances, VPC networks, subnets,
Cloud Storage buckets, and IAM service accounts from standard read
operations:

* ``gcloud.compute.instances.list`` -> ``vm`` nodes with internal/external
  ``ip`` and ``fqdn``/hostname identities (``belongs-to`` target).
* ``gcloud.compute.networks.list`` -> ``network`` nodes (``belongs-to`` target).
* ``gcloud.compute.subnetworks.list`` -> ``subnet`` nodes (``belongs-to`` target).
* ``gcloud.storage.buckets.read`` -> ``datastore`` nodes (``belongs-to`` target).
* ``gcloud.iam.service_accounts.list`` -> ``principal`` nodes (``belongs-to``
  target; never projects key material).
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
        product="gcloud",
        op_id_prefix="gcloud.compute.instances.list",
        items_path="rows",
        node=NodeProjectionSpec(
            kind="vm",
            name_path="name",
            properties={
                "zone": "zone",
                "machine_type": "machine_type",
                "status": "status",
                "internal_ips": "internal_ips",
                "external_ips": "external_ips",
            },
            identities=(
                IdentityProjectionSpec(key_type="ip", path="internal_ips[*]"),
                IdentityProjectionSpec(key_type="ip", path="external_ips[*]"),
                IdentityProjectionSpec(key_type="fqdn", path="name"),
            ),
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="gcloud",
        op_id_prefix="gcloud.compute.networks.list",
        items_path="rows",
        node=NodeProjectionSpec(
            kind="network",
            name_path="name",
            properties={
                "routing_mode": "routing_mode",
                "mtu": "mtu",
                "auto_create_subnetworks": "auto_create_subnetworks",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="gcloud",
        op_id_prefix="gcloud.compute.subnetworks.list",
        items_path="rows",
        node=NodeProjectionSpec(
            kind="subnet",
            name_template="{region}/{name}",
            name_path="name",
            properties={
                "subnet_name": "name",
                "region": "region",
                "cidr_range": "cidr_range",
                "network": "network",
                "purpose": "purpose",
                "private_ip_google_access": "private_ip_google_access",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="gcloud",
        op_id_prefix="gcloud.storage.buckets.read",
        items_path="",
        node=NodeProjectionSpec(
            kind="datastore",
            name_path="bucket",
            properties={
                "location": "location",
                "storage_class": "storage_class",
                "versioning": "versioning",
                "uniform_access": "uniform_access",
                "public_access_prevention": "public_access_prevention",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="gcloud",
        op_id_prefix="gcloud.iam.service_accounts.list",
        items_path="rows",
        node=NodeProjectionSpec(
            kind="principal",
            name_path="email",
            properties={
                "unique_id": "unique_id",
                "display_name": "display_name",
                "disabled": "disabled",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative Google Cloud topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
