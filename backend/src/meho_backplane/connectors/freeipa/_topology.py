# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection rules for :class:`FreeipaConnector`.

Passively harvests FreeIPA hosts (with FQDN, MAC, and IP identities for
cross-layer stitching), host groups, and HBAC access policies from
standard read operations:

* ``freeipa.host.list`` / ``freeipa.host.show`` -> ``host`` nodes with
  ``fqdn``, ``mac``, and ``ip`` identities, linked via ``belongs-to`` to
  the target and each ``hostgroup`` in ``memberof_hostgroup``.
* ``freeipa.hostgroup.list`` / ``freeipa.hostgroup.show`` -> ``hostgroup``
  nodes linked via ``belongs-to`` target and incoming ``host --belongs-to-->
  hostgroup`` edges for ``member_host``.
* ``freeipa.hbacrule.list`` -> ``access-policy`` nodes linked via
  ``policy-binds`` to target ``host`` and ``hostgroup`` members.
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

_HOST_SPEC = NodeProjectionSpec(
    kind="host",
    name_path="fqdn[*]",
    properties={
        "description": "description[*]",
        "location": "l[*]",
        "os_version": "nsosversion[*]",
        "hardware_platform": "nshardwareplatform[*]",
        "hostgroups": "memberof_hostgroup[*]",
    },
    identities=(
        IdentityProjectionSpec(key_type="fqdn", path="fqdn[*]"),
        IdentityProjectionSpec(key_type="mac", path="macaddress[*]"),
        IdentityProjectionSpec(key_type="ip", path="ip_address[*]"),
    ),
    edges=(
        EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
        EdgeProjectionSpec(
            kind="belongs-to",
            to_kind="hostgroup",
            to_name_path="memberof_hostgroup[*]",
            emit_stub_peer=True,
        ),
    ),
)

_HOSTGROUP_SPEC = NodeProjectionSpec(
    kind="hostgroup",
    name_path="cn[*]",
    properties={
        "description": "description[*]",
    },
    edges=(
        EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
        EdgeProjectionSpec(
            kind="belongs-to",
            to_kind="host",
            to_name_path="member_host[*]",
            direction="incoming",
            emit_stub_peer=True,
        ),
    ),
)

TOPOLOGY_RULES: tuple[DeclarativeProjectionRule, ...] = (
    DeclarativeProjectionRule(
        product="freeipa",
        op_id_prefix="freeipa.host.list",
        items_path="rows",
        node=_HOST_SPEC,
    ),
    DeclarativeProjectionRule(
        product="freeipa",
        op_id_prefix="freeipa.host.show",
        items_path="entry",
        node=_HOST_SPEC,
    ),
    DeclarativeProjectionRule(
        product="freeipa",
        op_id_prefix="freeipa.hostgroup.list",
        items_path="rows",
        node=_HOSTGROUP_SPEC,
    ),
    DeclarativeProjectionRule(
        product="freeipa",
        op_id_prefix="freeipa.hostgroup.show",
        items_path="entry",
        node=_HOSTGROUP_SPEC,
    ),
    DeclarativeProjectionRule(
        product="freeipa",
        op_id_prefix="freeipa.hbacrule.list",
        items_path="rows",
        node=NodeProjectionSpec(
            kind="access-policy",
            name_path="cn[*]",
            properties={
                "description": "description[*]",
                "enabled": "ipaenabledflag[*]",
                "host_category": "hostcategory[*]",
                "user_category": "usercategory[*]",
            },
            edges=(
                EdgeProjectionSpec(kind="belongs-to", to_target_root=True),
                EdgeProjectionSpec(
                    kind="policy-binds",
                    to_kind="host",
                    to_name_path="memberhost_host[*]",
                    emit_stub_peer=True,
                ),
                EdgeProjectionSpec(
                    kind="policy-binds",
                    to_kind="hostgroup",
                    to_name_path="memberhost_hostgroup[*]",
                    emit_stub_peer=True,
                ),
            ),
        ),
    ),
)


def register_topology_rules() -> int:
    """Register all declarative FreeIPA topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
