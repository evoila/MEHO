# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology rules & discovery helper for :class:`PhpipamConnector`.

Passive read harvesting:

* ``phpipam.subnet.list`` -> ``network`` nodes keyed by CIDR (``belongs-to``
  target).
* ``phpipam.subnet.free_addresses`` -> ``network`` node for the queried CIDR
  with free-address metrics (``belongs-to`` target).

Active read-only discovery (:func:`discover_phpipam_topology`):

* Enumerates non-folder subnets (``GET /subnets/``), skips parent/supernet
  containers (identified from ``masterSubnetId``), and reads allocated
  IP/hostname/MAC rows (``GET /subnets/{id}/addresses/``) across all leaf
  subnets with bounded concurrency. Fails closed (raises :class:`RuntimeError`)
  if leaf subnet count exceeds ``_MAX_DISCOVERY_SUBNETS`` rather than storing
  a partial snapshot.
* Emits ``network`` nodes and ``ip-allocation`` nodes keyed by ``ip``
  (preserving multi-homed hosts across subnets) carrying ``ip``,
  ``fqdn``/``hostname``, and ``mac`` identities linked via ``belongs-to``
  to their subnet, with free-text descriptions scrubbed of secrets.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final

from meho_backplane.connectors.phpipam._common import Subnet, as_int, normalize_ip, rows
from meho_backplane.connectors.phpipam._paths import _SUBNETS_PATH
from meho_backplane.connectors.phpipam.reads import _USAGE_CONCURRENCY, used_addresses
from meho_backplane.connectors.schemas import EdgeHint, IdentityHint, NodeHint, TopologyHints
from meho_backplane.operations._secret_values import hide_secret_values
from meho_backplane.redaction import get_default_policy, redact
from meho_backplane.topology.declarative import (
    DeclarativeProjectionRule,
    EdgeProjectionSpec,
    NodeProjectionSpec,
    register_declarative_rules,
)

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.phpipam.connector import PhpipamConnector
    from meho_backplane.connectors.phpipam.session import PhpipamTargetLike

__all__ = [
    "TOPOLOGY_RULES",
    "build_phpipam_topology_hints",
    "discover_phpipam_topology",
    "register_topology_rules",
]

_MAX_DISCOVERY_SUBNETS: Final[int] = 200
_DISCOVERY_CONCURRENCY: Final[int] = _USAGE_CONCURRENCY


def _scrub_description(value: str | None) -> str | None:
    """Scrub accidental secrets from a free-text phpIPAM description."""
    if not value:
        return None
    hidden = hide_secret_values("", {"description": value})
    text = str(hidden["description"]) if isinstance(hidden, dict) else value
    redacted = redact(text, get_default_policy()).redacted
    return str(redacted) if redacted is not None else None


TOPOLOGY_RULES: tuple[DeclarativeProjectionRule, ...] = (
    DeclarativeProjectionRule(
        product="phpipam",
        op_id_prefix="phpipam.subnet.list",
        items_path="subnets",
        node=NodeProjectionSpec(
            kind="network",
            name_path="cidr",
            properties={
                "subnet_id": "id",
                "cidr": "cidr",
                "description": "description",
                "section_id": "section_id",
                "is_full": "is_full",
                "used": "used",
                "free": "free",
                "max_hosts": "max_hosts",
                "used_percent": "used_percent",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
    DeclarativeProjectionRule(
        product="phpipam",
        op_id_prefix="phpipam.subnet.free_addresses",
        items_path="",
        node=NodeProjectionSpec(
            kind="network",
            name_path="cidr",
            properties={
                "subnet_id": "subnet_id",
                "cidr": "cidr",
                "description": "description",
                "is_full": "is_full",
                "free_count": "free_count",
            },
            edges=(EdgeProjectionSpec(kind="belongs-to", to_target_root=True),),
        ),
    ),
)


def build_phpipam_topology_hints(
    target_name: str,
    subnets: list[Subnet],
    addresses_by_subnet: Mapping[int, list[dict[str, Any]]] | None = None,
    *,
    target_host: str | None = None,
    now: datetime | None = None,
) -> TopologyHints:
    """Build :class:`TopologyHints` from phpIPAM subnets and allocated IP rows."""
    discovered_at = datetime.now(UTC) if now is None else now
    nodes: dict[tuple[str, str], NodeHint] = {}
    edges: dict[tuple[str, str, str, str, str], EdgeHint] = {}

    def add_node(
        kind: str,
        name: str,
        properties: dict[str, Any] | None = None,
        identities: tuple[IdentityHint, ...] = (),
    ) -> None:
        nodes.setdefault(
            (kind, name),
            NodeHint(kind=kind, name=name, properties=properties or {}, identities=identities),
        )

    def add_edge(from_kind: str, from_name: str, kind: str, to_kind: str, to_name: str) -> None:
        if (from_kind, from_name) == (to_kind, to_name):
            return
        ekey = (from_kind, from_name, to_kind, to_name, kind)
        edges.setdefault(
            ekey,
            EdgeHint(
                from_kind=from_kind,
                from_name=from_name,
                to_kind=to_kind,
                to_name=to_name,
                kind=kind,
            ),
        )

    target_props: dict[str, Any] = {"vendor": "phpipam", "product": "phpipam"}
    if target_host:
        target_props["host"] = target_host
    add_node("target", target_name, target_props)

    for subnet in subnets:
        if subnet.is_folder or not subnet.cidr:
            continue
        sub_props: dict[str, Any] = {
            "subnet_id": subnet.id,
            "cidr": subnet.cidr,
            "is_full": subnet.is_full,
        }
        scrubbed_sub_desc = _scrub_description(subnet.description)
        if scrubbed_sub_desc:
            sub_props["description"] = scrubbed_sub_desc
        if subnet.section_id is not None:
            sub_props["section_id"] = subnet.section_id
        add_node("network", subnet.cidr, sub_props)
        add_edge("network", subnet.cidr, "belongs-to", "target", target_name)

        for entry in (addresses_by_subnet or {}).get(subnet.id, ()):
            ip = normalize_ip(entry.get("ip"))
            if not ip:
                continue
            hostname = str(entry.get("hostname") or "").strip()
            mac = str(entry.get("mac") or "").strip()
            desc = _scrub_description(str(entry.get("description") or "").strip())
            node_name = ip
            props: dict[str, Any] = {"ip": ip, "subnet_cidr": subnet.cidr}
            if hostname:
                props["hostname"] = hostname
            if mac:
                props["mac"] = mac
            if desc:
                props["description"] = desc
            idents: list[IdentityHint] = [IdentityHint(key_type="ip", key_value=ip)]
            if hostname:
                idents.append(IdentityHint(key_type="fqdn", key_value=hostname))
            if mac:
                idents.append(IdentityHint(key_type="mac", key_value=mac))
            add_node("ip-allocation", node_name, props, tuple(idents))
            add_edge("ip-allocation", node_name, "belongs-to", "network", subnet.cidr)

    return TopologyHints(
        nodes=tuple(nodes.values()),
        edges=tuple(edges.values()),
        discovered_at=discovered_at,
    )


async def discover_phpipam_topology(
    connector: PhpipamConnector,
    operator: Operator,
    target: PhpipamTargetLike,
    *,
    now: datetime | None = None,
) -> TopologyHints:
    """Read phpIPAM subnets and leaf allocated IP rows via GET calls only (fail-closed)."""
    body = await connector.api_call(target, operator, "GET", _SUBNETS_PATH)
    raw_rows = rows((body or {}).get("data"))
    parent_ids: set[int] = {
        master_id
        for row in raw_rows
        if (master_id := as_int(row.get("masterSubnetId"))) is not None and master_id > 0
    }
    subnets = [
        subnet
        for subnet in (Subnet.from_row(row) for row in raw_rows)
        if subnet is not None and not subnet.is_folder and subnet.network is not None
    ]
    leaf_subnets = [subnet for subnet in subnets if subnet.id not in parent_ids]
    if len(leaf_subnets) > _MAX_DISCOVERY_SUBNETS:
        raise RuntimeError(
            f"phpIPAM target {target.name!r} has {len(leaf_subnets)} leaf subnets, "
            f"exceeding the topology discovery ceiling ({_MAX_DISCOVERY_SUBNETS}); "
            "failing closed to avoid storing a partial snapshot"
        )

    gate = asyncio.Semaphore(_DISCOVERY_CONCURRENCY)

    async def _fetch_addresses(subnet_id: int) -> tuple[int, list[dict[str, Any]]]:
        async with gate:
            return subnet_id, await used_addresses(connector, operator, target, subnet_id)

    address_pairs = await asyncio.gather(*(_fetch_addresses(subnet.id) for subnet in leaf_subnets))
    addresses_by_subnet: dict[int, list[dict[str, Any]]] = dict(address_pairs)
    return build_phpipam_topology_hints(
        target.name,
        subnets,
        addresses_by_subnet,
        target_host=getattr(target, "host", None),
        now=now,
    )


def register_topology_rules() -> int:
    """Register all declarative phpIPAM topology projection rules."""
    return register_declarative_rules(TOPOLOGY_RULES)


register_topology_rules()
