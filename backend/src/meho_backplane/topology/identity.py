# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Canonical node identity extraction and DB persistence for Topology.

Every :class:`~meho_backplane.connectors.schemas.NodeHint` can carry explicit
:class:`~meho_backplane.connectors.schemas.IdentityHint` entries *and* standard
well-known property fields (``ip``, ``ip_addresses``, ``mac``, ``fqdn``,
``bios_uuid``, ``hardware_uuid``, ``moid``, ``nsx_id``, ``serial``, etc.).

This module normalizes those keys and maintains ``graph_node_identity`` rows
so cross-connector stitching (``topology/stitch.py``) and agent search
(``query_topology(kind="search")``) can resolve any node by IP, MAC, FQDN, or
hardware UUID in O(1) via ``graph_node_identity_lookup_idx``.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any, Final
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.connectors.schemas import IdentityHint, NodeHint
from meho_backplane.db.models import GraphNodeIdentity

__all__ = [
    "IdentityPair",
    "extract_node_identities",
    "normalize_identity",
    "sync_node_identities",
]

IdentityPair = tuple[str, str]

_MAC_RE = re.compile(r"^[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

#: Property keys mapped onto canonical identity key types.
_IP_PROP_KEYS: Final[tuple[str, ...]] = (
    "ip",
    "ip_address",
    "ip_addresses",
    "management_ip",
    "mgmt_ip",
    "guest_ip",
    "guest_ips",
    "host_ip",
    "internal_ip",
    "external_ip",
    "server_ip",
    "vip_ip",
    "vip_ips",
    "address",
    "addresses",
)
_MAC_PROP_KEYS: Final[tuple[str, ...]] = ("mac", "mac_address", "mac_addresses")
_FQDN_PROP_KEYS: Final[tuple[str, ...]] = (
    "fqdn",
    "dns_name",
    "guest_hostname",
    "hostname",
    "server_name",
)
_UUID_PROP_KEYS: Final[tuple[str, ...]] = (
    "bios_uuid",
    "hardware_uuid",
    "system_uuid",
    "instance_uuid",
)
_SINGLE_PROP_MAP: Final[tuple[tuple[str, str], ...]] = (
    ("moid", "moid"),
    ("nsx_id", "nsx-id"),
    ("serial", "serial"),
    ("serial_number", "serial"),
    ("cloud_id", "cloud-id"),
    ("provider_id", "cloud-id"),
)


def _iter_strings(raw: Any) -> Iterable[str]:
    if isinstance(raw, str):
        yield raw
    elif isinstance(raw, (list, tuple, set)):
        for item in raw:
            if isinstance(item, str):
                yield item


def _extract_endpoint_host(raw: str) -> str:
    """Strip optional URL scheme/path and ``:port`` from an endpoint string."""
    text = raw.strip().lower()
    if not text:
        return ""
    if "://" in text:
        try:
            parsed = urlsplit(text)
            return parsed.hostname or ""
        except ValueError:
            return ""
    if text.startswith("[") and "]" in text:
        bracketed, _, rest = text[1:].partition("]")
        if not rest or (rest.startswith(":") and rest[1:].isdigit()):
            return bracketed
    if text.count(":") == 1:
        host_part, _, port_part = text.partition(":")
        if host_part and port_part.isdigit():
            return host_part
    return text


def _normalize_ip(raw: str) -> str | None:
    text = _extract_endpoint_host(raw)
    if not text:
        return None
    if "/" in text:
        text = text.split("/", 1)[0].strip()
    if "%" in text:
        text = text.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return None
    return str(addr)


def _normalize_mac(raw: str) -> str | None:
    text = raw.strip().lower().replace("-", ":")
    if not _MAC_RE.match(text):
        return None
    if text in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    return text


#: Generic SMBIOS / vendor placeholder serial values that would cause
#: false-positive cross-host stitching if indexed.
_PLACEHOLDER_SERIALS: frozenset[str] = frozenset(
    {
        "0",
        "00000000",
        "default string",
        "n/a",
        "na",
        "none",
        "not specified",
        "system serial number",
        "to be filled by o.e.m.",
        "unknown",
    }
)


def _looks_like_ip(raw: str) -> bool:
    candidate = raw.strip().lower()
    if "/" in candidate:
        candidate = candidate.split("/", 1)[0].strip()
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0].strip()
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def _normalize_fqdn(raw: str) -> tuple[str, str] | None:
    text = _extract_endpoint_host(raw).rstrip(".")
    if not text or len(text) > 255 or " " in text:
        return None
    # Handle any IP literal (including loopback/unspecified/link-local/multicast)
    # strictly as an IP so unroutable IPs never fall through into ``fqdn``.
    if _looks_like_ip(text):
        norm_ip = _normalize_ip(text)
        return ("ip", norm_ip) if norm_ip is not None else None
    if any(ch in text for ch in "/@:*[]") or text in ("localhost", "localhost.localdomain"):
        return None
    key_type = "fqdn" if "." in text else "hostname"
    return (key_type, text)


def _normalize_uuid(raw: str) -> str | None:
    text = raw.strip().lower()
    # Normalize space-delimited SMBIOS UUIDs (e.g. VMware "42 2e ... - ...")
    compact = re.sub(r"[\s-]+", "", text)
    if len(compact) == 32 and re.fullmatch(r"[0-9a-f]{32}", compact):
        text = f"{compact[0:8]}-{compact[8:12]}-{compact[12:16]}-{compact[16:20]}-{compact[20:32]}"
    if not _UUID_RE.match(text):
        return None
    if text == "00000000-0000-0000-0000-000000000000":
        return None
    return text


def normalize_identity(key_type: str, key_value: str) -> IdentityPair | None:
    """Normalize one ``(key_type, key_value)`` pair, or return ``None`` if unusable."""
    kt = key_type.strip().lower()
    kv = key_value.strip()
    if not kt or not kv or len(kv) > 255:
        return None
    if kt == "ip":
        norm = _normalize_ip(kv)
        return ("ip", norm) if norm else None
    if kt == "mac":
        norm = _normalize_mac(kv)
        return ("mac", norm) if norm else None
    if kt in ("fqdn", "hostname"):
        return _normalize_fqdn(kv)
    if kt in ("bios-uuid", "hardware-uuid", "instance-uuid"):
        norm = _normalize_uuid(kv)
        return ("bios-uuid", norm) if norm else None
    if kt == "serial":
        low = kv.lower()
        if low in _PLACEHOLDER_SERIALS or set(low) <= {"0", "-", "x"}:
            return None
        return ("serial", low)
    return (kt, kv.lower())


def extract_node_identities(
    hint: NodeHint | None = None,
    *,
    properties: Mapping[str, Any] | None = None,
    explicit: Iterable[IdentityHint] = (),
    target_host: str | None = None,
) -> set[IdentityPair]:
    """Extract a deduplicated set of normalized ``(key_type, key_value)`` pairs."""
    pairs: set[IdentityPair] = set()
    props = hint.properties if hint is not None else (properties or {})
    explicit_items = hint.identities if hint is not None else explicit

    for item in explicit_items:
        norm = normalize_identity(item.key_type, item.key_value)
        if norm is not None:
            pairs.add(norm)

    for key in _IP_PROP_KEYS:
        for raw in _iter_strings(props.get(key)):
            norm = normalize_identity("ip", raw)
            if norm is not None:
                pairs.add(norm)

    for key in _MAC_PROP_KEYS:
        for raw in _iter_strings(props.get(key)):
            norm = normalize_identity("mac", raw)
            if norm is not None:
                pairs.add(norm)

    for key in _FQDN_PROP_KEYS:
        for raw in _iter_strings(props.get(key)):
            norm = normalize_identity("fqdn", raw)
            if norm is not None:
                pairs.add(norm)

    for key in _UUID_PROP_KEYS:
        for raw in _iter_strings(props.get(key)):
            norm = normalize_identity("bios-uuid", raw)
            if norm is not None:
                pairs.add(norm)

    for prop_key, key_type in _SINGLE_PROP_MAP:
        for raw in _iter_strings(props.get(prop_key)):
            norm = normalize_identity(key_type, raw)
            if norm is not None:
                pairs.add(norm)
            if prop_key == "provider_id" and raw.lower().startswith("vsphere://"):
                vs_uuid = normalize_identity("bios-uuid", raw.split("://", 1)[1])
                if vs_uuid is not None:
                    pairs.add(vs_uuid)

    if target_host:
        norm = normalize_identity("fqdn", target_host)
        if norm is not None:
            pairs.add(norm)

    return pairs


async def sync_node_identities(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    node_identities: Mapping[uuid.UUID, set[IdentityPair]],
    now: datetime,
    prune_missing: bool = True,
) -> int:
    """Upsert ``graph_node_identity`` rows for a batch of nodes in one round-trip.

    When *prune_missing* is ``True`` (full refresh), stale identity rows no
    longer observed on a node are removed. When ``False`` (incremental read
    observation), new identities are merged without pruning existing keys.
    """
    if not node_identities:
        return 0
    node_ids = list(node_identities.keys())
    existing_rows = (
        (
            await session.execute(
                select(GraphNodeIdentity).where(
                    GraphNodeIdentity.tenant_id == tenant_id,
                    GraphNodeIdentity.node_id.in_(node_ids),
                )
            )
        )
        .scalars()
        .all()
    )

    existing_by_key: dict[tuple[uuid.UUID, str, str], GraphNodeIdentity] = {
        (row.node_id, row.key_type, row.key_value): row for row in existing_rows
    }

    written = 0
    desired_keys: set[tuple[uuid.UUID, str, str]] = set()
    for node_id, pairs in node_identities.items():
        for key_type, key_value in pairs:
            k = (node_id, key_type, key_value)
            desired_keys.add(k)
            row = existing_by_key.get(k)
            if row is None:
                session.add(
                    GraphNodeIdentity(
                        id=uuid.uuid4(),
                        tenant_id=tenant_id,
                        node_id=node_id,
                        key_type=key_type,
                        key_value=key_value,
                        last_seen=now,
                    )
                )
                written += 1
            else:
                row.last_seen = now

    if prune_missing:
        for k, row in existing_by_key.items():
            if k not in desired_keys:
                await session.delete(row)

    return written
