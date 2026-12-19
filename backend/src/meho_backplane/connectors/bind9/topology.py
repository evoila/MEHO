# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""bind9 on the topology map: the A, AAAA and CNAME records of its zones.

:meth:`Bind9Connector.discover_topology` calls :func:`discover_bind9_topology`.
It runs the same reads as ``bind9.zone.list`` and ``bind9.zone.read``
(``named-checkconf -p``, then ``cat`` of each zone file) and parses them
with the same parsers. It does not run those operations, so no result
limit shortens a zone.

* Only zones that hold data are read: type ``master`` / ``primary`` /
  ``slave`` / ``secondary`` with a ``file``, and not a reverse zone
  (``in-addr.arpa`` / ``ip6.arpa``, which holds no A, AAAA or CNAME
  records a system is named by).
* A relative zone-file path is read under the ``directory`` of the
  ``options`` block, because that is where BIND resolves it. SSH runs
  ``cat`` from the login directory, so the bare path would miss the file.
  Without a ``directory`` option the path is read as it is.
* A zone file the SSH user may not read (``Permission denied``) is
  skipped and named on the target node with reason ``not_allowed``. A
  missing file is skipped with ``file_missing``, and a file that is not
  a text zone file (for example the ``raw`` format of a secondary zone)
  with ``not_text``.
* An answer that is not UTF-8 text comes back from the SSH helper as an
  error, with no exit status. MEHO then reads the exit status of the same
  ``cat`` alone (:func:`_cat_exit_status`): ``0`` is a file that is not
  text (``not_text``), any other status is a failed read (``read_failed``).
* Any other failure (SSH, a failed ``named-checkconf``, another ``cat``
  error) raises, so the refresh stores nothing.
* The refresh keeps the known records of every skipped zone as they are
  (``topology/refresh.py``). A failed read never looks like an empty zone.

The snapshot itself is built by
:func:`~meho_backplane.connectors._shared.dns_topology.build_dns_topology_hints`.
"""

from __future__ import annotations

import posixpath
import re
from typing import TYPE_CHECKING, Any

import dns.exception

from meho_backplane.connectors._shared.dns_topology import (
    DnsRecord,
    DnsZoneSkip,
    build_dns_topology_hints,
)
from meho_backplane.connectors.bind9.ops_zone import parse_named_checkconf_zones, parse_zonefile
from meho_backplane.connectors.schemas import TopologyHints

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.bind9.connector import Bind9Connector

__all__ = [
    "Bind9TopologyReadError",
    "discover_bind9_topology",
    "parse_named_checkconf_directory",
    "zone_file_path",
    "zones_to_read",
]

_SOURCE = "bind9"
_DATA_ZONE_TYPES = frozenset({"master", "primary", "slave", "secondary"})
_REVERSE_SUFFIXES = (".in-addr.arpa", ".ip6.arpa")
_OPTIONS_HEADER_RE = re.compile(r"^\s*options\s*\{\s*$")
_DIRECTORY_RE = re.compile(r'^\s*directory\s+"([^"]+)"\s*;\s*$')


class Bind9TopologyReadError(RuntimeError):
    """A read for the topology map failed, so the refresh stores nothing."""


def zones_to_read(zone_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the zones that hold A, AAAA or CNAME data and have a file."""
    out: list[dict[str, Any]] = []
    for row in zone_rows:
        name = str(row.get("name") or "").rstrip(".").lower()
        if not name or not row.get("file"):
            continue
        if str(row.get("type") or "").lower() not in _DATA_ZONE_TYPES:
            continue
        if name.endswith(_REVERSE_SUFFIXES) or name in ("in-addr.arpa", "ip6.arpa"):
            continue
        out.append(row)
    return out


def parse_named_checkconf_directory(output: str) -> str | None:
    """Return the ``directory`` of the ``options`` block, or ``None`` without one.

    *output* is the stdout of ``named-checkconf -p``. Only the ``options``
    block is searched: a ``directory`` line elsewhere (for example inside a
    ``view``) is not where BIND resolves zone-file paths.
    """
    depth = 0
    in_options = False
    for line in output.splitlines():
        if not in_options:
            if _OPTIONS_HEADER_RE.match(line):
                in_options = True
                depth = 1
            continue
        match = _DIRECTORY_RE.match(line)
        if match:
            return match.group(1)
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            return None
    return None


def zone_file_path(path: str, directory: str | None) -> str:
    """Return the path ``cat`` reads: a relative *path* is under *directory*."""
    if directory is None or posixpath.isabs(path):
        return path
    return posixpath.join(directory, path)


def _skip_reason(stderr: str) -> str | None:
    """Map a failed ``cat`` to a skip reason, or ``None`` when it must fail."""
    text = stderr.lower()
    if "permission denied" in text:
        return "not_allowed"
    if "no such file" in text:
        return "file_missing"
    return None


async def _cat_exit_status(
    connector: Bind9Connector, target: Any, quoted_path: str, operator: Operator
) -> int:
    """The exit status of ``cat`` of the zone file, with its output thrown away."""
    proc = await connector._run_command(
        target, f"cat {quoted_path} > /dev/null 2>&1; echo $?", operator=operator
    )
    text = proc.stdout.strip() if isinstance(proc.stdout, str) else ""
    if not text.isdigit():
        raise Bind9TopologyReadError(
            f"the exit status of reading {quoted_path} is not known ({text[:40]!r})"
        )
    return int(text)


async def _read_zone(
    connector: Bind9Connector,
    target: Any,
    zone: dict[str, Any],
    operator: Operator,
    directory: str | None,
) -> list[DnsRecord] | DnsZoneSkip:
    """Read one zone file; return its records, or why it was skipped."""
    zone_name = str(zone["name"])
    view = zone.get("view")
    path = zone_file_path(str(zone["file"]), directory)
    quoted_path = "'" + path.replace("'", "'\\''") + "'"
    try:
        proc = await connector._run_command(target, f"cat {quoted_path}", operator=operator)
    except UnicodeDecodeError:
        proc = None
    if proc is None:
        # The answer is not UTF-8 text, and the helper gave no exit status.
        status = await _cat_exit_status(connector, target, quoted_path, operator)
        reason = "not_text" if status == 0 else "read_failed"
        return DnsZoneSkip(zone=zone_name, view=view, reason=reason)
    exit_status = getattr(proc, "exit_status", None)
    if exit_status != 0:
        reason = _skip_reason(str(getattr(proc, "stderr", "") or ""))
        if reason is None:
            raise Bind9TopologyReadError(
                f"reading the file of zone {zone_name!r} failed with exit status {exit_status!r}"
            )
        return DnsZoneSkip(zone=zone_name, view=view, reason=reason)
    text = proc.stdout if isinstance(proc.stdout, str) else ""
    origin = zone_name if zone_name.endswith(".") else zone_name + "."
    try:
        rows = parse_zonefile(text, origin=origin)
    except dns.exception.DNSException:
        return DnsZoneSkip(zone=zone_name, view=view, reason="not_text")
    return [
        DnsRecord(
            name=row["name"],
            type=row["type"],
            value=row["rdata"],
            zone=zone_name,
            view=view,
        )
        for row in rows
        if row["type"] in ("A", "AAAA", "CNAME")
    ]


async def discover_bind9_topology(
    connector: Bind9Connector,
    target: Any,
    operator: Operator,
) -> TopologyHints:
    """Read every data zone of *target* and build its topology snapshot."""
    checkconf = await connector._run_command(target, "named-checkconf -p", operator=operator)
    exit_status = getattr(checkconf, "exit_status", None)
    if exit_status != 0:
        raise Bind9TopologyReadError(
            f"named-checkconf -p failed with exit status {exit_status!r}; the zone list is unknown"
        )
    output = checkconf.stdout if isinstance(checkconf.stdout, str) else ""
    directory = parse_named_checkconf_directory(output)
    records: list[DnsRecord] = []
    zones_read: list[tuple[str, str | None]] = []
    skipped: list[DnsZoneSkip] = []
    for zone in zones_to_read(parse_named_checkconf_zones(output)):
        result = await _read_zone(connector, target, zone, operator, directory)
        if isinstance(result, DnsZoneSkip):
            skipped.append(result)
            continue
        zones_read.append((str(zone["name"]), zone.get("view")))
        records.extend(result)
    return build_dns_topology_hints(
        target_name=target.name,
        source=_SOURCE,
        records=records,
        zones_read=zones_read,
        zones_skipped=skipped,
    )
