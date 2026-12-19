# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""SSRF destination guard for operator-registered targets.

A :class:`~meho_backplane.targets.schemas.TargetCreate` /
:class:`~meho_backplane.targets.schemas.TargetUpdate` body names the
``host`` (and optionally ``fqdn``) the connector transport will later
dial with an operator-forwarded, Vault-resolved credential attached.
Without a destination screen, anything that can drive the create/update
API can point a target at ``127.0.0.1``, RFC 1918 space,
``169.254.169.254`` (cloud metadata), or their IPv6 analogues and have
the backplane deliver a credential there — the classic server-side
request forgery shape (OWASP SSRF Prevention Cheat Sheet).

This module is the single guard both enforcement layers share:

* **Create/update time** — the schema validators call
  :func:`assert_public_destination` so a non-public destination is a
  structured 422 at the API boundary (best-effort early feedback).
* **Connect time** — ``HttpConnector._http_client`` calls
  :func:`assert_public_destination_async` immediately before the pooled
  client is built/served, re-resolving the stored literal. This is the
  *enforcement* point: a DNS answer that changed after create (rebind),
  or a hostname that was unresolvable at create time, is caught here on
  every dispatch.

The rejection classes extend the existing spec-fetch guard at
``operations/ingest/openapi.py`` (``_assert_fetchable_remote_url``):
anything that is not globally routable (:mod:`ipaddress`
``not is_global`` — which adds carrier-grade NAT ``100.64.0.0/10``)
plus the explicit ``is_private`` / ``is_loopback`` / ``is_link_local``
/ ``is_reserved`` / ``is_multicast`` / ``is_unspecified`` union —
covering at minimum ``127.0.0.0/8``, ``10.0.0.0/8``,
``172.16.0.0/12``, ``192.168.0.0/16``, ``169.254.0.0/16``,
``100.64.0.0/10``, ``::1``, ``fc00::/7``, ``fe80::/10`` (see
:func:`_is_blocked` for why the union stays alongside ``is_global``).
That guard is a different sink and is deliberately not
modified or reused directly (it fails closed on unresolvable hostnames
and rejects with an ingest-specific error type); the *pattern* is
shared.

**Allowlist override.** MEHO is an on-prem product — operators
legitimately register vCenter/Harbor/NSX targets on RFC 1918 space. The
guard is therefore overridable via a single env var,
:data:`TARGET_SSRF_ALLOWLIST_ENV` (``MEHO_TARGET_SSRF_ALLOWLIST``): a
comma-separated list of CIDR ranges, bare IPs, and/or hostname literals.
An address inside an allowlisted range (or an address of a hostname named
verbatim, unless it is in a protected range, see "Protected ranges" below)
is accepted even though it is non-public; everything else stays blocked, so
a deployment can opt its LAN back in without disabling the guard
globally. There is deliberately no weighting/DSL beyond this — the
simplest override that preserves the security property.

An entry can also carry a port: ``host.name:8443``, ``10.1.2.3:8443`` or
``[fd00::5]:8443``. Such an entry admits that destination **only on that
port**; a bare entry still admits every port. A port is checked only when
the caller knows it (the HTTP dial path and a port embedded in the stored
host do); where no port is known, a port entry does not match the dial.
A driver that dials only the checked address on its own port (SSH, the
database drivers) is checked on that port, never on a port in the host.

**Protected ranges.** A listed host name is still looked up, and every
address it resolves to is checked. The name admits a non-public address,
because admitting it is what listing the name is for, but never one in
a protected range: loopback, ``0.0.0.0/8``, link-local (and their IPv6
forms), plus the ranges in :data:`TARGET_SSRF_PROTECTED_RANGES_ENV` (the
pod range and the service range of MEHO's own cluster). Inside a
Kubernetes pod a short name is looked up in the cluster's DNS first, so
a listed name could otherwise point to MEHO's own database, password
safe or Kubernetes API. The protected check of a listed name comes
first: a listed range that holds the address, or a public address, does
not admit it. The connection then uses the checked addresses, as it does
for a name that is not listed. For an address entered directly and for
a name that is not listed, ranges and addresses in the list work as
before.

**Fail-open on unresolvable hostnames — by design.** A hostname that
does not resolve is allowed through at both layers: at create time the
backplane may simply not share the target's resolver view (split-horizon
DNS is normal on-prem), and at connect time httpx's own resolution fails
the dispatch naturally with a DNS error. The security property is not
weakened: the moment such a name *does* resolve, the connect-time
re-check screens the answer before any request is issued.

**No topology oracle.** The rejection message never echoes the resolved
address(es) — a caller probing hostnames through the create API must not
be able to use the guard as an internal-DNS oracle. The message names
only the env-var remediation. The refusal of a listed name names the
protected range it points into, never the address.

**Screen what you dial.** The transport composes its base URL as
``https://{host}`` (``HttpConnector._base_url``), and httpx *normalizes*
that string — userinfo, an embedded port, a path, query, or fragment
inside the stored value are parsed out as URL structure, so the address
the socket reaches is ``httpx.URL(...).host``, never the raw string.
The guard therefore screens exactly that normalized host at both
layers (see :func:`_dialed_host`): values carrying credentials, a
query, or a fragment are refused outright (no supported target shape
uses them), while path- and port-bearing values — the GitHub
connector documents ``owner/repo`` / ``api.github.com/repos/owner/repo``
``host`` shapes as an operator-facing contract — are retained but
screened on the host component they actually dial.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import urllib.parse
from typing import Final, NamedTuple

import httpx

from meho_backplane.input_refusal import FixedMessageError

__all__ = [
    "TARGET_NETWORKS_COMMAND",
    "TARGET_SSRF_ALLOWLIST_ENV",
    "TARGET_SSRF_PROTECTED_RANGES_ENV",
    "TargetDestinationBlockedError",
    "assert_public_destination",
    "assert_public_destination_async",
    "assert_public_destination_without_dns",
    "is_allowlisted",
    "screen_and_resolve",
]

#: Env var holding the operator-configured destination allowlist:
#: comma-separated CIDR ranges (``10.0.0.0/8``), bare IPs
#: (``192.168.7.10``), and/or hostname literals
#: (``harbor.example.test``). Unset/empty = no exemptions (guard fully
#: on). Read per call — no process-lifetime cache — so tests and
#: hot-reconfigured deployments see the current value without a
#: cache-clear hook.
TARGET_SSRF_ALLOWLIST_ENV: Final[str] = "MEHO_TARGET_SSRF_ALLOWLIST"

#: The command that sets :data:`TARGET_SSRF_ALLOWLIST_ENV` on a Linux
#: server install (install form 2), where the admin never sets an env var.
#: Its list takes only IPv4 ranges and addresses, no host names, and it
#: replaces the whole list (``deploy/linux-server/lib/targets.sh``). The
#: backend does not know its install form, so a refusal names both ways.
TARGET_NETWORKS_COMMAND: Final[str] = "sudo meho-host target-networks <list>"

#: Env var holding more ranges that a listed host name never admits:
#: comma-separated CIDR ranges and/or bare IPs, normally the pod range and
#: the service range of the cluster MEHO runs in. They come on top of
#: :data:`_FIXED_PROTECTED_RANGES`. Unset/empty = only the fixed ranges.
#: Read per call, like the allowlist.
TARGET_SSRF_PROTECTED_RANGES_ENV: Final[str] = "MEHO_TARGET_SSRF_PROTECTED_RANGES"

#: Protected ranges, each with the word the refusal names it by.
type _ProtectedRanges = tuple[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str], ...]

#: The ranges a listed host name never admits on any deployment: the
#: addresses of the MEHO pod itself (loopback, and "this host", which also
#: reaches the pod's own ports) and link-local (a cloud's metadata service).
_FIXED_PROTECTED_RANGES: Final[_ProtectedRanges] = (
    (ipaddress.ip_network("127.0.0.0/8"), "loopback"),
    (ipaddress.ip_network("::1/128"), "loopback"),
    (ipaddress.ip_network("0.0.0.0/8"), "this host"),
    (ipaddress.ip_network("::/128"), "this host"),
    (ipaddress.ip_network("169.254.0.0/16"), "link-local"),
    (ipaddress.ip_network("fe80::/10"), "link-local"),
)

_REMEDIATION: Final[str] = (
    "if this is a trusted internal destination on this deployment, add "
    f"its address range or hostname to {TARGET_SSRF_ALLOWLIST_ENV}; on a "
    f"Linux server install, add its address range with {TARGET_NETWORKS_COMMAND}, "
    "which replaces the whole list"
)


class TargetDestinationBlockedError(FixedMessageError):
    """A target destination is (or resolves to) a non-public address.

    Its message is fixed text, so a refusal keeps it. Subclasses
    :class:`ValueError` (through :class:`FixedMessageError`) so the schema validators can let it
    propagate straight into pydantic's validation machinery — FastAPI
    renders it as a structured 422. The connect path catches it
    explicitly and re-raises as a transport-level error (see
    ``HttpConnector._http_client``).
    """


class _Allowlist(NamedTuple):
    """The parsed :data:`TARGET_SSRF_ALLOWLIST_ENV`.

    ``networks`` / ``hostnames`` are bare entries (any port). The
    ``pinned_*`` fields hold entries written with a port; they admit a
    destination only on that port.
    """

    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    hostnames: frozenset[str]
    pinned_networks: tuple[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, int], ...]
    pinned_hostnames: frozenset[tuple[str, int]]


def _split_port(entry: str) -> tuple[str, int] | None:
    """Split ``host:port`` / ``[v6]:port`` into ``(host, port)``, else ``None``.

    A bare IPv6 address has many colons and no brackets, so it is not a
    port entry. A port that is not a number from 1 to 65535 raises
    :class:`ValueError`, loud for the same reason a bad CIDR does.
    """
    if entry.startswith("["):
        head, sep, tail = entry.rpartition("]:")
        host = head[1:] if sep else ""
        port_text = tail
    else:
        host, sep, port_text = entry.rpartition(":")
        if ":" in host:
            return None
    if not sep or not host:
        return None
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValueError(
            f"{TARGET_SSRF_ALLOWLIST_ENV} entry {entry!r} has a port that is "
            "not a number from 1 to 65535; fix the deployment configuration"
        )
    return host, int(port_text)


def _parse_allowlist() -> _Allowlist:
    """Parse :data:`TARGET_SSRF_ALLOWLIST_ENV` into networks + hostnames.

    A token containing ``/`` must be a valid CIDR (``strict=False`` so
    ``10.0.0.1/8`` normalises rather than errors); a bare-IP token
    becomes its single-host network. A ``host:port`` token (see
    :func:`_split_port`) is a port entry: its host part is an IP literal
    or a hostname, and it admits that host on that port only. Any other
    token is a hostname literal, matched case-insensitively with a
    trailing dot stripped.
    A malformed CIDR raises :class:`ValueError` naming the offending
    token — loud, because silently dropping an entry would re-block a
    destination the operator explicitly opted in (same fail-fast posture
    as ``VAULT_KV_TENANT_SCOPE_PREFIX`` validation in ``settings.py``).
    """
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    hostnames: set[str] = set()
    pinned_networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, int]] = []
    pinned_hostnames: set[tuple[str, int]] = set()
    for token in os.environ.get(TARGET_SSRF_ALLOWLIST_ENV, "").split(","):
        entry = token.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
            continue
        except ValueError:
            pass
        if "/" in entry:
            raise ValueError(
                f"{TARGET_SSRF_ALLOWLIST_ENV} entry {entry!r} is not a valid "
                "CIDR range; fix the deployment configuration"
            )
        with_port = _split_port(entry)
        if with_port is None:
            hostnames.add(entry.rstrip(".").lower())
            continue
        host, port = with_port
        try:
            pinned_networks.append((ipaddress.ip_network(host, strict=False), port))
        except ValueError:
            pinned_hostnames.add((host.rstrip(".").lower(), port))
    return _Allowlist(
        tuple(networks), frozenset(hostnames), tuple(pinned_networks), frozenset(pinned_hostnames)
    )


def _parse_protected_ranges() -> _ProtectedRanges:
    """The ranges a listed host name never admits, each with its label.

    :data:`_FIXED_PROTECTED_RANGES` plus every entry of
    :data:`TARGET_SSRF_PROTECTED_RANGES_ENV`: a CIDR range (``strict=False``
    so ``10.42.0.5/16`` normalises) or a bare IP. A configured entry is
    labelled by its number in the setting (``entry 2 of ...``), so a
    refusal can name a one-address entry without its address. Any other
    entry raises :class:`ValueError` naming it, loud for the same reason a
    bad allowlist entry is: a dropped entry would quietly open a range the
    deployment closed.
    """
    configured: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    entries = os.environ.get(TARGET_SSRF_PROTECTED_RANGES_ENV, "").split(",")
    for entry in filter(None, (token.strip() for token in entries)):
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"{TARGET_SSRF_PROTECTED_RANGES_ENV} entry {entry!r} is not an IP "
                "range or address; fix the deployment configuration"
            ) from exc
        number = len(configured) + 1
        configured.append((network, f"entry {number} of {TARGET_SSRF_PROTECTED_RANGES_ENV}"))
    return _FIXED_PROTECTED_RANGES + tuple(configured)


def _protected_range_of(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    protected: _ProtectedRanges,
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str] | None:
    """The protected range *addr* falls in, with its label, or ``None``.

    An IPv4-mapped IPv6 address (``::ffff:127.0.0.1``) reaches the IPv4
    address it carries, so it is checked as that address too.
    """
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        candidates.append(addr.ipv4_mapped)
    for network, label in protected:
        if any(candidate in network for candidate in candidates):
            return network, label
    return None


def is_allowlisted(host: str, port: int | None = None) -> bool:
    """True when *host* itself is an exact entry on :data:`TARGET_SSRF_ALLOWLIST_ENV`.

    *host* is a bare host as :func:`urllib.parse.urlsplit` returns it (no
    port, no brackets). Only an exact entry counts:

    * a hostname matches when it is listed verbatim (case-insensitive,
      trailing dot ignored);
    * an IP literal matches when it is listed as a single address: a bare
      IP entry, or a ``/32`` (IPv4) or ``/128`` (IPv6) entry.

    An entry written with a port (``host:8443``) counts only when *port*
    is that port; without a *port* only bare entries count.

    An IP that only falls inside a wider listed range does not count, and
    there is no DNS lookup, so a hostname that merely resolves into a listed
    range does not count either. Callers use this to grant an explicitly
    named host something more than the public-destination screen allows
    (for example, a plain ``http`` corpus endpoint).
    """
    allow = _parse_allowlist()
    candidate = host.strip()
    if not candidate:
        return False
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        name = candidate.rstrip(".").lower()
        return name in allow.hostnames or (
            port is not None and (name, port) in allow.pinned_hostnames
        )
    return any(
        network.prefixlen == network.max_prefixlen and network.network_address == addr
        for network in allow.networks
    ) or (
        port is not None
        and any(
            network.prefixlen == network.max_prefixlen
            and network.network_address == addr
            and pinned_port == port
            for network, pinned_port in allow.pinned_networks
        )
    )


def _is_blocked(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True when *addr* falls in any non-public class the guard rejects.

    ``not addr.is_global`` is the primary predicate — anything the IANA
    special-purpose registries mark non-globally-routable is blocked,
    which covers every explicit class below *plus* carrier-grade NAT
    ``100.64.0.0/10`` (``is_private=False`` yet squarely internal). The
    explicit classes are retained as a union, not replaced, because
    ``is_global`` is not a superset in either family: global-scope
    multicast (IPv4 ``224.0.0.1``, IPv6 ``ff0e::/16``) reports
    ``is_global=True`` and must still be refused as a dial destination.
    """
    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _dialed_host(candidate: str) -> str:
    """Return the exact host httpx will dial for ``https://{candidate}``.

    Thin wrapper over :func:`_dialed_url`; see it for the rules.
    """
    return _dialed_url(candidate).host


def _effective_port(
    candidate: str, port: int | None, *, use_embedded_port: bool = True
) -> int | None:
    """The port a dial of *candidate* uses, or ``None`` when it is not known.

    A port embedded in the stored value wins, because httpx parses it out of
    ``https://{candidate}`` and dials it. Otherwise the caller's *port* is
    used. An unparseable value has no known port (the screen refuses it).

    A driver that is handed only the checked IP address (SSH, the database
    drivers) never dials the embedded port: it dials its own *port*. Such a
    caller passes ``use_embedded_port=False``, and *port* is used as it is.

    httpx drops an explicit ``:443`` from ``https://host:443`` (it is the
    scheme default), so the embedded port is read from the raw value too.
    """
    if not use_embedded_port:
        return port
    try:
        embedded = _dialed_url(candidate).port
    except TargetDestinationBlockedError:
        return port
    if embedded is None:
        try:
            embedded = urllib.parse.urlsplit(f"https://{candidate}").port
        except ValueError:
            embedded = None
    return embedded if embedded is not None else port


def _dialed_url(candidate: str) -> httpx.URL:
    """Return the URL httpx will dial for ``https://{candidate}``.

    Closes the normalize-vs-screen divergence: the transport builds
    ``https://{host}`` and httpx parses URL structure *out of* the
    stored value, so screening the raw string lets a value that carries
    such structure be screened as one thing and dialed as another. This
    helper resolves the value the same way the transport does and hands
    back the host component, so every downstream check (IP-literal
    screen, allowlist match, DNS resolution) operates on the dialed
    host by construction.

    Rejections (all :class:`TargetDestinationBlockedError`, fail-closed):

    * **Unparseable** — a value httpx cannot parse cannot be
      screened-as-dialed (the transport would refuse it at client build
      time too).
    * **Userinfo / query / fragment** — refused outright: no supported
      target ``host`` shape carries them, and they exist only to make a
      stored value read differently from where it dials.

    A path suffix or an embedded port is *not* structurally refused —
    the GitHub connector documents path-bearing ``host`` shapes
    (``owner/repo``, ``api.github.com/repos/owner/repo``) as an
    operator-facing contract — but the value is screened on the host
    component it actually dials, which is the security property.
    """
    try:
        url = httpx.URL(f"https://{candidate}")
    except httpx.InvalidURL as exc:
        raise TargetDestinationBlockedError(
            "target host could not be parsed as a dialable destination; "
            "provide a bare hostname or IP address literal"
        ) from exc
    if not url.host or url.userinfo or url.query or url.fragment:
        raise TargetDestinationBlockedError(
            "target host must not embed URL structure (credentials, query, "
            "or fragment); provide a bare hostname or IP address literal"
        )
    return url


def _resolve_addrs(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Best-effort DNS resolution seam for hostname destinations.

    Module-level function (not inlined) so tests monkeypatch a single
    seam to simulate a hostname resolving into private space without
    real DNS traffic. Unresolvable hostnames return ``[]`` (fail-open —
    see the module docstring for why); a resolved entry that is not a
    parseable IP is skipped rather than fatal, since the remaining
    entries still get screened and the transport can only dial real
    addresses.
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for _family, _type, _proto, _canonname, sockaddr in infos:
        try:
            addrs.append(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue
    return addrs


def _reject_blocked(
    addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    allow: _Allowlist,
    port: int | None,
) -> None:
    """Raise when any address in *addrs* is blocked and not allowlisted.

    A range listed with a port admits an address only when *port* is that
    port; with no known port it admits nothing. The answers of a host name
    that is itself on the allowlist go through :func:`_reject_protected`
    instead.

    The single screening loop shared by :func:`assert_public_destination`
    and :func:`screen_and_resolve`, so the assert-only and
    return-the-addresses entry points can never diverge on which
    destinations they reject. Any blocked, non-allowlisted candidate
    rejects the whole set (the ingest guard's all-or-nothing posture).
    """
    for addr in addrs:
        if not _is_blocked(addr):
            continue
        if any(addr in network for network in allow.networks):
            continue
        if port is not None and any(
            addr in network and pinned_port == port
            for network, pinned_port in allow.pinned_networks
        ):
            continue
        raise TargetDestinationBlockedError(
            "target destination is not a public address; refusing it as a "
            f"server-side request forgery risk ({_REMEDIATION})"
        )


def _reject_protected(
    addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    protected: _ProtectedRanges,
) -> None:
    """Raise when an answer of a listed host name is in a protected range.

    A host name on the allowlist admits every address it resolves to,
    public or private, except one in a protected range (see
    :func:`_parse_protected_ranges`). This check comes first and alone: a
    listed range that holds the address, or a public address, does not
    admit it through a listed name. Any protected answer refuses the whole
    set. The message names the range, never the address: a range of one
    address (``/32``, ``/128``) is named only by its label, because its
    network would be the answer itself.
    """
    for addr in addrs:
        hit = _protected_range_of(addr, protected)
        if hit is not None:
            network, label = hit
            target = (
                f"a protected address ({label})"
                if network.num_addresses == 1
                else f"the protected range {network} ({label})"
            )
            raise TargetDestinationBlockedError(
                f"target host name is on {TARGET_SSRF_ALLOWLIST_ENV}, but it points "
                f"to {target}; a listed name never admits a protected range, so "
                "MEHO refuses it as a server-side request forgery risk (check the "
                "name and its DNS record)"
            )


def _screen(
    host: str, port: int | None = None, *, use_embedded_port: bool = True, resolve: bool = True
) -> list[str] | None:
    """Screen *host* and return the validated addresses it may dial.

    The shared core of both public entry points. *host* may be an
    IPv4/IPv6 literal (bracketed IPv6 URL form accepted) or a hostname.
    IP literals are checked directly. Anything else is first normalized
    to the host httpx will actually dial via :func:`_dialed_host` (values
    embedding credentials, a query, or a fragment are refused outright; a
    path- or port-bearing value is reduced to its dialed host) — so a
    stored value cannot be screened as one destination and dialed as
    another. The dialed host is then re-checked as an IP literal (an
    embedded-port form like ``<ip>:<port>`` normalizes back to a
    screenable literal), and otherwise resolved via :func:`_resolve_addrs`,
    with **every** resolved address screened. A name on the allowlist is
    resolved too: it admits every address it resolves to, except one in a
    protected range (see :func:`_reject_protected`).

    Returns the concrete IP-literal address set a connection may dial, or
    ``None`` when the destination is dialed by name unchanged: an empty
    host or a name that does not resolve, listed or not (fail-open — see
    the module docstring). Raises :class:`TargetDestinationBlockedError`
    on a blocked, non-allowlisted address, on a listed name that points
    into a protected range, on refused URL structure, or on an
    unparseable value. Raises :class:`ValueError` on a malformed
    :data:`TARGET_SSRF_ALLOWLIST_ENV` or
    :data:`TARGET_SSRF_PROTECTED_RANGES_ENV`.

    *port* is the port the caller will dial, when it knows it. A port
    embedded in *host* wins, unless the caller passes
    ``use_embedded_port=False`` (see :func:`_effective_port`). An
    allowlist entry written with a port (``host:8443``) admits the
    destination only on that port, so it never matches while the port is
    unknown.

    With ``resolve=False`` a host name is not looked up: it passes as if
    it did not resolve, and only an IP address is screened.
    """
    candidate = host.strip()
    if not candidate:
        return None
    allow = _parse_allowlist()
    protected = _parse_protected_ranges()
    port = _effective_port(candidate, port, use_embedded_port=use_embedded_port)
    literal = (
        candidate[1:-1] if candidate.startswith("[") and candidate.endswith("]") else candidate
    )
    try:
        addrs = [ipaddress.ip_address(literal)]
    except ValueError:
        dialed = _dialed_host(candidate)
        try:
            addrs = [ipaddress.ip_address(dialed)]
        except ValueError:
            addrs = _resolve_addrs(dialed) if resolve else []
            name = dialed.rstrip(".").lower()
            if name in allow.hostnames or (
                port is not None and (name, port) in allow.pinned_hostnames
            ):
                _reject_protected(addrs, protected)
                return [str(addr) for addr in addrs] if addrs else None
    _reject_blocked(addrs, allow, port)
    return [str(addr) for addr in addrs] if addrs else None


def assert_public_destination(host: str, port: int | None = None) -> None:
    """Reject *host* when it is, or resolves to, a non-public address.

    The create/update-time and connect-time *pre-check* entry point:
    screens *host* via :func:`_screen` and discards the resolved
    addresses. See :func:`_screen` for the normalization and screening
    rules; :func:`screen_and_resolve` is the connect-time variant that
    returns the validated address set for the pinning transport.

    Raises:
        TargetDestinationBlockedError: The destination is non-public and
            not exempted by :data:`TARGET_SSRF_ALLOWLIST_ENV`, is a listed
            name that points into a protected range, embeds URL structure
            the guard refuses, or cannot be parsed as a dialable
            destination. The message never includes the resolved address
            (no internal-topology oracle).
    """
    _screen(host, port)


def screen_and_resolve(
    host: str, port: int | None = None, *, use_embedded_port: bool = True
) -> list[str] | None:
    """Screen *host* and return the addresses a connection may pin to.

    The connect-time arm consumed by the pinning transport
    (:mod:`meho_backplane.connectors._shared.pinned_transport`). It
    mirrors :func:`assert_public_destination`'s screening exactly — same
    allowlist, same block predicate, same message — but instead of only
    asserting, it hands back the concrete IP-literal address set the
    socket may dial, so the transport connects to a screened address
    rather than re-resolving the name. Because the address returned here
    is the address the connection uses, a resolver that changes its
    answer between the screen and the connect cannot steer the socket at
    a destination the guard never saw (the check/use gap).

    Returns ``None`` for a passthrough destination — an empty host or a
    name that does not resolve, listed or not (fail-open; the transport's
    own resolution then fails or succeeds naturally). A listed name that
    resolves gets its checked addresses like any other name. Raises
    :class:`TargetDestinationBlockedError` identically to
    :func:`assert_public_destination`.
    """
    return _screen(host, port, use_embedded_port=use_embedded_port)


def assert_public_destination_without_dns(host: str, port: int | None = None) -> None:
    """Like :func:`assert_public_destination`, but with no DNS lookup.

    An IP address (also one with a port or a path after it) is screened
    against the same block list and allowlist. A host name passes here;
    :func:`assert_public_destination` screens what it resolves to later.
    For a check that must not wait on the network, such as the check of a
    call before it waits for approval.
    """
    _screen(host, port, resolve=False)


async def assert_public_destination_async(host: str, port: int | None = None) -> None:
    """Async wrapper for the connect-time re-check.

    Runs :func:`assert_public_destination` in a worker thread via
    :func:`asyncio.to_thread` because ``socket.getaddrinfo`` is a
    blocking syscall — on the dispatch hot path it must not stall the
    event loop for the duration of a DNS round-trip. The sync body is
    resolved at call time, so a test that monkeypatches
    :func:`_resolve_addrs` (or the allowlist env var) affects this path
    identically.
    """
    await asyncio.to_thread(assert_public_destination, host, port)
