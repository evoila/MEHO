# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: declarative op module (parsers + small handlers + agent-facing
# op metadata / JSON schemas / llm_instructions) mirroring the ops_read.py sibling's
# single-module-per-op-group convention; all functions are small + low-complexity.

"""pfSense write ops -- named gateway + static-route add (#3090).

Adds the first two mutating typed ops to :class:`PfSenseConnector`:

* ``pfsense.gateway.add`` -- append a named ``gateway_item`` (interface,
  gateway IP, name, optional ``monitor_disable`` for a pre-staged gateway
  whose upstream device does not exist yet) to ``config.xml`` and call
  ``write_config()``.
* ``pfsense.route.static.add`` -- append a ``staticroutes/route`` entry
  (CIDR network -> gateway name) to ``config.xml``, then ``write_config()``
  followed by ``system_routing_configure()`` to apply the new route.

The config mutation runs through pfSense's ``pfSsh.php playback`` idiom --
the same mechanism the read op ``pfsense.gateway.list`` already uses to
read live ``dpinger`` status (``pfSsh.php playback gatewaystatus``).
``pfSsh.php playback`` resolves its argument through ``basename()`` against
``/etc/phpshellsessions/``, so the write path stages a raw-PHP fragment
into that directory, plays it back, and removes it. The fragment is
prepended by ``playback_text`` with ``require_once`` of the pfSense config
libraries and ``eval``-ed inside a function scope, so the fragment opens
with ``global $config;`` (mirroring the shipped ``gatewaystatus`` script's
``global $argv;``) and carries no ``<?php`` tag and no trailing ``exec``.

Guarded + idempotent
--------------------

Both handlers read ``/cf/conf/config.xml`` first (via the same
``cat /cf/conf/config.xml`` the read ops use) and parse the relevant block
before staging any change. Adding a gateway whose ``name`` already exists,
or a route whose (canonicalised) ``network`` already exists, is reported as
a structured already-present outcome (``existed_before=True``,
``applied=False``, ``existing`` carrying the pre-existing row) and stages
no playback -- no duplicate is ever appended. That holds only when the
existing object has the same settings (gateway: same ``interface`` and
address; route: same ``gateway``). With other settings the wanted state is
not true, so the handler raises :class:`PfSenseRefusedError` with code
``conflict`` and changes nothing: the call, its audit record and its
approval say "failed" (#5138). A gateway add that is
actually applied is read back afterwards; a fragment that failed to persist
(non-zero playback exit, or a silent ``write_config`` failure that leaves
the entry absent) raises rather than reporting a false success.

Injection safety
----------------

Every operator-supplied value is validated and re-serialised before it
reaches the PHP fragment: names/interfaces are matched against a strict
character-class allowlist, IPs are parsed and re-emitted through
:mod:`ipaddress`, and CIDRs are normalised to their canonical network
form. The validated tokens carry none of the shell metacharacters or PHP
string-literal terminators an interpolation attack would need; on top of
that the fragment is transmitted inside a quoted heredoc (no shell
expansion) and each value is emitted through :func:`_php_squote`
(backslash + single-quote escaped). Anything outside the allowlist is
rejected before a single SSH round-trip.

Surgical contract
-----------------

The handlers touch only ``gateways/gateway_item`` and
``staticroutes/route``. They never re-enumerate or reconfigure interfaces:
the perimeter pfSense frequently carries the operator's own access path, so
an interface stun would sever the very session issuing the change.
``pfsense.route.static.add`` calls ``system_routing_configure()`` (route
table apply only); ``pfsense.gateway.add`` calls neither that nor any
interface apply -- a pre-staged gateway is inert config until a route or
policy references it.

References
----------

* Task: #3090.
* Read-op precedent: G3.7 (#844 / #847 / #850);
  :mod:`meho_backplane.connectors.pfsense.ops_read`.
* Classification precedent (additive config write, ``caution`` /
  no-approval): :mod:`meho_backplane.connectors.bind9.ops_record`
  (``bind9.record.add``).
* pfSense PHP shell:
  https://docs.netgate.com/pfsense/en/latest/development/php-shell.html
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import re
from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any, Concatenate

import structlog
from defusedxml.ElementTree import ParseError, fromstring

from meho_backplane.auth.principal_block_run import cleanup_without_block_check
from meho_backplane.connectors.pfsense.ops import PfSenseOp
from meho_backplane.connectors.pfsense.ops_read import parse_gateways_xml
from meho_backplane.connectors.pfsense.refusal import PfSenseRefusedError
from meho_backplane.operations.effect_sentence import register_effect_sentence

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.pfsense.connector import PfSenseConnector

_log = structlog.get_logger(__name__)

__all__ = [
    "WRITE_OPS",
    "PlaybackCancelledAfterRunError",
    "assert_only_own_object_changed",
    "parse_static_routes_xml",
    "pfsense_gateway_add",
    "pfsense_route_static_add",
    "serialized_config_write",
]

# pfSense stages playback scripts under this directory; ``pfSsh.php
# playback <name>`` resolves the argument through ``basename()`` against
# it, so only a bare filename (no path) is ever accepted.
_PHPSHELLSESSIONS_DIR = "/etc/phpshellsessions"

# Quoted heredoc delimiter -- the single quotes make the remote shell
# treat the body verbatim (no ``$config`` / backtick expansion), so the
# PHP fragment crosses the wire byte-for-byte.
_HEREDOC_DELIM = "MEHO_PFSENSE_PLAYBACK_EOF"

# Strict input allowlists. pfSense gateway names use alphanumerics, dash,
# and underscore (its own defaults look like ``WAN_DHCP``); logical
# interface names are alphanumerics + underscore (``wan`` / ``lan`` /
# ``opt1``). Anything else is rejected before any SSH round-trip.
_GATEWAY_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_]{1,32}$")

# Optional free-text description on a gateway or static route. One line of
# printable text: control characters (newlines included) are refused.
_DESCR_MAX_LEN = 200
_DESCR_PATTERN = r"^[^\u0000-\u001f\u007f]{1,200}$"
_DESCR_RE = re.compile(_DESCR_PATTERN)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def _validate_gateway_name(value: Any) -> str:
    """Return *value* if it is a valid pfSense gateway name, else raise.

    Allowlist: ``^[A-Za-z0-9_-]{1,64}$`` (alphanumeric, dash, underscore).
    """
    if not isinstance(value, str) or not _GATEWAY_NAME_RE.fullmatch(value):
        raise ValueError(
            "gateway name must match ^[A-Za-z0-9_-]{1,64}$ "
            f"(alphanumeric, dash, underscore); got {value!r}"
        )
    return value


def _validate_interface(value: Any) -> str:
    """Return *value* if it is a valid pfSense logical interface, else raise.

    Allowlist: ``^[A-Za-z0-9_]{1,32}$`` -- the internal pfSense interface
    handle (``wan`` / ``lan`` / ``opt1``), not the OS device name.
    """
    if not isinstance(value, str) or not _INTERFACE_RE.fullmatch(value):
        raise ValueError(
            "interface must match ^[A-Za-z0-9_]{1,32}$ "
            "(pfSense logical interface handle, e.g. 'wan', 'lan', 'opt1'); "
            f"got {value!r}"
        )
    return value


def _validate_descr(value: Any, default: str) -> str:
    """Return the description to store: *value* when given, else *default*.

    *value* must be one line of printable text, 1 to 200 characters, with
    no control characters. Leading and trailing spaces are removed first.
    """
    if value is None:
        return default
    if not isinstance(value, str) or not _DESCR_RE.fullmatch(value.strip()):
        raise ValueError(
            f"descr must be one line of text, 1 to {_DESCR_MAX_LEN} characters, "
            f"with no control characters; got {value!r}"
        )
    return value.strip()


def _validate_gateway_ip(value: Any) -> tuple[str, str]:
    """Parse *value* as an IP address; return ``(canonical_ip, ipprotocol)``.

    ``ipprotocol`` is ``inet`` for IPv4 and ``inet6`` for IPv6 -- the value
    pfSense stores on ``gateway_item`` to select the address family. An
    IPv6 zone (``%eth0``) and spaces are refused, as for rule addresses.
    """
    if not isinstance(value, str):
        raise ValueError(f"gateway must be a string IP address; got {value!r}")
    if "%" in value or any(ch.isspace() for ch in value):
        raise ValueError(
            f"gateway must be an IPv4 or IPv6 address without a zone or spaces; got {value!r}"
        )
    try:
        addr = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"gateway must be a valid IPv4 or IPv6 address; got {value!r}") from exc
    return str(addr), ("inet6" if addr.version == 6 else "inet")


def _validate_network_cidr(value: Any) -> str:
    """Parse *value* as a CIDR network; return its canonical string form.

    ``strict=False`` accepts a host-bit-set input (``10.9.0.5/24``) and
    canonicalises it to the network address (``10.9.0.0/24``) -- the form a
    static route stores and the form idempotency compares against.
    """
    if not isinstance(value, str):
        raise ValueError(f"network must be a string CIDR; got {value!r}")
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(
            f"network must be a valid CIDR, e.g. '10.9.0.0/24'; got {value!r}"
        ) from exc
    return str(net)


def _php_squote(value: str) -> str:
    """Return *value* as a single-quoted PHP string literal.

    Defence-in-depth: the callers already validate every interpolated value
    against a metacharacter-free allowlist, so the escape is a no-op in
    practice, but emitting through here keeps the fragment safe even if a
    future caller widens an allowlist.
    """
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


# ---------------------------------------------------------------------------
# config.xml parsing (idempotency guard)
# ---------------------------------------------------------------------------


def parse_static_routes_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse the ``<staticroutes>`` block from ``/cf/conf/config.xml``.

    Accepts either the full ``config.xml`` text or a ``<staticroutes>``
    snippet. Returns one dict per ``<route>`` child with ``network``,
    ``gateway``, and ``descr`` keys (``None`` for a missing tag). Returns an
    empty list on any parse failure. Mirrors
    :func:`meho_backplane.connectors.pfsense.ops_read.parse_gateways_xml`.

    >>> xml = (
    ...     "<staticroutes><route>"
    ...     "<network>10.9.0.0/24</network><gateway>LAB_GW</gateway>"
    ...     "</route></staticroutes>"
    ... )
    >>> parse_static_routes_xml(xml)[0]["network"]
    '10.9.0.0/24'
    """
    if not xml_text.strip():
        return []
    try:
        root = fromstring(xml_text)
    except ParseError:
        return []
    sr_root = root if root.tag == "staticroutes" else root.find(".//staticroutes")
    if sr_root is None:
        return []
    rows: list[dict[str, Any]] = []
    for item in sr_root.findall("route"):
        rows.append(
            {
                "network": _child_text(item, "network"),
                "gateway": _child_text(item, "gateway"),
                "descr": _child_text(item, "descr"),
            }
        )
    return rows


def _child_text(element: Any, tag: str) -> str | None:
    """Return the text of *tag* under *element*, or ``None``.

    *element* is a ``defusedxml``-parsed node; defusedxml ships no type
    stubs, so it surfaces as ``Any`` (annotating it with the stdlib
    ``Element`` type would re-introduce the ``xml.etree`` import Semgrep
    flags as an XXE vector).
    """
    child = element.find(tag)
    return child.text if child is not None else None


def _find_gateway(xml_text: str, name: str) -> dict[str, Any] | None:
    """Return the ``gateway_item`` row named *name*, or ``None``."""
    for row in parse_gateways_xml(xml_text):
        if row.get("name") == name:
            return row
    return None


def _gateway_differences(existing: dict[str, Any], interface: str, gateway: str) -> str:
    """Say how an existing gateway differs from the requested one (empty when the same)."""
    parts: list[str] = []
    if existing.get("interface") != interface:
        parts.append(f"interface {existing.get('interface')!r}, not {interface!r}")
    stored = (existing.get("gateway") or "").strip()
    with contextlib.suppress(ValueError):
        stored = str(ipaddress.ip_address(stored))
    if stored != gateway:
        parts.append(f"address {existing.get('gateway')!r}, not {gateway!r}")
    return "; ".join(parts)


def _find_static_route(xml_text: str, network: str) -> dict[str, Any] | None:
    """Return the ``route`` row whose canonical network equals *network*.

    Both the stored network and the query are canonicalised before
    comparison, so ``10.9.0.5/24`` and ``10.9.0.0/24`` match the same route.
    """
    for row in parse_static_routes_xml(xml_text):
        stored = row.get("network")
        if not isinstance(stored, str):
            continue
        try:
            if str(ipaddress.ip_network(stored.strip(), strict=False)) == network:
                return row
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# pfSsh.php playback fragment construction + apply
# ---------------------------------------------------------------------------


def _build_gateway_playback(
    *,
    name: str,
    interface: str,
    gateway: str,
    ipprotocol: str,
    monitor_disable: bool,
    descr: str,
) -> str:
    """Return the raw-PHP playback fragment that appends one gateway_item."""
    lines = [
        "global $config;",
        "if (!is_array($config['gateways'])) { $config['gateways'] = array(); }",
        "if (!is_array($config['gateways']['gateway_item'])) "
        "{ $config['gateways']['gateway_item'] = array(); }",
        "$gw = array();",
        f"$gw['interface'] = {_php_squote(interface)};",
        f"$gw['gateway'] = {_php_squote(gateway)};",
        f"$gw['name'] = {_php_squote(name)};",
        "$gw['weight'] = '1';",
        f"$gw['ipprotocol'] = {_php_squote(ipprotocol)};",
        f"$gw['descr'] = {_php_squote(descr)};",
    ]
    if monitor_disable:
        lines.append("$gw['monitor_disable'] = '';")
    lines.append("$config['gateways']['gateway_item'][] = $gw;")
    lines.append(f"write_config({_php_squote('meho: add gateway ' + name)});")
    return "\n".join(lines) + "\n"


def _build_route_playback(*, network: str, gateway: str, descr: str) -> str:
    """Return the raw-PHP playback fragment that appends one static route."""
    lines = [
        "global $config;",
        "if (!is_array($config['staticroutes'])) { $config['staticroutes'] = array(); }",
        "if (!is_array($config['staticroutes']['route'])) "
        "{ $config['staticroutes']['route'] = array(); }",
        "$route = array();",
        f"$route['network'] = {_php_squote(network)};",
        f"$route['gateway'] = {_php_squote(gateway)};",
        f"$route['descr'] = {_php_squote(descr)};",
        "$config['staticroutes']['route'][] = $route;",
        f"write_config({_php_squote('meho: add static route ' + network)});",
        "system_routing_configure();",
    ]
    return "\n".join(lines) + "\n"


def _install_script_command(script_name: str, script_body: str) -> str:
    """Return the shell command that stages *script_body* for playback.

    A quoted-delimiter heredoc writes the fragment verbatim into
    ``/etc/phpshellsessions/<script_name>``; the single-quoted delimiter
    stops the remote shell expanding ``$config`` or anything else. A script
    that contains the end marker is refused, so the heredoc always ends
    exactly where the script ends.
    """
    if _HEREDOC_DELIM in script_body:
        raise ValueError("pfSense playback script must not contain the heredoc end marker")
    path = f"{_PHPSHELLSESSIONS_DIR}/{script_name}"
    return f"cat > {path} <<'{_HEREDOC_DELIM}'\n{script_body}{_HEREDOC_DELIM}\n"


async def _read_config_xml(
    self: PfSenseConnector,
    target: Any,
    operator: Operator | None,
    *,
    strict: bool = False,
) -> str:
    """Read ``/cf/conf/config.xml`` and return its text; raise on read failure.

    With ``strict=True`` any non-zero exit status raises, whatever the
    command printed. Without it, a non-zero exit raises only when the
    output is empty.
    """
    proc = await self._run_command(target, "cat /cf/conf/config.xml", operator=operator)
    stdout = (proc.stdout or "") if hasattr(proc, "stdout") else ""
    content = stdout if isinstance(stdout, str) else ""
    if proc.exit_status != 0 and (strict or not content.strip()):
        raise RuntimeError(f"cat /cf/conf/config.xml exit {proc.exit_status}")
    return content


class PlaybackCancelledAfterRunError(asyncio.CancelledError):
    """A cancel during the clean-up removal of a staged script, after the playback ran.

    It is a cancel, so it ends the call like one. It keeps the playback's
    reply, so the caller can undo what the playback made before it passes the
    cancel on.
    """

    def __init__(self, output: str, exit_status: int | None) -> None:
        super().__init__("cancelled while the staged playback script was removed")
        self.output = output
        self.exit_status = exit_status


async def _apply_playback(
    self: PfSenseConnector,
    target: Any,
    *,
    script_name: str,
    script_body: str,
    operator: Operator | None,
    script_removal_is_cleanup: bool = False,
) -> str:
    """Stage, play back, and clean up a pfSsh.php playback fragment.

    Returns the standard output of the playback (most callers ignore it).
    Raises :exc:`RuntimeError` when staging or playback exits non-zero. The
    staged script is removed in a ``finally`` so a failed playback never
    leaves the fragment behind.

    With *script_removal_is_cleanup*, the removal of the staged script is a
    clean-up: it runs with no block check
    (:func:`~meho_backplane.auth.principal_block_run.cleanup_without_block_check`),
    and when it fails after the playback ran (for example the SSH connection
    is lost), the caller still gets the playback's reply. A cancel during that
    removal raises :class:`PlaybackCancelledAfterRunError` with the reply.
    """
    path = f"{_PHPSHELLSESSIONS_DIR}/{script_name}"
    staged = await self._run_command(
        target, _install_script_command(script_name, script_body), operator=operator
    )
    if staged.exit_status != 0:
        raise RuntimeError(
            f"failed to stage pfSense playback script {path!r}: exit {staged.exit_status}"
        )
    try:
        played = await self._run_command(
            target, f"pfSsh.php playback {script_name}", operator=operator
        )
    except BaseException:
        await _remove_staged_script(self, target, path, operator, script_removal_is_cleanup)
        raise
    played_out = played.stdout if hasattr(played, "stdout") else ""
    played_text = played_out if isinstance(played_out, str) else ""
    try:
        await _remove_staged_script(self, target, path, operator, script_removal_is_cleanup)
    except asyncio.CancelledError as exc:
        if not script_removal_is_cleanup:
            raise
        _log.warning("pfsense_staged_script_not_removed", script=path, cancelled=True)
        raise PlaybackCancelledAfterRunError(played_text, played.exit_status) from exc
    except Exception:
        if not script_removal_is_cleanup:
            raise
        _log.warning("pfsense_staged_script_not_removed", script=path)
    if played.exit_status != 0:
        raise RuntimeError(f"pfSsh.php playback {script_name!r} failed: exit {played.exit_status}")
    return played_text


async def _remove_staged_script(
    self: PfSenseConnector,
    target: Any,
    path: str,
    operator: Operator | None,
    as_cleanup: bool,
) -> None:
    """Remove the staged playback script; as a clean-up with no block check when asked."""
    with cleanup_without_block_check() if as_cleanup else contextlib.nullcontext():
        await self._run_command(target, f"rm -f {path}", operator=operator)


# ---------------------------------------------------------------------------
# Config-write serialization + full read-back (#3544)
# ---------------------------------------------------------------------------


def serialized_config_write[**P, R](
    handler: Callable[Concatenate[PfSenseConnector, Any, P], Awaitable[R]],
) -> Callable[Concatenate[PfSenseConnector, Any, P], Awaitable[R]]:
    """Run a config-editing handler while it holds the appliance's write lock.

    Each config-editing op reads ``config.xml``, plays back a fragment that
    loads ``$config``, edits it and calls ``write_config()``, then reads the
    file back. ``write_config()`` saves the whole in-memory ``$config``, so
    two such ops that overlap on one pfSense can save an old copy and undo
    each other's change. The lock is held from the first read to the last
    read-back, so MEHO never runs two of these ops against the same
    appliance at the same time.
    """

    @functools.wraps(handler)
    async def wrapper(
        self: PfSenseConnector, target: Any, /, *args: P.args, **kwargs: P.kwargs
    ) -> R:
        async with self.config_write_lock(target):
            return await handler(self, target, *args, **kwargs)

    return wrapper


# Top-level ``config.xml`` elements that every ``write_config()`` rewrites on
# its own (the time, user, and description of the save).
_ALWAYS_REWRITTEN_SECTIONS = frozenset({"revision"})


def _canonical(element: Any) -> tuple[Any, ...]:
    """Return a comparable form of *element*.

    Whitespace around text is ignored. Empty elements are kept. pfSense
    writes a setting that is switched on (for example ``<disabled></disabled>``
    on a user) as an empty element, so an empty element that appears or goes
    away is a real change.
    """
    children = tuple(_canonical(child) for child in element)
    text = (element.text or "").strip()
    attrs = tuple(sorted(element.attrib.items()))
    return (element.tag, attrs, text, children)


def _is_empty_container(element: Any) -> bool:
    return len(element) == 0 and not (element.text or "").strip() and not element.attrib


def _parse_config_for_readback(xml_text: str) -> Any:
    try:
        return fromstring(xml_text)
    except ParseError as exc:
        raise RuntimeError("config.xml could not be parsed for the full read-back") from exc


def _sections_without_object(
    root: Any, *, section: str, item_tag: str, key_tag: str, key: str
) -> dict[str, list[tuple[Any, ...]]]:
    """Return the top-level sections of the parsed config, minus the edited object.

    Every ``<section>/<item_tag>`` whose ``<key_tag>`` text equals *key* is
    dropped first, so the result holds everything the op must NOT change.
    """
    edited = root.find(section)
    if edited is not None:
        for item in list(edited.findall(item_tag)):
            if (_child_text(item, key_tag) or "").strip() == key:
                edited.remove(item)
        # The edited section is the only container that may be empty on one
        # side and missing on the other: deleting the last item leaves an
        # empty element, and adding the first item creates the section.
        if _is_empty_container(edited):
            root.remove(edited)
    sections: dict[str, list[tuple[Any, ...]]] = {}
    for child in root:
        if child.tag in _ALWAYS_REWRITTEN_SECTIONS:
            continue
        sections.setdefault(child.tag, []).append(_canonical(child))
    return sections


def assert_only_own_object_changed(
    before: str,
    after: str,
    *,
    op: str,
    section: str,
    item_tag: str,
    key_tag: str,
    key: str,
    expected_side_effects: Callable[[Any, Any], None] | None = None,
) -> None:
    """Raise when ``config.xml`` changed anywhere except the edited object.

    Call this after the op's own read-back has passed. It compares the whole
    file before and after the write. It leaves out the one object the op
    edited, the edited section's container when it is empty, and the
    ``<revision>`` block that every save rewrites. Whitespace does not count.
    Empty elements do count: pfSense stores flags such as
    ``<disabled></disabled>`` that way. Any other difference means one of two
    things: a second change to the same pfSense was saved while this op ran,
    or this op's save undid a change that was there before. The op's own
    change is saved in both cases. But the config is no longer what the
    operator asked for, so the op fails instead of reporting success.

    An op whose playback is known to change something else as well (the
    filter-rule ops move the GUI separator rows of the edited interface)
    passes *expected_side_effects*. It is called with the parsed *before*
    and *after* trees and must apply exactly those changes to the *before*
    tree, so the comparison still rejects everything the op did not mean to
    do. It may also drop from both trees a detail that pfSense may or may
    not write, such as an empty list element.
    """
    old_root = _parse_config_for_readback(before)
    new_root = _parse_config_for_readback(after)
    if expected_side_effects is not None:
        expected_side_effects(old_root, new_root)
    old = _sections_without_object(
        old_root, section=section, item_tag=item_tag, key_tag=key_tag, key=key
    )
    new = _sections_without_object(
        new_root, section=section, item_tag=item_tag, key_tag=key_tag, key=key
    )
    changed = sorted(tag for tag in old.keys() | new.keys() if old.get(tag) != new.get(tag))
    if changed:
        raise RuntimeError(
            f"{op}: the change was saved, but other parts of config.xml also "
            f"changed while the op ran ({', '.join(changed)}). Another change to "
            "this pfSense may have been lost, or may have been saved at the same "
            "time. Check the pfSense config history before you run the op again."
        )


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


@serialized_config_write
async def pfsense_gateway_add(
    self: PfSenseConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``pfsense.gateway.add`` -- guarded, idempotent gateway write.

    Sequence: validate inputs -> read ``config.xml`` -> if a gateway with
    the same ``name`` already exists, return the already-present outcome
    without staging anything -> otherwise stage + play back the append
    fragment, then read ``config.xml`` back and confirm the row landed.

    Returns ``{op_class, resource, name, interface, gateway, ipprotocol,
    monitor_disable, descr, existed_before, applied, existing}``. ``existing`` is
    the pre-existing ``gateway_item`` row when ``existed_before`` is true
    (surfacing a name collision whose interface / IP may differ from the
    request), else ``None``.
    """
    name = _validate_gateway_name(params.get("name"))
    interface = _validate_interface(params.get("interface"))
    gateway, ipprotocol = _validate_gateway_ip(params.get("gateway"))
    monitor_disable = bool(params.get("monitor_disable", False))
    descr = _validate_descr(params.get("descr"), default=f"meho: gateway {name}")

    before = await _read_config_xml(self, target, operator)
    existing = _find_gateway(before, name)
    result: dict[str, Any] = {
        "op_class": "write",
        "resource": "gateway",
        "name": name,
        "interface": interface,
        "gateway": gateway,
        "ipprotocol": ipprotocol,
        "monitor_disable": monitor_disable,
        "descr": descr,
    }
    if existing is not None:
        different = _gateway_differences(existing, interface, gateway)
        if different:
            raise PfSenseRefusedError(
                "pfsense.gateway.add",
                "conflict",
                f"a gateway named {name!r} already exists with other settings "
                f"({different}); nothing changed. Use another name, or delete "
                "the existing gateway first",
            )
        return {**result, "existed_before": True, "applied": False, "existing": existing}

    body = _build_gateway_playback(
        name=name,
        interface=interface,
        gateway=gateway,
        ipprotocol=ipprotocol,
        monitor_disable=monitor_disable,
        descr=descr,
    )
    await _apply_playback(
        self,
        target,
        script_name=f"meho_gateway_add_{name}",
        script_body=body,
        operator=operator,
    )

    after = await _read_config_xml(self, target, operator)
    if _find_gateway(after, name) is None:
        raise RuntimeError(
            f"gateway {name!r} was not present in config.xml after write_config; "
            "the pfSsh.php playback did not persist"
        )
    assert_only_own_object_changed(
        before,
        after,
        op="gateway.add",
        section="gateways",
        item_tag="gateway_item",
        key_tag="name",
        key=name,
    )
    return {**result, "existed_before": False, "applied": True, "existing": None}


@serialized_config_write
async def pfsense_route_static_add(
    self: PfSenseConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``pfsense.route.static.add`` -- guarded, idempotent route write.

    Sequence: validate inputs -> read ``config.xml`` -> require the named
    gateway to already exist (a route to an undefined gateway is a
    guaranteed misconfiguration; pre-stage it with ``pfsense.gateway.add``
    first) -> if a route with the same canonical ``network`` already exists,
    return the already-present outcome without staging anything -> otherwise
    stage + play back the append fragment (which also runs
    ``system_routing_configure()``), then read ``config.xml`` back and
    confirm the row landed.

    Returns ``{op_class, resource, network, gateway, descr, existed_before,
    applied, existing}``. ``descr`` is the description the route gets: the
    caller's ``descr``, or ``meho: static route <network>`` when none is given.
    """
    network = _validate_network_cidr(params.get("network"))
    gateway = _validate_gateway_name(params.get("gateway"))
    descr = _validate_descr(params.get("descr"), default=f"meho: static route {network}")

    before = await _read_config_xml(self, target, operator)
    if _find_gateway(before, gateway) is None:
        raise ValueError(
            f"static route references gateway {gateway!r}, which is not defined "
            "in config.xml; add it first with pfsense.gateway.add"
        )
    existing = _find_static_route(before, network)
    result: dict[str, Any] = {
        "op_class": "write",
        "resource": "static_route",
        "network": network,
        "gateway": gateway,
        "descr": descr,
    }
    if existing is not None:
        if existing.get("gateway") != gateway:
            raise PfSenseRefusedError(
                "pfsense.route.static.add",
                "conflict",
                f"a static route for {network!r} already exists with gateway "
                f"{existing.get('gateway')!r}, not {gateway!r}; nothing changed. "
                "Delete the existing route first",
            )
        return {**result, "existed_before": True, "applied": False, "existing": existing}

    body = _build_route_playback(network=network, gateway=gateway, descr=descr)
    await _apply_playback(
        self,
        target,
        script_name=f"meho_route_add_{_route_script_token(network)}",
        script_body=body,
        operator=operator,
    )

    after = await _read_config_xml(self, target, operator)
    if _find_static_route(after, network) is None:
        raise RuntimeError(
            f"static route {network!r} was not present in config.xml after "
            "write_config; the pfSsh.php playback did not persist"
        )
    assert_only_own_object_changed(
        before,
        after,
        op="route.static.add",
        section="staticroutes",
        item_tag="route",
        key_tag="network",
        key=network,
    )
    return {**result, "existed_before": False, "applied": True, "existing": None}


def _route_script_token(network: str) -> str:
    """Return a filename-safe token for a CIDR (``/``, ``.``, ``:`` -> ``_``)."""
    return re.sub(r"[^A-Za-z0-9]", "_", network)


# ---------------------------------------------------------------------------
# Op metadata
# ---------------------------------------------------------------------------

_GATEWAY_ADD_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {
            "type": "string",
            "pattern": "^[A-Za-z0-9_-]{1,64}$",
            "description": (
                "Gateway name, e.g. ``LAB_GW``. Alphanumeric, dash, and "
                "underscore only. Idempotency key: a gateway with this name "
                "already present is a reported no-op."
            ),
        },
        "interface": {
            "type": "string",
            "pattern": "^[A-Za-z0-9_]{1,32}$",
            "description": (
                "pfSense logical interface handle the gateway lives on, e.g. "
                "``wan`` / ``lan`` / ``opt1`` (not the OS device name)."
            ),
        },
        "gateway": {
            "type": "string",
            "minLength": 1,
            "pattern": "^[0-9A-Fa-f.:]{2,45}$",
            "description": (
                "Next-hop IP address (IPv4 or IPv6), with no zone and no "
                "spaces. Parsed and re-serialised; the address family "
                "selects ``ipprotocol``."
            ),
        },
        "monitor_disable": {
            "type": "boolean",
            "default": False,
            "description": (
                "When true, set ``monitor_disable`` on the gateway so "
                "``dpinger`` does not mark it down -- use for a pre-staged "
                "gateway whose upstream device is not up yet."
            ),
        },
        "descr": {
            "type": "string",
            "minLength": 1,
            "maxLength": 200,
            "pattern": _DESCR_PATTERN,
            "description": (
                "Optional description stored on the gateway, for example which lab "
                "or ticket it is for. One line, at most 200 characters. When "
                "left out, MEHO writes ``meho: gateway <name>``."
            ),
        },
    },
    "required": ["name", "interface", "gateway"],
    "additionalProperties": False,
}

_GATEWAY_ADD_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "op_class": {"type": "string", "enum": ["write"]},
        "resource": {"type": "string", "enum": ["gateway"]},
        "name": {"type": "string"},
        "interface": {"type": "string"},
        "gateway": {"type": "string"},
        "ipprotocol": {"type": "string", "enum": ["inet", "inet6"]},
        "monitor_disable": {"type": "boolean"},
        "descr": {"type": "string"},
        "existed_before": {"type": "boolean"},
        "applied": {"type": "boolean"},
        "existing": {"type": ["object", "null"]},
    },
    "required": [
        "op_class",
        "resource",
        "name",
        "interface",
        "gateway",
        "ipprotocol",
        "monitor_disable",
        "descr",
        "existed_before",
        "applied",
        "existing",
    ],
    "additionalProperties": False,
}

_GATEWAY_ADD_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Add a named routing gateway to pfSense. Guarded + idempotent: the "
        "handler reads ``config.xml`` first and, if a gateway with the same "
        "``name`` already exists with the same ``interface`` and address, "
        "returns ``existed_before=true`` / ``applied=false`` without "
        "appending a duplicate. A gateway with that name but another "
        "``interface`` or address is a refusal: the call fails with "
        "``conflict`` and nothing changes. WARNING: "
        "``write_config()`` persists to the live ``config.xml`` for the whole "
        "firewall. safety_level=caution. The op is surgical -- it never "
        "touches interface config, so it will not stun the operator's own "
        "access path on a perimeter firewall. Use ``pfsense.gateway.list`` "
        "first to see existing gateways."
    ),
    "parameter_hints": {
        "name": "Required. Gateway name (alphanumeric / dash / underscore).",
        "interface": "Required. pfSense logical interface handle (``wan`` / ``lan`` / ``opt1``).",
        "gateway": "Required. Next-hop IPv4 or IPv6 address.",
        "monitor_disable": (
            "Optional (default false). Disable dpinger monitoring for a "
            "pre-staged gateway whose upstream is not up yet."
        ),
        "descr": (
            "Optional. One-line description stored on the gateway (which lab, "
            "which ticket). Default: ``meho: gateway <name>``."
        ),
    },
    "output_shape": (
        "``{op_class: 'write', resource: 'gateway', name, interface, "
        "gateway, ipprotocol, monitor_disable, descr, existed_before, applied, "
        "existing}``. ``ipprotocol`` is ``inet`` / ``inet6`` from the IP "
        "family. When ``existed_before`` is true, ``applied`` is false and "
        "``existing`` carries the pre-existing gateway row (same interface and "
        "IP as the request); otherwise ``existing`` is null. A gateway with "
        "the same name and other settings fails with ``conflict``."
    ),
}

_ROUTE_ADD_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "network": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Destination network in CIDR form, e.g. ``10.9.0.0/24``. "
                "Canonicalised to the network address; the idempotency key."
            ),
        },
        "gateway": {
            "type": "string",
            "pattern": "^[A-Za-z0-9_-]{1,64}$",
            "description": (
                "Name of an already-defined gateway the route points at. "
                "Must exist in ``config.xml`` (pre-stage it with "
                "``pfsense.gateway.add``); a route to an undefined gateway is "
                "rejected."
            ),
        },
        "descr": {
            "type": "string",
            "minLength": 1,
            "maxLength": 200,
            "pattern": _DESCR_PATTERN,
            "description": (
                "Optional description stored on the route, for example which lab "
                "or ticket it is for. One line, at most 200 characters. When "
                "left out, MEHO writes ``meho: static route <network>``."
            ),
        },
    },
    "required": ["network", "gateway"],
    "additionalProperties": False,
}

_ROUTE_ADD_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "op_class": {"type": "string", "enum": ["write"]},
        "resource": {"type": "string", "enum": ["static_route"]},
        "network": {"type": "string"},
        "gateway": {"type": "string"},
        "descr": {"type": "string"},
        "existed_before": {"type": "boolean"},
        "applied": {"type": "boolean"},
        "existing": {"type": ["object", "null"]},
    },
    "required": [
        "op_class",
        "resource",
        "network",
        "gateway",
        "descr",
        "existed_before",
        "applied",
        "existing",
    ],
    "additionalProperties": False,
}

_ROUTE_ADD_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Add a static route (CIDR -> named gateway) to pfSense and apply it "
        "(``write_config()`` + ``system_routing_configure()``). Guarded + "
        "idempotent: the handler reads ``config.xml`` first, requires the "
        "named gateway to already exist, and returns ``existed_before=true`` "
        "/ ``applied=false`` when a route for the same network and gateway is "
        "already present rather than appending a duplicate. A route for the "
        "same network with another gateway fails with ``conflict`` and "
        "nothing changes. WARNING: this changes "
        "the live routing table for the whole firewall. "
        "Surgical -- it touches only the static-route config, never "
        "interfaces."
    ),
    "parameter_hints": {
        "network": "Required. Destination CIDR, e.g. ``10.9.0.0/24`` (canonicalised).",
        "gateway": (
            "Required. Name of an existing gateway (add it first with ``pfsense.gateway.add``)."
        ),
        "descr": (
            "Optional. One-line description stored on the route (which lab, "
            "which ticket), so people who read the firewall later know what "
            "it is for. Default: ``meho: static route <network>``."
        ),
    },
    "output_shape": (
        "``{op_class: 'write', resource: 'static_route', network, gateway, "
        "descr, existed_before, applied, existing}``. ``network`` is the "
        "canonical CIDR. A route that already exists keeps its own "
        "description; ``existing.descr`` shows it. When ``existed_before`` is true, ``applied`` is "
        "false and ``existing`` carries the pre-existing route row; "
        "otherwise ``existing`` is null. A route for the same network with "
        "another gateway fails with ``conflict``."
    ),
}

#: The write ops :class:`PfSenseConnector` registers alongside the read
#: surface. Each op declares its own attributes: ``pfsense.gateway.add``
#: can be undone. ``pfsense.route.static.add`` declares
#: ``cannot_be_undone``: a route works at once, so it can send MEHO's own SSH
#: answers away, and then MEHO cannot remove it.
WRITE_OPS: tuple[PfSenseOp, ...] = (
    PfSenseOp(
        op_id="pfsense.gateway.add",
        handler_attr="gateway_add",
        summary="Append a named routing gateway to config.xml (guarded, idempotent).",
        description=(
            "Reads ``/cf/conf/config.xml`` for the ``<gateways>`` block, and "
            "if no ``gateway_item`` with the requested ``name`` exists, "
            "stages a ``pfSsh.php playback`` fragment that appends one "
            "(interface, gateway IP, name, ``ipprotocol`` from the IP family, "
            "optional ``monitor_disable`` for a pre-staged gateway) and calls "
            "``write_config()``, then reads the config back to confirm the "
            "row landed. A name that already exists with the same settings is a "
            "reported no-op (``existed_before=true``, ``applied=false``) -- "
            "never a duplicate; with other settings the call fails with "
            "``conflict``. Surgical: touches only ``gateways/gateway_item``, "
            "never interface config. Inputs are validated (name / interface "
            "allowlist, IP parsed) before any SSH round-trip. "
            "safety_level=caution; recoverable by removing the gateway_item "
            "and re-running write_config."
        ),
        parameter_schema=_GATEWAY_ADD_PARAMETER_SCHEMA,
        response_schema=_GATEWAY_ADD_RESPONSE_SCHEMA,
        group_key="routing",
        tags=("write", "routing", "gateway", "pfsense"),
        safety_level="caution",
        requires_approval=False,
        llm_instructions=_GATEWAY_ADD_LLM_INSTRUCTIONS,
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
    ),
    PfSenseOp(
        op_id="pfsense.route.static.add",
        handler_attr="route_static_add",
        summary="Append a static route (CIDR -> gateway) to config.xml (guarded, idempotent).",
        description=(
            "Reads ``/cf/conf/config.xml`` for the ``<staticroutes>`` block, "
            "requires the named gateway to already exist, and if no route for "
            "the same canonical ``network`` exists, stages a ``pfSsh.php "
            "playback`` fragment that appends one (network -> gateway name), "
            "calls ``write_config()`` then ``system_routing_configure()`` to "
            "apply it, and reads the config back to confirm. A route for a "
            "network already present with the same gateway is a reported no-op "
            "(``existed_before=true``, ``applied=false``) -- never a "
            "duplicate; with another gateway the call fails with ``conflict``. "
            "Surgical: touches only ``staticroutes/route``. The "
            "CIDR is parsed and canonicalised, the gateway name allowlisted, "
            "before any SSH round-trip."
        ),
        parameter_schema=_ROUTE_ADD_PARAMETER_SCHEMA,
        response_schema=_ROUTE_ADD_RESPONSE_SCHEMA,
        group_key="routing",
        tags=("write", "routing", "static-route", "pfsense"),
        safety_level="dangerous",
        requires_approval=True,
        llm_instructions=_ROUTE_ADD_LLM_INSTRUCTIONS,
        effect="change",
        deletes=False,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
    ),
)


def _route_network_as_sent(params: Mapping[str, Any]) -> Any:
    """The network as MEHO sends it. A network that MEHO refuses shows as the caller wrote it."""
    try:
        return _validate_network_cidr(params.get("network"))
    except ValueError:
        return params.get("network")


def _route_static_add_defaults(params: Mapping[str, Any]) -> dict[str, Any]:
    return {"descr": f"meho: static route {_route_network_as_sent(params)}"}


def _route_static_add_sentence(params: Mapping[str, Any]) -> str:
    network, gateway = _route_network_as_sent(params), params.get("gateway")
    descr = params.get("descr")
    if isinstance(descr, str):
        descr = descr.strip()
    return (
        "MEHO checks the network, the gateway name and the description. When a check fails, "
        "MEHO refuses the call and sends nothing. Otherwise it reads config.xml on the "
        f"firewall. MEHO refuses the call when the gateway {gateway} "
        f"is not in it, or when a route to {network} uses another gateway. When a route to "
        f"{network} through {gateway} is there, it sends nothing more. Else it runs a "
        f"pfSsh.php script that adds the route to {network} through the gateway {gateway} "
        f"with the description '{descr}', saves the config (write_config) and "
        "applies the routes (system_routing_configure). MEHO cannot undo this change."
    )


register_effect_sentence(
    "pfsense.route.static.add", _route_static_add_sentence, defaults=_route_static_add_defaults
)
