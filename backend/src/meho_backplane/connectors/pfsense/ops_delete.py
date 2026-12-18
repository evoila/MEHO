# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: declarative op module (parsers + small handlers + agent-facing
# op metadata / JSON schemas / llm_instructions) mirroring the ops_write.py sibling's
# single-module-per-op-group convention; all functions are small + low-complexity.

"""pfSense governed destructive deletes -- NAT / alias / routing teardown.

#3232 shipped the connector's first two ``safety_level="destructive"``
typed ops (``pfsense.nat.delete`` / ``pfsense.alias.delete``); #3313 adds
the three **teardown-inverse** ops that reverse a governed bring-up --
retire a static route, retire a gateway, and trim ONE member out of a
*shared* alias -- so an environment teardown removes what its bring-up
created, symmetrically and governed, verified by read-back:

* ``pfsense.nat.delete`` -- permanently delete ONE port-forward NAT rule
  (``config.xml`` ``<nat><rule>``) identified by its stable ``<tracker>``
  id. 0 matches is ``not_found`` (an ``ok`` answer, nothing to delete). >1 matches
  (``ambiguous`` -- a corrupt config with a duplicated tracker) fails the
  call, never guesses by position or description.
* ``pfsense.alias.delete`` -- permanently delete ONE firewall alias
  (``config.xml`` ``<aliases><alias>``) by exact ``<name>``. Fails
  the call (``referenced``) when the alias is still referenced by any
  filter rule, NAT rule (port-forward / outbound / 1:1), or other alias --
  naming the referrers -- exactly as pfSense's own delete guard does.
* ``pfsense.route.static.delete`` (#3313) -- the inverse of
  ``pfsense.route.static.add``. Delete ONE static route
  (``config.xml`` ``<staticroutes><route>``) by its canonical ``network``
  (CIDR). ``not_found`` is ``ok``; ``ambiguous`` fails the call; applies via ``pfSsh.php
  playback`` (``write_config`` + ``system_routing_configure``).
* ``pfsense.gateway.delete`` (#3313) -- the inverse of
  ``pfsense.gateway.add``. Delete ONE ``gateways/gateway_item`` by exact
  ``name``, with a dependency guard (``referenced``, mirroring
  ``alias.delete``): the call fails -- naming every referrer -- when the gateway
  is still used by any static route, gateway group, default-gateway
  setting, filter rule, or interface binding, so a gateway is never pulled
  out from under a live consumer.
* ``pfsense.alias.member.remove`` (#3313) -- remove ONE member (host /
  network entry) from a firewall alias **without deleting the alias** (the
  shared-alias case: an alias shared across environments keeps its other
  members and its identity). ``not_found`` / ``member_not_found`` are ``ok``;
  ``ambiguous`` and ``last_member`` fail the call -- never empties a shared
  alias into deletion (that is ``alias.delete``'s job). A read-modify-write
  on ``<address>`` (and its positionally-aligned ``<detail>``), applied via
  ``filter_configure``, verified by read-back.

Governed-delete tier (the whole point of #3232)
-----------------------------------------------

Both ops are ``safety_level="destructive"`` + ``requires_approval=True``,
so they ride the hardest gate MEHO has (decision
``docs/decisions/governed-delete-operations.md``): mandatory human approval
always (no agent path, no standing grant -- both op-ids match the
single-source ``*.delete`` delete-shaped classifier
:data:`~meho_backplane.delete_names.STANDING_GRANT_DELETE_PATTERNS`
*and* carry the ``destructive`` tag -- no self-approval even under
break-glass), a mandatory preview-hash binding, and a mandatory
blast-radius statement. The blast-radius builders here name the exact rule
/ alias (identity + summary) so the four-eyes approver reads *precisely
what dies* before deciding. These run against a **shared perimeter
firewall**, so per-object identity binding -- never bulk, never
device-wide -- is load-bearing (decision requirement 3).

Why config.xml, not ``pfctl``
-----------------------------

The read op ``pfsense.nat.rules`` parses ``pfctl -sn`` -- the *runtime,
compiled* pf table, which carries no stable per-rule identity. A surgical,
identity-bound delete must operate on the **source of truth**
(``/cf/conf/config.xml``), where each port-forward rule carries a stable
``<tracker>`` (a creation-time unix-timestamp id, stable across reordering)
and each alias a unique ``<name>``. The mutation runs through the same
``pfSsh.php playback`` idiom the ``ops_write`` additive writes use, and
applies via ``filter_configure()`` (NAT rules and aliases both compile into
the pf ruleset), then reads ``config.xml`` back to verify.

Surgical single-object contract (adversarial risk #1)
-----------------------------------------------------

The one risk on config-array manipulation is deleting *more than* the one
identified object. Three independent guards enforce single-object deletion:

1. **Python pre-check.** The handler parses ``config.xml`` and requires
   **exactly one** match before staging any playback; 0 → ``not_found`` (``ok``),
   >1 → ``ambiguous`` (raises :class:`PfSenseRefusedError`, nothing changes).
2. **PHP fragment guard.** The playback removes by exact tracker / name and
   ``write_config()`` runs **only when exactly one** entry was removed
   (``$meho_removed === 1``); a 0- or 2-match removal persists nothing.
3. **Read-back verification.** After the playback the handler re-reads
   ``config.xml`` and asserts the object is **absent** *and* the surviving
   count dropped by **exactly one** -- a bulk deletion (whole array) or a
   no-op is caught and raises rather than reporting a false success.

Stale-approval safety (adversarial risk #5). Identity is the tracker /
name, re-matched at *dispatch* time (post-approval). A rule
deleted-and-recreated between preview and approval gets a **new** tracker,
so the approved delete (old tracker) resolves to ``not_found`` and the
recreated rule is untouched; the #3197 preview-hash binds the params so the
tracker cannot be swapped after approval.

Injection safety
----------------

The tracker is validated digits-only and the alias name against a
word-character allowlist before any SSH round-trip; both are emitted
through :func:`~meho_backplane.connectors.pfsense.ops_write._php_squote`
inside the quoted-heredoc fragment. Neither carries shell metacharacters
or PHP string-literal terminators.

References
----------

* Task: #3232. Parent decision: ``docs/decisions/governed-delete-operations.md``.
* Precedent (first governed delete): #3198.
* Additive-write precedent: :mod:`meho_backplane.connectors.pfsense.ops_write`.
* pfSense config.xml tracker semantics:
  https://forum.netgate.com/topic/82877/purpose-of-tracker-on-pfsense-config-rules
"""

from __future__ import annotations

import ipaddress
import re
from typing import TYPE_CHECKING, Any

from defusedxml.ElementTree import ParseError, fromstring

from meho_backplane.connectors.pfsense.ops import PfSenseOp
from meho_backplane.connectors.pfsense.ops_read import parse_gateways_xml
from meho_backplane.connectors.pfsense.ops_write import (
    _GATEWAY_NAME_RE,
    _apply_playback,
    _php_squote,
    _read_config_xml,
    _validate_gateway_name,
    _validate_network_cidr,
    assert_only_own_object_changed,
    parse_static_routes_xml,
    serialized_config_write,
)
from meho_backplane.connectors.pfsense.refusal import PfSenseRefusedError
from meho_backplane.operations._preview import PreviewContext, register_preview_builder

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.pfsense.connector import PfSenseConnector

__all__ = [
    "DELETE_OPS",
    "find_alias_references",
    "find_gateway_references",
    "parse_aliases_xml",
    "parse_nat_port_forwards_xml",
    "pfsense_alias_delete",
    "pfsense_alias_member_remove",
    "pfsense_gateway_delete",
    "pfsense_nat_delete",
    "pfsense_route_static_delete",
    "register_pfsense_delete_preview_builders",
]

# A pfSense rule ``<tracker>`` is an integer creation-time id (``time()``
# based). Digits-only -- injection-safe, and rejects a caller trying to
# pass a positional index or a description as the identity.
_TRACKER_RE = re.compile(r"^[0-9]{1,20}$")

# pfSense alias names are word characters (its own validator is
# ``^[a-zA-Z0-9_]+$``). Bounded + metacharacter-free, so the value is safe
# to emit into the playback fragment and to compare as a reference token.
_ALIAS_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")

# An alias member (one space-separated ``<address>`` token) is an IP, a
# CIDR, an FQDN host, or a port / port range. This allowlist covers all of
# those (letters / digits / dot / colon / slash / dash / underscore) and
# nothing else -- no whitespace (a member is a single token, never a list),
# no shell metacharacters, no PHP string-literal terminators -- so the value
# is safe to emit into the playback fragment and to compare as an exact
# ``<address>`` token.
_MEMBER_VALUE_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,255}$")


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def _validate_tracker(value: Any) -> str:
    """Return *value* if it is a valid NAT-rule tracker id, else raise."""
    if not isinstance(value, str) or not _TRACKER_RE.fullmatch(value):
        raise ValueError(
            "tracker must be the rule's stable numeric <tracker> id "
            f"(^[0-9]{{1,20}}$); got {value!r}. Read the current NAT rules "
            "first to find a rule's tracker -- this op never deletes by "
            "position or description."
        )
    return value


def _validate_alias_name(value: Any) -> str:
    """Return *value* if it is a valid pfSense alias name, else raise."""
    if not isinstance(value, str) or not _ALIAS_NAME_RE.fullmatch(value):
        raise ValueError(
            "alias name must match ^[A-Za-z0-9_]{1,64}$ (alphanumeric, "
            f"underscore); got {value!r}"
        )
    return value


def _validate_member_value(value: Any) -> str:
    """Return *value* if it is a valid alias member token, else raise.

    A member is one ``<address>`` token -- an IP, CIDR, FQDN host, or port /
    port range. Matched exactly against a stored token (never canonicalised),
    so ``pfsense.alias.member.remove`` removes precisely the entry the caller
    named. Allowlist: ``^[A-Za-z0-9_.:/-]{1,255}$`` (no whitespace -- a member
    is a single token, never a space-separated list).
    """
    if not isinstance(value, str) or not _MEMBER_VALUE_RE.fullmatch(value):
        raise ValueError(
            "member value must match ^[A-Za-z0-9_.:/-]{1,255}$ (a single "
            "IP / CIDR / host / port token, no spaces); "
            f"got {value!r}"
        )
    return value


def _alias_members(address: str | None) -> list[str]:
    """Split an alias ``<address>`` string into its member tokens.

    pfSense stores an alias's members as a whitespace-separated
    ``<address>`` string. ``str.split()`` (no args) splits on any whitespace
    run and drops empties -- matching the ``preg_split('/\\s+/', trim(...))``
    the removal playback uses, so the Python member count and the PHP one
    agree.
    """
    return (address or "").split()


# ---------------------------------------------------------------------------
# config.xml parsing
# ---------------------------------------------------------------------------


def _child_text(element: Any, tag: str) -> str | None:
    """Return the text of *tag* under *element*, or ``None``.

    *element* is a ``defusedxml``-parsed node; defusedxml ships no type
    stubs, so it surfaces as ``Any`` (annotating it with the stdlib
    ``Element`` type would re-introduce the ``xml.etree`` import Semgrep
    flags as an XXE vector). Mirrors
    :func:`meho_backplane.connectors.pfsense.ops_write._child_text`.
    """
    child = element.find(tag)
    return child.text if child is not None else None


def _flatten_endpoint(element: Any) -> str:
    """Summarise a pfSense ``<source>`` / ``<destination>`` block to a string.

    pfSense serialises a rule endpoint as a nested block -- ``<any></any>``,
    ``<network>wanip</network>``, or ``<address>ALIAS_OR_IP</address>`` --
    with an optional ``<port>``. Flattened to a compact human string
    (``"any"`` / ``"10.0.0.0/24:443"`` / ``"WEB_SERVERS"``) for the
    blast-radius summary the approver reads. Returns ``"any"`` for a missing
    or empty block (the pfSense default).
    """
    if element is None:
        return "any"
    if element.find("any") is not None:
        base = "any"
    else:
        base = _child_text(element, "network") or _child_text(element, "address") or "any"
    port = _child_text(element, "port")
    return f"{base}:{port}" if port else base


def parse_nat_port_forwards_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse the ``<nat>`` port-forward rules from ``/cf/conf/config.xml``.

    Returns one dict per ``<nat><rule>`` (port-forward / ``rdr``) child, in
    document order, each carrying the fields the delete identity + the
    blast-radius summary need:

    .. code-block:: python

        {
            "tracker": "1585165239",      # the stable delete identity (or None)
            "associated_rule_id": "nat_...",  # linked filter rule id, or None
            "interface": "wan",
            "protocol": "tcp",
            "source": "any",
            "destination": "wanip:443",
            "target": "10.0.0.5",
            "local_port": "443",
            "descr": "web",
            "position": 1,                # 1-based, for the operator's reference only
        }

    ``position`` is informational -- it is **never** the delete key. Returns
    an empty list on any parse failure or an absent ``<nat>`` block. Only
    the port-forward ``<nat><rule>`` chain is parsed (outbound / 1:1 NAT are
    a separate config sub-tree, out of this op's scope).

    >>> xml = (
    ...     "<pfsense><nat><rule><tracker>1585165239</tracker>"
    ...     "<interface>wan</interface><protocol>tcp</protocol>"
    ...     "<target>10.0.0.5</target><local-port>443</local-port>"
    ...     "<destination><network>wanip</network><port>443</port></destination>"
    ...     "</rule></nat></pfsense>"
    ... )
    >>> parse_nat_port_forwards_xml(xml)[0]["tracker"]
    '1585165239'
    >>> parse_nat_port_forwards_xml(xml)[0]["destination"]
    'wanip:443'
    """
    if not xml_text.strip():
        return []
    try:
        root = fromstring(xml_text)
    except ParseError:
        return []
    nat_root = root if root.tag == "nat" else root.find(".//nat")
    if nat_root is None:
        return []
    rows: list[dict[str, Any]] = []
    for position, item in enumerate(nat_root.findall("rule"), start=1):
        rows.append(
            {
                "tracker": _child_text(item, "tracker"),
                "associated_rule_id": _child_text(item, "associated-rule-id"),
                "interface": _child_text(item, "interface"),
                "protocol": _child_text(item, "protocol"),
                "source": _flatten_endpoint(item.find("source")),
                "destination": _flatten_endpoint(item.find("destination")),
                "target": _child_text(item, "target"),
                "local_port": _child_text(item, "local-port"),
                "descr": _child_text(item, "descr"),
                "position": position,
            }
        )
    return rows


def parse_aliases_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse the ``<aliases>`` block from ``/cf/conf/config.xml``.

    Returns one dict per ``<alias>`` child with ``name``, ``type``,
    ``address``, and ``descr`` keys (``None`` for a missing tag). Returns an
    empty list on any parse failure or an absent ``<aliases>`` block.

    >>> xml = (
    ...     "<pfsense><aliases><alias><name>WEB</name><type>host</type>"
    ...     "<address>192.0.2.10</address></alias></aliases></pfsense>"
    ... )
    >>> parse_aliases_xml(xml)[0]["name"]
    'WEB'
    """
    if not xml_text.strip():
        return []
    try:
        root = fromstring(xml_text)
    except ParseError:
        return []
    aliases_root = root if root.tag == "aliases" else root.find(".//aliases")
    if aliases_root is None:
        return []
    rows: list[dict[str, Any]] = []
    for item in aliases_root.findall("alias"):
        rows.append(
            {
                "name": _child_text(item, "name"),
                "type": _child_text(item, "type"),
                "address": _child_text(item, "address"),
                "descr": _child_text(item, "descr"),
            }
        )
    return rows


def _endpoint_tokens(element: Any) -> list[str]:
    """Return the alias-accepting field values of a ``<source>``/``<destination>``.

    A rule endpoint references an alias by putting the alias name in its
    ``<address>`` (address alias) or ``<port>`` (port alias). Both are
    collected so the reference scan catches either.
    """
    if element is None:
        return []
    tokens: list[str] = []
    for tag in ("address", "port"):
        val = _child_text(element, tag)
        if val:
            tokens.append(val)
    return tokens


def _reference_row(kind: str, element: Any, name_from: str = "tracker") -> dict[str, Any]:
    """Build a named referrer row for the fail-closed refusal message."""
    return {
        "kind": kind,
        "id": _child_text(element, name_from),
        "descr": _child_text(element, "descr"),
    }


#: Longest list of referrers a ``referenced`` refusal names, in characters.
#: The dispatcher keeps 2048 characters of the error's ``remediation``; the
#: rest of the text fits in what is left.
_REFERRERS_TEXT_BUDGET = 1700


def _referenced_refusal(
    op_id: str, kind: str, name: str, references: list[dict[str, Any]]
) -> PfSenseRefusedError:
    """The ``referenced`` refusal: the count first, then every referrer.

    When the list is longer than :data:`_REFERRERS_TEXT_BUDGET`, it names the
    referrers that fit, says how many more there are, and points to
    ``pfsense.config.show``: every referrer names *name* in the config it
    returns. The text says that this read waits for a person with the shipped
    policy.
    """
    labels = [
        f"{r['kind']}({r.get('id') or '?'}{': ' + r['descr'] if r.get('descr') else ''})"
        for r in references
    ]
    shown: list[str] = []
    used = 0
    for label in labels:
        used += len(label) + 2
        if used > _REFERRERS_TEXT_BUDGET:
            break
        shown.append(label)
    listing = ", ".join(shown)
    if len(shown) < len(labels):
        listing += (
            f", and {len(labels) - len(shown)} more: run pfsense.config.show and "
            f"search its config_xml for {name!r} to find every one (with the "
            "shipped policy this read waits for a person)"
        )
    return PfSenseRefusedError(
        op_id,
        "referenced",
        (
            f"{kind} {name!r} is still referenced by {len(references)} object(s); "
            "refusing to delete (fail-closed) -- remove or repoint each one first: "
            f"[{listing}]"
        ),
    )


def find_alias_references(xml_text: str, alias_name: str) -> list[dict[str, Any]]:
    """Return the config objects that reference *alias_name* (fail-closed guard).

    Scans the same reference surface pfSense's own delete guard checks, so a
    delete that pfSense would refuse ("Cannot delete alias. Currently in use
    by ...") is refused here too -- **before** any mutation:

    * **Other aliases** -- a nested alias whose ``<address>`` lists
      *alias_name* as a space-separated token.
    * **Filter rules** (``<filter><rule>``) -- source / destination
      ``<address>`` or ``<port>``.
    * **NAT port-forward rules** (``<nat><rule>``) -- source / destination
      ``<address>`` / ``<port>``, ``<target>``, ``<local-port>``.
    * **NAT outbound rules** (``<nat><outbound><rule>``) -- source /
      destination ``<network>`` / ``<port>``, ``<sourceport>``,
      ``<dstport>``, ``<target>``.
    * **1:1 NAT** (``<nat><onetoone>``) -- source / destination
      ``<address>`` and ``<external>``.

    Returns one ``{kind, id, descr}`` row per referrer so the refusal can
    name every one (``id`` is the rule tracker or the referring alias name).
    An empty list means the alias is safe to delete. Returns an empty list
    on parse failure only after a successful parse would have found nothing;
    a genuinely unparseable config yields ``[]`` here but the handler's own
    ``config.xml`` read-and-parse guards catch a broken config first.
    """
    if not xml_text.strip():
        return []
    try:
        root = fromstring(xml_text)
    except ParseError:
        return []
    refs: list[dict[str, Any]] = []

    # Nested aliases: another alias whose address lists this name as a token.
    aliases_root = root if root.tag == "aliases" else root.find(".//aliases")
    if aliases_root is not None:
        for alias in aliases_root.findall("alias"):
            this_name = _child_text(alias, "name")
            if this_name == alias_name:
                continue  # the alias being deleted -- not a self-reference
            address = _child_text(alias, "address") or ""
            if alias_name in address.split():
                refs.append(
                    {"kind": "alias", "id": this_name, "descr": _child_text(alias, "descr")}
                )

    # Filter rules.
    filter_root = root.find(".//filter")
    if filter_root is not None:
        for rule in filter_root.findall("rule"):
            tokens = _endpoint_tokens(rule.find("source")) + _endpoint_tokens(
                rule.find("destination")
            )
            if alias_name in tokens:
                refs.append(_reference_row("filter_rule", rule))

    # NAT: port-forward, outbound, and 1:1.
    nat_root = root.find(".//nat")
    if nat_root is not None:
        for rule in nat_root.findall("rule"):
            tokens = (
                _endpoint_tokens(rule.find("source"))
                + _endpoint_tokens(rule.find("destination"))
                + [t for t in (_child_text(rule, "target"), _child_text(rule, "local-port")) if t]
            )
            if alias_name in tokens:
                refs.append(_reference_row("nat_rule", rule))
        outbound = nat_root.find("outbound")
        if outbound is not None:
            for rule in outbound.findall("rule"):
                tokens = [
                    t
                    for t in (
                        _child_text(rule.find("source"), "network")
                        if rule.find("source") is not None
                        else None,
                        _child_text(rule.find("destination"), "network")
                        if rule.find("destination") is not None
                        else None,
                        _child_text(rule, "sourceport"),
                        _child_text(rule, "dstport"),
                        _child_text(rule, "target"),
                    )
                    if t
                ]
                if alias_name in tokens:
                    refs.append(_reference_row("nat_outbound_rule", rule))
        for rule in nat_root.findall("onetoone"):
            tokens = _endpoint_tokens(rule.find("source")) + _endpoint_tokens(
                rule.find("destination")
            )
            external = _child_text(rule, "external")
            if external:
                tokens.append(external)
            if alias_name in tokens:
                refs.append(_reference_row("nat_onetoone_rule", rule))

    return refs


def _match_static_routes_canonical(xml_text: str, network: str) -> list[dict[str, Any]]:
    """Return the ``<route>`` rows whose canonical network equals *network*.

    Both the stored network and *network* (already canonical) are reduced to
    their canonical CIDR form before comparison, so a route stored with host
    bits set (``10.9.0.5/24``) matches a canonical query (``10.9.0.0/24``).
    Returns every match so the handler can refuse ``ambiguous`` when two
    routes canonicalise to the same network. A stored value that will not
    parse as a network is skipped (it cannot be the delete target).
    """
    matches: list[dict[str, Any]] = []
    for row in parse_static_routes_xml(xml_text):
        stored = row.get("network")
        if not isinstance(stored, str):
            continue
        try:
            if str(ipaddress.ip_network(stored.strip(), strict=False)) == network:
                matches.append(row)
        except ValueError:
            continue
    return matches


def find_gateway_references(xml_text: str, gateway_name: str) -> list[dict[str, Any]]:
    """Return the config objects that reference *gateway_name* (fail-closed guard).

    Scans the places in ``config.xml`` listed below that name a gateway, so a
    delete that would pull a gateway out from under a live consumer is refused
    **before** any mutation. Not checked yet: DNS server gateway settings
    (``<system><dnsNgw>``), which pfSense's own delete check also refuses on.

    * **Static routes** (``<staticroutes><route>``) -- a route whose
      ``<gateway>`` names this gateway.
    * **Gateway groups** (``<gateways><gateway_group>``) -- a group whose
      ``<item>`` (``GATEWAY|tier|vip``) names this gateway in its first
      pipe-delimited field.
    * **Default-gateway setting** -- the modern ``<gateways><defaultgw4>`` /
      ``<defaultgw6>`` pointer, or the legacy per-item ``<defaultgw/>`` flag on
      the ``gateway_item`` itself.
    * **Filter rules** (``<filter><rule>``) -- a rule whose ``<gateway>``
      policy-routes traffic out this gateway.
    * **Interface gateway bindings** (``<interfaces><wan|lan|optN>``) -- an
      interface whose ``<gateway>`` or ``<gatewayv6>`` names this gateway as
      its upstream. pfSense's own GUI silently clears the owning interface's
      binding on delete; here it is refused instead, so the operator repoints
      it on purpose.

    Returns one ``{kind, id, descr}`` row per referrer so the refusal can name
    every one (``id`` is the route's network, the group name, the
    default-gateway setting key, the filter rule's ``tracker``, or the
    interface key such as ``opt1``). An empty list means the gateway is safe to
    delete. Returns an empty list on parse failure (the handler's own read /
    parse guards catch a broken config first).
    """
    if not xml_text.strip():
        return []
    try:
        root = fromstring(xml_text)
    except ParseError:
        return []
    refs: list[dict[str, Any]] = []

    # Static routes pointing at the gateway.
    sr_root = root.find(".//staticroutes")
    if sr_root is not None:
        for route in sr_root.findall("route"):
            if _child_text(route, "gateway") == gateway_name:
                refs.append(
                    {
                        "kind": "static_route",
                        "id": _child_text(route, "network"),
                        "descr": _child_text(route, "descr"),
                    }
                )

    gw_root = root.find(".//gateways")
    if gw_root is not None:
        # Gateway groups listing the gateway as a member.
        for group in gw_root.findall("gateway_group"):
            for item in group.findall("item"):
                token = (item.text or "").split("|", 1)[0].strip()
                if token == gateway_name:
                    refs.append(
                        {
                            "kind": "gateway_group",
                            "id": _child_text(group, "name"),
                            "descr": _child_text(group, "descr"),
                        }
                    )
                    break  # one referrer row per group, however many tiers name it
        # Modern default-gateway pointers.
        for tag in ("defaultgw4", "defaultgw6"):
            dgw = gw_root.find(tag)
            if dgw is not None and (dgw.text or "").strip() == gateway_name:
                refs.append({"kind": "default_gateway", "id": tag, "descr": None})
        # Legacy per-item default flag on the gateway being deleted.
        for item in gw_root.findall("gateway_item"):
            if _child_text(item, "name") == gateway_name and item.find("defaultgw") is not None:
                refs.append({"kind": "default_gateway", "id": "gateway_item_flag", "descr": None})

    refs.extend(_filter_rule_gateway_refs(root, gateway_name))
    refs.extend(_interface_gateway_refs(root, gateway_name))
    return refs


def _filter_rule_gateway_refs(root: Any, gateway_name: str) -> list[dict[str, Any]]:
    """Return a ``filter_rule`` row for each firewall rule policy-routed via *gateway_name*."""
    filter_root = root.find("filter")
    if filter_root is None:
        return []
    return [
        _reference_row("filter_rule", rule)
        for rule in filter_root.findall("rule")
        if _child_text(rule, "gateway") == gateway_name
    ]


def _interface_gateway_refs(root: Any, gateway_name: str) -> list[dict[str, Any]]:
    """Return an ``interface_gateway`` row for each interface bound to *gateway_name*.

    One row per interface, even when both its IPv4 ``<gateway>`` and IPv6
    ``<gatewayv6>`` name the gateway. ``id`` is the interface key (``wan``,
    ``lan``, ``optN``); ``descr`` is the interface's friendly name.
    """
    if_root = root.find("interfaces")
    if if_root is None:
        return []
    return [
        {"kind": "interface_gateway", "id": iface.tag, "descr": _child_text(iface, "descr")}
        for iface in if_root
        if gateway_name in (_child_text(iface, "gateway"), _child_text(iface, "gatewayv6"))
    ]


# ---------------------------------------------------------------------------
# pfSsh.php playback fragment construction
# ---------------------------------------------------------------------------


def _build_nat_delete_playback(tracker: str) -> str:
    """Return the raw-PHP playback fragment that deletes ONE NAT rule by tracker.

    Removes only the ``<nat><rule>`` whose ``<tracker>`` matches, reindexes
    the array, and persists **only when exactly one** entry was removed
    (``$meho_removed === 1``) -- so a concurrent 0- or 2-match state
    persists nothing. Applies via ``filter_configure()`` (NAT rules compile
    into the pf ruleset).
    """
    lines = [
        "global $config;",
        f"$meho_tracker = {_php_squote(tracker)};",
        "$meho_removed = 0;",
        "if (is_array($config['nat']) && is_array($config['nat']['rule'])) {",
        "  foreach ($config['nat']['rule'] as $meho_i => $meho_r) {",
        "    if (isset($meho_r['tracker']) && (string)$meho_r['tracker'] === $meho_tracker) {",
        "      unset($config['nat']['rule'][$meho_i]);",
        "      $meho_removed++;",
        "    }",
        "  }",
        "  if ($meho_removed > 0) {",
        "    $config['nat']['rule'] = array_values($config['nat']['rule']);",
        "  }",
        "}",
        "if ($meho_removed === 1) {",
        f"  write_config({_php_squote('meho: delete nat rule tracker ' + tracker)});",
        "  filter_configure();",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _build_alias_delete_playback(name: str) -> str:
    """Return the raw-PHP playback fragment that deletes ONE alias by name.

    Removes only the ``<aliases><alias>`` whose ``<name>`` matches,
    reindexes, and persists **only when exactly one** entry was removed.
    Applies via ``filter_configure()`` (aliases compile into pf tables).
    """
    lines = [
        "global $config;",
        f"$meho_name = {_php_squote(name)};",
        "$meho_removed = 0;",
        "if (is_array($config['aliases']) && is_array($config['aliases']['alias'])) {",
        "  foreach ($config['aliases']['alias'] as $meho_i => $meho_a) {",
        "    if (isset($meho_a['name']) && (string)$meho_a['name'] === $meho_name) {",
        "      unset($config['aliases']['alias'][$meho_i]);",
        "      $meho_removed++;",
        "    }",
        "  }",
        "  if ($meho_removed > 0) {",
        "    $config['aliases']['alias'] = array_values($config['aliases']['alias']);",
        "  }",
        "}",
        "if ($meho_removed === 1) {",
        f"  write_config({_php_squote('meho: delete alias ' + name)});",
        "  filter_configure();",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _build_route_delete_playback(network_exact: str) -> str:
    """Return the raw-PHP playback fragment that deletes ONE static route.

    Removes only the ``<staticroutes><route>`` whose ``<network>`` matches
    *network_exact* (the route's exact stored string -- the handler resolves
    the canonical query to this single stored value first, so a
    non-canonical-but-equal stored route is deleted by its real key),
    reindexes, and persists **only when exactly one** entry was removed
    (``$meho_removed === 1``). Applies via ``system_routing_configure()``
    (route-table apply only -- never an interface re-enumeration).
    """
    lines = [
        "global $config;",
        f"$meho_network = {_php_squote(network_exact)};",
        "$meho_removed = 0;",
        "if (is_array($config['staticroutes']) && is_array($config['staticroutes']['route'])) {",
        "  foreach ($config['staticroutes']['route'] as $meho_i => $meho_r) {",
        "    if (isset($meho_r['network']) && (string)$meho_r['network'] === $meho_network) {",
        "      unset($config['staticroutes']['route'][$meho_i]);",
        "      $meho_removed++;",
        "    }",
        "  }",
        "  if ($meho_removed > 0) {",
        "    $config['staticroutes']['route'] = array_values($config['staticroutes']['route']);",
        "  }",
        "}",
        "if ($meho_removed === 1) {",
        f"  write_config({_php_squote('meho: delete static route ' + network_exact)});",
        "  system_routing_configure();",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _build_gateway_delete_playback(name: str) -> str:
    """Return the raw-PHP playback fragment that deletes ONE gateway_item by name.

    Removes only the ``<gateways><gateway_item>`` whose ``<name>`` matches,
    reindexes, and persists **only when exactly one** entry was removed.
    Applies via ``system_routing_configure()`` (routing / gateway apply --
    never an interface re-enumeration that could stun the operator's path).
    """
    lines = [
        "global $config;",
        f"$meho_name = {_php_squote(name)};",
        "$meho_removed = 0;",
        "if (is_array($config['gateways']) && is_array($config['gateways']['gateway_item'])) {",
        "  foreach ($config['gateways']['gateway_item'] as $meho_i => $meho_g) {",
        "    if (isset($meho_g['name']) && (string)$meho_g['name'] === $meho_name) {",
        "      unset($config['gateways']['gateway_item'][$meho_i]);",
        "      $meho_removed++;",
        "    }",
        "  }",
        "  if ($meho_removed > 0) {",
        "    $config['gateways']['gateway_item'] = "
        "array_values($config['gateways']['gateway_item']);",
        "  }",
        "}",
        "if ($meho_removed === 1) {",
        f"  write_config({_php_squote('meho: delete gateway ' + name)});",
        "  system_routing_configure();",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _build_alias_member_remove_playback(name: str, value: str) -> str:
    """Return the raw-PHP fragment that removes ONE member from an alias.

    A read-modify-write on the SHARED alias object: split ``<address>`` on
    whitespace, drop the **first** token equal to *value* (and its
    positionally-aligned ``<detail>`` entry), and rejoin -- keeping the alias
    and every other member. Persists **only when** exactly one alias matched
    the name (``$meho_matched === 1``) *and* the member removal actually
    applied (``$meho_applied === 1``, which requires exactly one token
    removed AND at least one member surviving) -- so an empty-out (last
    member) never persists, defence-in-depth behind the handler's
    ``last_member`` refusal. Applies via ``filter_configure()`` (aliases
    compile into pf tables).
    """
    lines = [
        "global $config;",
        f"$meho_name = {_php_squote(name)};",
        f"$meho_value = {_php_squote(value)};",
        "$meho_matched = 0;",
        "$meho_applied = 0;",
        "if (is_array($config['aliases']) && is_array($config['aliases']['alias'])) {",
        "  foreach ($config['aliases']['alias'] as $meho_i => $meho_a) {",
        "    if (!isset($meho_a['name']) || (string)$meho_a['name'] !== $meho_name) { continue; }",
        "    $meho_matched++;",
        "    $meho_addr = array();",
        "    if (isset($meho_a['address'])) {",
        "      foreach (preg_split('/\\s+/', trim((string)$meho_a['address'])) as $meho_t) {",
        "        if ($meho_t !== '') { $meho_addr[] = $meho_t; }",
        "      }",
        "    }",
        "    $meho_det = isset($meho_a['detail']) ? explode('||', (string)$meho_a['detail']) "
        ": array();",
        "    $meho_new_addr = array();",
        "    $meho_new_det = array();",
        "    $meho_removed = 0;",
        "    foreach ($meho_addr as $meho_j => $meho_tok) {",
        "      if ($meho_tok === $meho_value && $meho_removed === 0) {",
        "        $meho_removed++;",
        "        continue;",
        "      }",
        "      $meho_new_addr[] = $meho_tok;",
        "      if (isset($meho_det[$meho_j])) { $meho_new_det[] = $meho_det[$meho_j]; }",
        "    }",
        "    if ($meho_removed === 1 && count($meho_new_addr) >= 1) {",
        "      $config['aliases']['alias'][$meho_i]['address'] = implode(' ', $meho_new_addr);",
        "      $config['aliases']['alias'][$meho_i]['detail'] = implode('||', $meho_new_det);",
        "      $meho_applied = 1;",
        "    }",
        "  }",
        "}",
        "if ($meho_matched === 1 && $meho_applied === 1) {",
        f"  write_config({_php_squote('meho: remove alias member ' + value + ' from ' + name)});",
        "  filter_configure();",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _script_token(value: str) -> str:
    """Return a filename-safe token for a playback script name."""
    return re.sub(r"[^A-Za-z0-9]", "_", value)


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


@serialized_config_write
async def pfsense_nat_delete(
    self: PfSenseConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``pfsense.nat.delete`` -- governed single-rule NAT delete.

    Sequence: validate ``tracker`` -> read ``config.xml`` -> match
    port-forward rules by tracker. **Fail-closed pre-check:** 0 matches ->
    ``not_found``, >1 matches -> ``ambiguous`` (never guess). Exactly one ->
    stage + play back the delete-by-tracker fragment (which persists only on
    a single removal), then read ``config.xml`` back and verify the rule is
    **absent** *and* the surviving rule count dropped by **exactly one** --
    proving a surgical single-object delete, never a bulk one. Runs at
    dispatch time (post-approval), so a rule recreated with a new tracker
    between park and approval is a different object and resolves to
    ``not_found``.

    Returns ``{op_class, resource, status, tracker, matched, removed,
    rules_before, rules_after, verified, guidance}``. ``removed`` carries
    the deleted rule's identity on success (else ``None``).
    """
    tracker = _validate_tracker(params.get("tracker"))

    before = await _read_config_xml(self, target, operator)
    rules_before = parse_nat_port_forwards_xml(before)
    matches = [r for r in rules_before if r.get("tracker") == tracker]

    result: dict[str, Any] = {
        "op_class": "delete",
        "resource": "nat_rule",
        "tracker": tracker,
        "matched": len(matches),
        "removed": None,
        "rules_before": len(rules_before),
        "rules_after": None,
        "verified": False,
    }
    if not matches:
        return {
            **result,
            "status": "not_found",
            "guidance": (
                f"no port-forward NAT rule with tracker {tracker!r} in config.xml "
                f"({len(rules_before)} port-forward rule(s) present); nothing deleted"
            ),
        }
    if len(matches) > 1:
        raise PfSenseRefusedError(
            "pfsense.nat.delete",
            "ambiguous",
            (
                f"{len(matches)} port-forward NAT rules share tracker {tracker!r} "
                "(corrupt config); refusing to delete -- an operator must "
                "disambiguate the duplicate trackers first"
            ),
        )

    rule = matches[0]
    await _apply_playback(
        self,
        target,
        script_name=f"meho_nat_delete_{_script_token(tracker)}",
        script_body=_build_nat_delete_playback(tracker),
        operator=operator,
    )

    after = await _read_config_xml(self, target, operator)
    rules_after = parse_nat_port_forwards_xml(after)
    still_present = any(r.get("tracker") == tracker for r in rules_after)
    removed_exactly_one = len(rules_after) == len(rules_before) - 1
    if still_present or not removed_exactly_one:
        raise RuntimeError(
            f"nat.delete verification failed for tracker {tracker!r}: "
            f"present_after={still_present}, rules {len(rules_before)}->{len(rules_after)} "
            "(expected exactly one fewer); the pfSsh.php playback did not persist a "
            "clean single-rule delete"
        )
    assert_only_own_object_changed(
        before,
        after,
        op="nat.delete",
        section="nat",
        item_tag="rule",
        key_tag="tracker",
        key=tracker,
    )
    return {
        **result,
        "status": "deleted",
        "removed": rule,
        "rules_after": len(rules_after),
        "verified": True,
        "guidance": None,
    }


@serialized_config_write
async def pfsense_alias_delete(
    self: PfSenseConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``pfsense.alias.delete`` -- governed single-alias delete.

    Sequence: validate ``name`` -> read ``config.xml`` -> match aliases by
    exact name. **Fail-closed pre-checks:** 0 matches -> ``not_found``, >1 ->
    ``ambiguous``; then a **dependency check** -- if any filter rule, NAT
    rule (port-forward / outbound / 1:1), or other alias still references the
    name, refuse with ``referenced`` and name every referrer, deleting
    nothing (mirrors pfSense's own in-use guard). Only a single,
    unreferenced alias is deleted: stage + play back the delete-by-name
    fragment (persists only on a single removal), then read ``config.xml``
    back and verify the alias is **absent** *and* the alias count dropped by
    **exactly one**. Runs at dispatch time (post-approval), so a reference
    added between park and approval is still caught.

    Returns ``{op_class, resource, status, name, matched, removed,
    references, reference_count, aliases_before, aliases_after, verified,
    guidance}``.
    """
    name = _validate_alias_name(params.get("name"))

    before = await _read_config_xml(self, target, operator)
    aliases_before = parse_aliases_xml(before)
    matches = [a for a in aliases_before if a.get("name") == name]

    result: dict[str, Any] = {
        "op_class": "delete",
        "resource": "alias",
        "name": name,
        "matched": len(matches),
        "removed": None,
        "references": [],
        "reference_count": 0,
        "aliases_before": len(aliases_before),
        "aliases_after": None,
        "verified": False,
    }
    if not matches:
        return {
            **result,
            "status": "not_found",
            "guidance": (
                f"no alias named {name!r} in config.xml "
                f"({len(aliases_before)} alias(es) present); nothing deleted"
            ),
        }
    if len(matches) > 1:
        raise PfSenseRefusedError(
            "pfsense.alias.delete",
            "ambiguous",
            (
                f"{len(matches)} aliases share the name {name!r} (corrupt config); "
                "refusing to delete -- an operator must disambiguate first"
            ),
        )

    references = find_alias_references(before, name)
    if references:
        raise _referenced_refusal("pfsense.alias.delete", "alias", name, references)

    alias = matches[0]
    await _apply_playback(
        self,
        target,
        script_name=f"meho_alias_delete_{_script_token(name)}",
        script_body=_build_alias_delete_playback(name),
        operator=operator,
    )

    after = await _read_config_xml(self, target, operator)
    aliases_after = parse_aliases_xml(after)
    still_present = any(a.get("name") == name for a in aliases_after)
    removed_exactly_one = len(aliases_after) == len(aliases_before) - 1
    if still_present or not removed_exactly_one:
        raise RuntimeError(
            f"alias.delete verification failed for {name!r}: present_after={still_present}, "
            f"aliases {len(aliases_before)}->{len(aliases_after)} (expected exactly one "
            "fewer); the pfSsh.php playback did not persist a clean single-alias delete"
        )
    assert_only_own_object_changed(
        before,
        after,
        op="alias.delete",
        section="aliases",
        item_tag="alias",
        key_tag="name",
        key=name,
    )
    return {
        **result,
        "status": "deleted",
        "removed": alias,
        "aliases_after": len(aliases_after),
        "verified": True,
        "guidance": None,
    }


@serialized_config_write
async def pfsense_route_static_delete(
    self: PfSenseConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``pfsense.route.static.delete`` -- inverse of the add op.

    Sequence: validate + canonicalise ``network`` -> read ``config.xml`` ->
    canonical-match static routes. **Fail-closed pre-check:** 0 matches ->
    ``not_found``, >1 (two routes canonicalising to the same network) ->
    ``ambiguous`` (never guess). Exactly one -> stage + play back the
    delete-by-network fragment (keyed on the route's *exact stored* network
    string, persisting only on a single removal, then
    ``system_routing_configure()``), then read ``config.xml`` back and verify
    the route is **absent** *and* the route count dropped by **exactly one**.

    Returns ``{op_class, resource, status, network, matched, removed,
    routes_before, routes_after, verified, guidance}``.
    """
    network = _validate_network_cidr(params.get("network"))

    before = await _read_config_xml(self, target, operator)
    routes_before = parse_static_routes_xml(before)
    matches = _match_static_routes_canonical(before, network)

    result: dict[str, Any] = {
        "op_class": "delete",
        "resource": "static_route",
        "network": network,
        "matched": len(matches),
        "removed": None,
        "routes_before": len(routes_before),
        "routes_after": None,
        "verified": False,
    }
    if not matches:
        return {
            **result,
            "status": "not_found",
            "guidance": (
                f"no static route for network {network!r} in config.xml "
                f"({len(routes_before)} route(s) present); nothing deleted"
            ),
        }
    if len(matches) > 1:
        raise PfSenseRefusedError(
            "pfsense.route.static.delete",
            "ambiguous",
            (
                f"{len(matches)} static routes canonicalise to {network!r} "
                "(corrupt config); refusing to delete -- an operator must "
                "disambiguate the duplicate routes first"
            ),
        )

    route = matches[0]
    stored_network = route["network"]  # exact stored string -- the PHP delete key
    await _apply_playback(
        self,
        target,
        script_name=f"meho_route_delete_{_script_token(network)}",
        script_body=_build_route_delete_playback(stored_network),
        operator=operator,
    )

    after = await _read_config_xml(self, target, operator)
    routes_after = parse_static_routes_xml(after)
    still_present = bool(_match_static_routes_canonical(after, network))
    removed_exactly_one = len(routes_after) == len(routes_before) - 1
    if still_present or not removed_exactly_one:
        raise RuntimeError(
            f"route.static.delete verification failed for {network!r}: "
            f"present_after={still_present}, routes {len(routes_before)}->{len(routes_after)} "
            "(expected exactly one fewer); the pfSsh.php playback did not persist a "
            "clean single-route delete"
        )
    assert_only_own_object_changed(
        before,
        after,
        op="route.static.delete",
        section="staticroutes",
        item_tag="route",
        key_tag="network",
        key=stored_network,
    )
    return {
        **result,
        "status": "deleted",
        "removed": route,
        "routes_after": len(routes_after),
        "verified": True,
        "guidance": None,
    }


@serialized_config_write
async def pfsense_gateway_delete(
    self: PfSenseConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``pfsense.gateway.delete`` -- inverse of the add op.

    Sequence: validate ``name`` -> read ``config.xml`` -> match gateways by
    exact name. **Fail-closed pre-checks:** 0 matches -> ``not_found``, >1 ->
    ``ambiguous``; then a **dependency check** (mirrors ``alias.delete``) --
    if any static route, gateway group, default-gateway setting, filter rule,
    or interface binding still uses the gateway, refuse with ``referenced``
    and name every referrer, deleting nothing (so a gateway is never pulled
    out from under a live route). Only a single, unreferenced gateway is
    deleted: stage + play back the
    delete-by-name fragment (persists only on a single removal, then
    ``system_routing_configure()``), then read ``config.xml`` back and verify
    the gateway is **absent** *and* the count dropped by **exactly one**. Runs
    at dispatch time (post-approval), so a reference added between park and
    approval is still caught.

    Returns ``{op_class, resource, status, name, matched, removed,
    references, reference_count, gateways_before, gateways_after, verified,
    guidance}``.
    """
    name = _validate_gateway_name(params.get("name"))

    before = await _read_config_xml(self, target, operator)
    gateways_before = parse_gateways_xml(before)
    matches = [g for g in gateways_before if g.get("name") == name]

    result: dict[str, Any] = {
        "op_class": "delete",
        "resource": "gateway",
        "name": name,
        "matched": len(matches),
        "removed": None,
        "references": [],
        "reference_count": 0,
        "gateways_before": len(gateways_before),
        "gateways_after": None,
        "verified": False,
    }
    if not matches:
        return {
            **result,
            "status": "not_found",
            "guidance": (
                f"no gateway named {name!r} in config.xml "
                f"({len(gateways_before)} gateway(s) present); nothing deleted"
            ),
        }
    if len(matches) > 1:
        raise PfSenseRefusedError(
            "pfsense.gateway.delete",
            "ambiguous",
            (
                f"{len(matches)} gateways share the name {name!r} (corrupt config); "
                "refusing to delete -- an operator must disambiguate first"
            ),
        )

    references = find_gateway_references(before, name)
    if references:
        raise _referenced_refusal("pfsense.gateway.delete", "gateway", name, references)

    gateway = matches[0]
    script_name = f"meho_gateway_delete_{_script_token(name)}"
    script_body = _build_gateway_delete_playback(name)

    # A ``pfSsh.php playback`` exits 0 even when ``write_config()`` never
    # committed: a transient pfSense-runtime persistence race (a concurrent
    # config-write / gateway event re-serialising an in-memory ``$config``
    # snapshot that still carried the gateway) can leave config.xml untouched
    # (#3529 -- observed on an unreferenced gateway whose delete would
    # otherwise apply cleanly). The single-shot ``_apply_playback`` cannot see
    # this; only the read-back below can. The delete fragment is idempotent (it
    # re-matches the gateway by name and persists only on a single removal), so
    # a non-persisting read-back is retried once and re-verified before we fail
    # closed.
    max_attempts = 2
    for attempt in range(1, max_attempts + 1):
        await _apply_playback(
            self,
            target,
            script_name=script_name,
            script_body=script_body,
            operator=operator,
        )
        after = await _read_config_xml(self, target, operator)
        gateways_after = parse_gateways_xml(after)
        still_present = any(g.get("name") == name for g in gateways_after)
        removed_exactly_one = len(gateways_after) == len(gateways_before) - 1
        if not still_present and removed_exactly_one:
            break
        if attempt >= max_attempts:
            raise RuntimeError(
                f"gateway.delete verification failed for {name!r} after {attempt} "
                f"apply attempt(s): present_after={still_present}, gateways "
                f"{len(gateways_before)}->{len(gateways_after)} (expected exactly one "
                "fewer); the pfSsh.php playback did not persist a clean single-gateway "
                "delete"
            )
    assert_only_own_object_changed(
        before,
        after,
        op="gateway.delete",
        section="gateways",
        item_tag="gateway_item",
        key_tag="name",
        key=name,
    )

    return {
        **result,
        "status": "deleted",
        "removed": gateway,
        "gateways_after": len(gateways_after),
        "verified": True,
        "guidance": None,
    }


@serialized_config_write
async def pfsense_alias_member_remove(
    self: PfSenseConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``pfsense.alias.member.remove`` -- trim one shared-alias member.

    Removes ONE member from a firewall alias **without deleting the alias**:
    the shared-alias case, where an alias shared across environments must keep
    its other members and its identity. Sequence: validate ``name`` + ``value``
    -> read ``config.xml`` -> match aliases by exact name. **Fail-closed
    pre-checks:** 0 name matches -> ``not_found``, >1 -> ``ambiguous``; then
    within the single alias, count occurrences of ``value`` among its members:
    0 -> ``member_not_found``, >1 -> ``ambiguous`` (a degenerate duplicate,
    refuse); exactly one -> proceed. **Idempotency + safety:** if that member
    is the alias's *only* member -> ``last_member`` (never empty a shared
    alias into deletion -- that is ``alias.delete``'s job). Only a valid,
    non-last member is removed: stage + play back the read-modify-write
    fragment (drop the token + its aligned ``<detail>`` entry, then
    ``filter_configure()``), then read ``config.xml`` back and verify the
    member is **gone**, the alias is **retained**, and every *other* member
    survives (the residual set is exactly the prior set minus ``value``).

    Returns ``{op_class, resource, status, alias, value, matched,
    member_matched, removed, members_before, members_after, residual_members,
    alias_retained, verified, guidance}``.
    """
    name = _validate_alias_name(params.get("name"))
    value = _validate_member_value(params.get("value"))

    before = await _read_config_xml(self, target, operator)
    aliases_before = parse_aliases_xml(before)
    matches = [a for a in aliases_before if a.get("name") == name]

    result: dict[str, Any] = {
        "op_class": "update",
        "resource": "alias_member",
        "alias": name,
        "value": value,
        "matched": len(matches),
        "member_matched": 0,
        "removed": False,
        "members_before": None,
        "members_after": None,
        "residual_members": None,
        "alias_retained": None,
        "verified": False,
    }
    if not matches:
        return {
            **result,
            "status": "not_found",
            "guidance": (
                f"no alias named {name!r} in config.xml "
                f"({len(aliases_before)} alias(es) present); nothing removed"
            ),
        }
    if len(matches) > 1:
        raise PfSenseRefusedError(
            "pfsense.alias.member.remove",
            "ambiguous",
            (
                f"{len(matches)} aliases share the name {name!r} (corrupt config); "
                "refusing to modify -- an operator must disambiguate first"
            ),
        )

    alias = matches[0]
    members = _alias_members(alias.get("address"))
    occurrences = members.count(value)
    result["member_matched"] = occurrences
    result["members_before"] = len(members)
    if occurrences == 0:
        return {
            **result,
            "status": "member_not_found",
            "guidance": (
                f"alias {name!r} has no member {value!r} "
                f"({len(members)} member(s): {members}); nothing removed"
            ),
        }
    if occurrences > 1:
        raise PfSenseRefusedError(
            "pfsense.alias.member.remove",
            "ambiguous",
            (
                f"member {value!r} appears {occurrences} times in alias {name!r} "
                "(degenerate duplicate); refusing to modify -- an operator must "
                "disambiguate first"
            ),
        )
    if len(members) == 1:
        raise PfSenseRefusedError(
            "pfsense.alias.member.remove",
            "last_member",
            (
                f"{value!r} is the ONLY member of alias {name!r}; refusing to remove "
                "it (fail-closed) -- emptying a shared alias into deletion is not this "
                "op's job. Use pfsense.alias.delete (with its own dependency guard) to "
                "delete the whole alias."
            ),
        )

    expected_residual = sorted(m for m in members if m != value)
    await _apply_playback(
        self,
        target,
        script_name=f"meho_alias_member_remove_{_script_token(name)}_{_script_token(value)}",
        script_body=_build_alias_member_remove_playback(name, value),
        operator=operator,
    )

    after = await _read_config_xml(self, target, operator)
    aliases_after = parse_aliases_xml(after)
    alias_after = next((a for a in aliases_after if a.get("name") == name), None)
    alias_retained = alias_after is not None
    members_after = _alias_members(alias_after.get("address")) if alias_after else []
    value_gone = value not in members_after
    dropped_exactly_one = len(members_after) == len(members) - 1
    others_survived = sorted(members_after) == expected_residual
    same_alias_count = len(aliases_after) == len(aliases_before)
    if not (
        alias_retained
        and value_gone
        and dropped_exactly_one
        and others_survived
        and same_alias_count
    ):
        raise RuntimeError(
            f"alias.member.remove verification failed for {value!r} in {name!r}: "
            f"alias_retained={alias_retained}, value_gone={value_gone}, "
            f"members {len(members)}->{len(members_after)} (expected exactly one fewer), "
            f"others_survived={others_survived}, aliases {len(aliases_before)}->"
            f"{len(aliases_after)} (expected unchanged); the pfSsh.php playback did not "
            "persist a clean single-member removal that retained the shared alias"
        )
    # The alias itself was checked above; this checks everything else.
    assert_only_own_object_changed(
        before,
        after,
        op="alias.member.remove",
        section="aliases",
        item_tag="alias",
        key_tag="name",
        key=name,
    )
    return {
        **result,
        "status": "removed",
        "removed": True,
        "members_after": len(members_after),
        "residual_members": members_after,
        "alias_retained": True,
        "verified": True,
        "guidance": None,
    }


# ---------------------------------------------------------------------------
# Blast-radius preview builders (#3197 mandatory destructive-tier block)
# ---------------------------------------------------------------------------


async def _read_config_for_preview(ctx: PreviewContext) -> str | None:
    """Read ``config.xml`` for a preview builder; ``None`` on any failure.

    The blast-radius builders are fail-soft: a connector that cannot be
    resolved, or a ``config.xml`` read that faults, declines (``None``) ->
    the park is refused ``blast_radius_required`` (fail-closed), never
    executed.
    """
    if ctx.connector_instance is None:
        return None
    try:
        return await _read_config_xml(
            ctx.connector_instance,  # type: ignore[arg-type]  # PfSenseConnector at runtime
            ctx.target,
            ctx.operator,
        )
    except Exception:
        # Fail-soft: any read fault (transport, non-zero cat, malformed) declines
        # the preview -> the park is refused ``blast_radius_required`` (fail-closed).
        return None


async def _nat_delete_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Blast-radius builder for ``pfsense.nat.delete`` (#3197 requirement 3).

    Live-reads ``config.xml`` and, when the tracker resolves to **exactly
    one** port-forward rule, populates the mandatory blast-radius block:
    the object identity (tracker + interface / proto / source / destination
    / target / port summary) and, as an enumerated child, the associated
    filter rule (if any) that this op leaves in place. Declines (``None`` ->
    park refused ``blast_radius_required``, fail-closed) when the connector
    can't be read or the tracker does not resolve to a unique rule.
    """
    tracker = ctx.params.get("tracker")
    if not isinstance(tracker, str) or not _TRACKER_RE.fullmatch(tracker):
        return None
    xml_text = await _read_config_for_preview(ctx)
    if xml_text is None:
        return None
    matches = [r for r in parse_nat_port_forwards_xml(xml_text) if r.get("tracker") == tracker]
    if len(matches) != 1:
        return None
    rule = matches[0]
    children: list[dict[str, Any]] = []
    if rule.get("associated_rule_id"):
        children.append(
            {
                "kind": "associated_filter_rule",
                "id": rule["associated_rule_id"],
                "note": "left in place -- this op deletes only the NAT rule",
            }
        )
    return {
        "blast_radius": {
            "object": {
                "kind": "nat_rule",
                "tracker": tracker,
                "interface": rule.get("interface"),
                "protocol": rule.get("protocol"),
                "source": rule.get("source"),
                "destination": rule.get("destination"),
                "target": rule.get("target"),
                "local_port": rule.get("local_port"),
                "descr": rule.get("descr"),
                "position": rule.get("position"),
            },
            "children": children,
            "irreversibility": "permanent",
        },
    }


async def _alias_delete_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Blast-radius builder for ``pfsense.alias.delete`` (#3197 requirement 3).

    Live-reads ``config.xml`` and, when the name resolves to **exactly one**
    alias, populates the mandatory blast-radius block: the object identity
    (name / type / address / descr) plus, as enumerated children, every
    object that references the alias -- with ``reference_count`` surfaced so
    the approver sees at a glance that the delete will be **refused** at
    execution (fail-closed) unless those references are removed first.
    Declines (``None`` -> park refused ``blast_radius_required``) when the
    connector can't be read or the name does not resolve to a unique alias.
    """
    name = ctx.params.get("name")
    if not isinstance(name, str) or not _ALIAS_NAME_RE.fullmatch(name):
        return None
    xml_text = await _read_config_for_preview(ctx)
    if xml_text is None:
        return None
    matches = [a for a in parse_aliases_xml(xml_text) if a.get("name") == name]
    if len(matches) != 1:
        return None
    alias = matches[0]
    references = find_alias_references(xml_text, name)
    children = [
        {"kind": "reference", "ref_kind": r["kind"], "id": r.get("id"), "descr": r.get("descr")}
        for r in references
    ]
    return {
        "blast_radius": {
            "object": {
                "kind": "alias",
                "name": name,
                "type": alias.get("type"),
                "address": alias.get("address"),
                "descr": alias.get("descr"),
            },
            "children": children,
            "reference_count": len(references),
            "irreversibility": "permanent",
        },
    }


async def _route_static_delete_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Blast-radius builder for ``pfsense.route.static.delete`` (#3197 requirement 3).

    Live-reads ``config.xml`` and, when the ``network`` canonicalises to
    **exactly one** static route, populates the mandatory blast-radius block:
    the route identity (canonical network -> gateway, descr). A route has no
    dependents, so there are no children. Declines (``None`` -> park refused
    ``blast_radius_required``, fail-closed) when the connector can't be read
    or the network does not resolve to a unique route.
    """
    raw = ctx.params.get("network")
    if not isinstance(raw, str):
        return None
    try:
        network = _validate_network_cidr(raw)
    except ValueError:
        return None
    xml_text = await _read_config_for_preview(ctx)
    if xml_text is None:
        return None
    matches = _match_static_routes_canonical(xml_text, network)
    if len(matches) != 1:
        return None
    route = matches[0]
    return {
        "blast_radius": {
            "object": {
                "kind": "static_route",
                "network": network,
                "gateway": route.get("gateway"),
                "descr": route.get("descr"),
            },
            "children": [],
            "irreversibility": "permanent",
        },
    }


async def _gateway_delete_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Blast-radius builder for ``pfsense.gateway.delete`` (#3197 requirement 3).

    Live-reads ``config.xml`` and, when the name resolves to **exactly one**
    gateway, populates the mandatory blast-radius block: the gateway identity
    (name / interface / gateway IP / descr) plus, as enumerated children,
    every object that references it -- with ``reference_count`` surfaced so the
    approver sees at a glance that the delete will be **refused** at execution
    (fail-closed) unless those references are removed first (mirrors
    ``alias.delete``). Declines (``None`` -> park refused
    ``blast_radius_required``) when the connector can't be read or the name
    does not resolve to a unique gateway.
    """
    name = ctx.params.get("name")
    if not isinstance(name, str) or not _GATEWAY_NAME_RE.fullmatch(name):
        return None
    xml_text = await _read_config_for_preview(ctx)
    if xml_text is None:
        return None
    matches = [g for g in parse_gateways_xml(xml_text) if g.get("name") == name]
    if len(matches) != 1:
        return None
    gateway = matches[0]
    references = find_gateway_references(xml_text, name)
    children = [
        {"kind": "reference", "ref_kind": r["kind"], "id": r.get("id"), "descr": r.get("descr")}
        for r in references
    ]
    return {
        "blast_radius": {
            "object": {
                "kind": "gateway",
                "name": name,
                "interface": gateway.get("interface"),
                "gateway": gateway.get("gateway"),
                "descr": gateway.get("descr"),
            },
            "children": children,
            "reference_count": len(references),
            "irreversibility": "permanent",
        },
    }


async def _alias_member_remove_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Blast-radius builder for ``pfsense.alias.member.remove`` (#3197 requirement 3).

    Live-reads ``config.xml`` and, when the request resolves to a valid
    single-member removal -- the alias exists (exactly one), the ``value`` is a
    unique member, and it is **not** the last member -- populates the mandatory
    blast-radius block: the member identity (alias name + type + the member
    being removed) and the ``residual_member_count`` that will survive, with
    ``alias_retained: true`` making explicit that the alias itself is kept.
    Declines (``None`` -> park refused ``blast_radius_required``, fail-closed)
    for any non-removable request (absent alias, absent / duplicate / last
    member) or an unreadable connector, so only a currently-valid removal ever
    parks.
    """
    name = ctx.params.get("name")
    value = ctx.params.get("value")
    if not isinstance(name, str) or not _ALIAS_NAME_RE.fullmatch(name):
        return None
    if not isinstance(value, str) or not _MEMBER_VALUE_RE.fullmatch(value):
        return None
    xml_text = await _read_config_for_preview(ctx)
    if xml_text is None:
        return None
    matches = [a for a in parse_aliases_xml(xml_text) if a.get("name") == name]
    if len(matches) != 1:
        return None
    members = _alias_members(matches[0].get("address"))
    if members.count(value) != 1 or len(members) <= 1:
        return None
    return {
        "blast_radius": {
            "object": {
                "kind": "alias_member",
                "alias": name,
                "type": matches[0].get("type"),
                "member": value,
            },
            "children": [],
            "residual_member_count": len(members) - 1,
            "alias_retained": True,
            "irreversibility": "permanent",
        },
    }


def register_pfsense_delete_preview_builders() -> None:
    """Wire the destructive-delete blast-radius builders. Import-time.

    Mirrors :func:`meho_backplane.operations._preview._register_builtin_builders`
    and the argocd ``ops_write_preview`` side-effect: called at module import
    (the bottom of this module) so the builders are registered by the time
    the connector package finishes importing and any dispatch can park.
    Idempotent -- re-registration overwrites.
    """
    register_preview_builder("pfsense.nat.delete", _nat_delete_preview, blast_radius=True)
    register_preview_builder("pfsense.alias.delete", _alias_delete_preview, blast_radius=True)
    register_preview_builder(
        "pfsense.route.static.delete", _route_static_delete_preview, blast_radius=True
    )
    register_preview_builder("pfsense.gateway.delete", _gateway_delete_preview, blast_radius=True)
    register_preview_builder(
        "pfsense.alias.member.remove", _alias_member_remove_preview, blast_radius=True
    )


# ---------------------------------------------------------------------------
# Op metadata
# ---------------------------------------------------------------------------

#: Curated ``when_to_use`` for the ``nat`` group's destructive delete. The
#: authoritative group-level copy lives in ``_WHEN_TO_USE_BY_GROUP`` in
#: ``connector.py`` (the registration walk reads that); this is the per-op
#: ``llm_instructions.when_to_use``.
_NAT_DELETE_WHEN_TO_USE = (
    "Permanently delete ONE pfSense port-forward NAT rule, identified by its "
    "stable ``tracker`` id (read the current rules first to find it). "
    "GOVERNED DESTRUCTIVE DELETE: safety_level=destructive, requires mandatory "
    "human approval (no agent path, no standing grant, no self-approval), a "
    "preview-hash binding, and a blast-radius statement the approver reads. "
    "Fail-closed: 0 matches is ``not_found`` (an ``ok`` answer); >1 "
    "(``ambiguous``) fails the call and changes nothing; "
    "never deletes by position or description; deletes exactly one rule and "
    "verifies the count dropped by one. Runs against a SHARED perimeter "
    "firewall -- per-rule identity binding is the point. Leaves any associated "
    "filter rule in place (surfaced in the blast radius)."
)

#: Curated ``when_to_use`` for the ``alias`` group's destructive delete.
_ALIAS_DELETE_WHEN_TO_USE = (
    "Permanently delete ONE pfSense firewall alias by exact name. GOVERNED "
    "DESTRUCTIVE DELETE (same tier + gate as ``pfsense.nat.delete``). "
    "Fail-closed dependency check: when the alias is still used by any filter "
    "rule, NAT rule (port-forward / outbound / 1:1), or other alias, the call "
    "fails (``referenced``) and names every referrer -- remove or repoint "
    "those first. A duplicate name (``ambiguous``) also fails the call; 0 "
    "matches is ``not_found`` (an ``ok`` answer). Deletes "
    "exactly one alias and verifies the count dropped by one."
)

_NAT_DELETE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "tracker": {
            "type": "string",
            "pattern": "^[0-9]{1,20}$",
            "description": (
                "The stable ``<tracker>`` id of the ONE port-forward NAT rule "
                "to delete (a creation-time unix-timestamp id, stable across "
                "reordering). The delete identity -- never a position or "
                "description. A tracker matching 0 rules is ``not_found`` (``ok``); >1 "
                "(corrupt config) is ``ambiguous`` and fails the call."
            ),
        },
    },
    "required": ["tracker"],
    "additionalProperties": False,
}

_NAT_DELETE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "op_class": {"type": "string", "enum": ["delete"]},
        "resource": {"type": "string", "enum": ["nat_rule"]},
        "status": {
            "type": "string",
            "enum": ["deleted", "not_found"],
            "description": (
                "``deleted`` on a verified single-rule delete; ``not_found`` "
                "when no rule carries the tracker. A refusal (``ambiguous``, "
                ">1 rule) is not a result: the call fails."
            ),
        },
        "tracker": {"type": "string"},
        "matched": {"type": "integer"},
        "removed": {"type": ["object", "null"]},
        "rules_before": {"type": ["integer", "null"]},
        "rules_after": {"type": ["integer", "null"]},
        "verified": {"type": "boolean"},
        "guidance": {"type": ["string", "null"]},
    },
    "required": ["op_class", "resource", "status", "tracker", "matched", "verified"],
    "additionalProperties": False,
}

_NAT_DELETE_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": _NAT_DELETE_WHEN_TO_USE,
    "parameter_hints": {
        "tracker": (
            "Required. The rule's stable numeric <tracker> id from config.xml "
            "(not a position or description)."
        ),
    },
    "output_shape": (
        "``{op_class: 'delete', resource: 'nat_rule', status, tracker, "
        "matched, removed, rules_before, rules_after, verified, guidance}``. "
        "``status`` is ``deleted`` / ``not_found``; ``ambiguous`` fails the call. On "
        "``deleted``, ``removed`` carries the deleted rule's identity and "
        "``verified`` is true (config read back: rule absent, count -1)."
    ),
}

_ALIAS_DELETE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {
            "type": "string",
            "pattern": "^[A-Za-z0-9_]{1,64}$",
            "description": (
                "Exact name of the ONE firewall alias to delete. The call fails "
                "(``referenced``) when still in use by any rule or other "
                "alias; ``not_found`` (``ok``) when absent."
            ),
        },
    },
    "required": ["name"],
    "additionalProperties": False,
}

_ALIAS_DELETE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "op_class": {"type": "string", "enum": ["delete"]},
        "resource": {"type": "string", "enum": ["alias"]},
        "status": {
            "type": "string",
            "enum": ["deleted", "not_found"],
            "description": (
                "``deleted`` on a verified single-alias delete; ``not_found`` "
                "when absent. A refusal (``ambiguous`` on a duplicate name, "
                "``referenced`` when still in use) is not a result: the call "
                "fails and the error's ``remediation`` names the referrers."
            ),
        },
        "name": {"type": "string"},
        "matched": {"type": "integer"},
        "removed": {"type": ["object", "null"]},
        "references": {"type": "array", "items": {"type": "object"}},
        "reference_count": {"type": "integer"},
        "aliases_before": {"type": ["integer", "null"]},
        "aliases_after": {"type": ["integer", "null"]},
        "verified": {"type": "boolean"},
        "guidance": {"type": ["string", "null"]},
    },
    "required": ["op_class", "resource", "status", "name", "matched", "verified"],
    "additionalProperties": False,
}

_ALIAS_DELETE_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": _ALIAS_DELETE_WHEN_TO_USE,
    "parameter_hints": {
        "name": "Required. Exact alias name (alphanumeric / underscore).",
    },
    "output_shape": (
        "``{op_class: 'delete', resource: 'alias', status, name, matched, "
        "removed, references, reference_count, aliases_before, aliases_after, "
        "verified, guidance}``. A ``referenced`` refusal fails the call; the error's "
        "``remediation`` names every object still using the alias. On ``deleted``, "
        "``removed`` carries "
        "the deleted alias and ``verified`` is true."
    ),
}

#: Curated ``when_to_use`` for the ``routing`` group's destructive route delete.
_ROUTE_DELETE_WHEN_TO_USE = (
    "Permanently delete ONE pfSense static route by its canonical ``network`` "
    "(CIDR) -- the inverse of ``pfsense.route.static.add``, for a governed "
    "environment teardown. GOVERNED DESTRUCTIVE DELETE (same tier + gate as "
    "``pfsense.nat.delete``). Fail-closed: 0 matches is ``not_found`` (an ``ok`` answer); "
    ">1 (``ambiguous`` -- two routes canonicalising to the same network) "
    "fails the call and changes nothing; "
    "never guesses. Deletes exactly one route (``write_config`` + "
    "``system_routing_configure``) and verifies it is gone and the count "
    "dropped by one."
)

#: Curated ``when_to_use`` for the ``routing`` group's destructive gateway delete.
_GATEWAY_DELETE_WHEN_TO_USE = (
    "Permanently delete ONE pfSense gateway by exact ``name`` -- the inverse "
    "of ``pfsense.gateway.add``, for a governed environment teardown. GOVERNED "
    "DESTRUCTIVE DELETE. Fail-closed dependency check (mirrors "
    "``pfsense.alias.delete``): when the gateway is "
    "still used by any static route, gateway group, default-gateway "
    "setting, filter rule, or interface binding, the call fails "
    "(``referenced``) and names every referrer -- "
    "remove or repoint those first so a "
    "gateway is never pulled out from under a live route. A duplicate name "
    "(``ambiguous``) also fails the call; 0 "
    "matches is ``not_found`` (an ``ok`` answer). Deletes exactly one gateway "
    "(``write_config`` + ``system_routing_configure``) and verifies the count "
    "dropped by one."
)

#: Curated ``when_to_use`` for the ``alias`` group's shared-member removal.
_ALIAS_MEMBER_REMOVE_WHEN_TO_USE = (
    "Remove ONE member (host / network entry) from a pfSense firewall alias "
    "WITHOUT deleting the alias -- the shared-alias teardown case, where an "
    "alias shared across environments must keep its other members and its "
    "identity while one environment's entry is trimmed out. GOVERNED "
    "DESTRUCTIVE op (safety_level=destructive, mandatory human approval, "
    "preview-hash binding, blast-radius statement). Fail-closed: "
    "``not_found`` (alias absent) and ``member_not_found`` (the value is not a "
    "member) are ``ok`` answers; ``ambiguous`` (duplicate alias name or "
    "duplicate member) and ``last_member`` fail the call -- it never empties "
    "a shared alias into deletion (deleting "
    "the whole alias is ``pfsense.alias.delete``'s job, with its own dependency "
    "guard). Removes exactly the named member (``write_config`` + "
    "``filter_configure``) and verifies the member is gone, the alias is "
    "retained, and every other member survives."
)

_ROUTE_DELETE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "network": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Destination network in CIDR form, e.g. ``10.9.0.0/24``. "
                "Canonicalised to the network address before matching (so "
                "``10.9.0.5/24`` matches the route stored as ``10.9.0.0/24``). "
                "A network matching 0 routes is ``not_found`` (``ok``); >1 "
                "(corrupt config) is ``ambiguous`` and fails the call."
            ),
        },
    },
    "required": ["network"],
    "additionalProperties": False,
}

_ROUTE_DELETE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "op_class": {"type": "string", "enum": ["delete"]},
        "resource": {"type": "string", "enum": ["static_route"]},
        "status": {
            "type": "string",
            "enum": ["deleted", "not_found"],
            "description": (
                "``deleted`` on a verified single-route delete; ``not_found`` "
                "when no route matches the network. A refusal (``ambiguous``, "
                ">1 route) is not a result: the call fails."
            ),
        },
        "network": {"type": "string"},
        "matched": {"type": "integer"},
        "removed": {"type": ["object", "null"]},
        "routes_before": {"type": ["integer", "null"]},
        "routes_after": {"type": ["integer", "null"]},
        "verified": {"type": "boolean"},
        "guidance": {"type": ["string", "null"]},
    },
    "required": ["op_class", "resource", "status", "network", "matched", "verified"],
    "additionalProperties": False,
}

_ROUTE_DELETE_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": _ROUTE_DELETE_WHEN_TO_USE,
    "parameter_hints": {
        "network": "Required. Destination CIDR, e.g. ``10.9.0.0/24`` (canonicalised).",
    },
    "output_shape": (
        "``{op_class: 'delete', resource: 'static_route', status, network, "
        "matched, removed, routes_before, routes_after, verified, guidance}``. "
        "``status`` is ``deleted`` / ``not_found``; ``ambiguous`` fails the call. On "
        "``deleted``, ``removed`` carries the deleted route (network -> "
        "gateway) and ``verified`` is true (config read back: route absent, "
        "count -1)."
    ),
}

_GATEWAY_DELETE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {
            "type": "string",
            "pattern": "^[A-Za-z0-9_-]{1,64}$",
            "description": (
                "Exact name of the ONE gateway to delete. The call fails "
                "(``referenced``) when still used by any static route, gateway "
                "group, default-gateway setting, filter rule, or interface "
                "binding; ``not_found`` (``ok``) when absent."
            ),
        },
    },
    "required": ["name"],
    "additionalProperties": False,
}

_GATEWAY_DELETE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "op_class": {"type": "string", "enum": ["delete"]},
        "resource": {"type": "string", "enum": ["gateway"]},
        "status": {
            "type": "string",
            "enum": ["deleted", "not_found"],
            "description": (
                "``deleted`` on a verified single-gateway delete; ``not_found`` "
                "when absent. A refusal (``ambiguous`` on a duplicate name, "
                "``referenced`` when still in use) is not a result: the call "
                "fails and the error's ``remediation`` names the referrers."
            ),
        },
        "name": {"type": "string"},
        "matched": {"type": "integer"},
        "removed": {"type": ["object", "null"]},
        "references": {"type": "array", "items": {"type": "object"}},
        "reference_count": {"type": "integer"},
        "gateways_before": {"type": ["integer", "null"]},
        "gateways_after": {"type": ["integer", "null"]},
        "verified": {"type": "boolean"},
        "guidance": {"type": ["string", "null"]},
    },
    "required": ["op_class", "resource", "status", "name", "matched", "verified"],
    "additionalProperties": False,
}

_GATEWAY_DELETE_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": _GATEWAY_DELETE_WHEN_TO_USE,
    "parameter_hints": {
        "name": "Required. Exact gateway name (alphanumeric / dash / underscore).",
    },
    "output_shape": (
        "``{op_class: 'delete', resource: 'gateway', status, name, matched, "
        "removed, references, reference_count, gateways_before, gateways_after, "
        "verified, guidance}``. A ``referenced`` refusal fails the call; the error's "
        "``remediation`` names every static route / gateway group / default-gateway "
        "setting / filter rule / interface binding still using the gateway. On ``deleted``, "
        "``removed`` carries the deleted gateway "
        "and ``verified`` is true."
    ),
}

_ALIAS_MEMBER_REMOVE_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {
            "type": "string",
            "pattern": "^[A-Za-z0-9_]{1,64}$",
            "description": (
                "Exact name of the firewall alias to trim. The alias is "
                "retained; only the named member is removed. ``not_found`` "
                "when absent."
            ),
        },
        "value": {
            "type": "string",
            "pattern": "^[A-Za-z0-9_.:/-]{1,255}$",
            "description": (
                "The exact member entry to remove -- one ``<address>`` token "
                "(an IP, CIDR, host, or port). Matched exactly (never "
                "canonicalised). ``member_not_found`` (``ok``) when not a member; "
                "the call fails (``last_member``) when it is the alias's only "
                "member -- use ``pfsense.alias.delete`` to delete the whole alias."
            ),
        },
    },
    "required": ["name", "value"],
    "additionalProperties": False,
}

_ALIAS_MEMBER_REMOVE_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "op_class": {"type": "string", "enum": ["update"]},
        "resource": {"type": "string", "enum": ["alias_member"]},
        "status": {
            "type": "string",
            "enum": ["removed", "not_found", "member_not_found"],
            "description": (
                "``removed`` on a verified single-member removal that retained "
                "the alias; ``not_found`` when the alias is absent; "
                "``member_not_found`` when the value is not a member. A "
                "refusal (``ambiguous`` on a duplicate alias name or duplicate "
                "member, ``last_member`` when the value is the alias's only "
                "member) is not a result: the call fails."
            ),
        },
        "alias": {"type": "string"},
        "value": {"type": "string"},
        "matched": {"type": "integer"},
        "member_matched": {"type": "integer"},
        "removed": {"type": "boolean"},
        "members_before": {"type": ["integer", "null"]},
        "members_after": {"type": ["integer", "null"]},
        "residual_members": {"type": ["array", "null"], "items": {"type": "string"}},
        "alias_retained": {"type": ["boolean", "null"]},
        "verified": {"type": "boolean"},
        "guidance": {"type": ["string", "null"]},
    },
    "required": ["op_class", "resource", "status", "alias", "value", "matched", "verified"],
    "additionalProperties": False,
}

_ALIAS_MEMBER_REMOVE_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": _ALIAS_MEMBER_REMOVE_WHEN_TO_USE,
    "parameter_hints": {
        "name": "Required. Exact alias name (alphanumeric / underscore).",
        "value": (
            "Required. The exact member entry to remove -- one IP / CIDR / host "
            "/ port token, matched exactly against the alias's members."
        ),
    },
    "output_shape": (
        "``{op_class: 'update', resource: 'alias_member', status, alias, "
        "value, matched, member_matched, removed, members_before, "
        "members_after, residual_members, alias_retained, verified, "
        "guidance}``. On ``removed``, the alias is retained, "
        "``residual_members`` lists the surviving members, ``alias_retained`` "
        "is true, and ``verified`` is true (config read back: member gone, "
        "others intact, alias count unchanged)."
    ),
}

#: The governed destructive-delete ops :class:`PfSenseConnector` registers
#: alongside the read + additive-write surface. All are
#: ``safety_level='destructive'`` / ``requires_approval=True`` -- the
#: governed-delete tier. #3232 shipped ``nat.delete`` + ``alias.delete``;
#: #3313 adds the three teardown-inverse ops (``route.static.delete``,
#: ``gateway.delete``, ``alias.member.remove``).
DELETE_OPS: tuple[PfSenseOp, ...] = (
    PfSenseOp(
        op_id="pfsense.nat.delete",
        handler_attr="nat_delete",
        summary="Permanently delete ONE port-forward NAT rule by stable tracker id (governed).",
        description=(
            "Governed destructive delete of a single pfSense port-forward NAT "
            "rule (``config.xml`` ``<nat><rule>``), identified by its stable "
            "``<tracker>`` id. safety_level=destructive: mandatory human "
            "approval (no agent path, no standing grant, no self-approval even "
            "under break-glass), a mandatory preview-hash binding, and a "
            "mandatory blast-radius statement (the exact rule's identity + "
            "interface / proto / source / destination / target / port) the "
            "four-eyes approver reads before deciding. Fail-closed: 0 matches "
            "-> ``not_found``, >1 -> ``ambiguous`` (never guesses by position "
            "or description). Deletes exactly one rule via ``pfSsh.php "
            "playback`` (``write_config`` + ``filter_configure``) and verifies "
            "the rule is gone and the count dropped by exactly one. Leaves any "
            "associated filter rule in place (surfaced in the blast radius). "
            "Operates on a SHARED perimeter firewall -- never bulk, never "
            "device-wide."
        ),
        parameter_schema=_NAT_DELETE_PARAMETER_SCHEMA,
        response_schema=_NAT_DELETE_RESPONSE_SCHEMA,
        group_key="nat",
        tags=("write", "nat", "delete", "destructive", "pfsense"),
        safety_level="destructive",
        requires_approval=True,
        hard_to_undo="deletes",
        changes_rights=True,
        llm_instructions=_NAT_DELETE_LLM_INSTRUCTIONS,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
    ),
    PfSenseOp(
        op_id="pfsense.alias.delete",
        handler_attr="alias_delete",
        summary="Permanently delete ONE firewall alias by exact name (governed, fail-closed).",
        description=(
            "Governed destructive delete of a single pfSense firewall alias "
            "(``config.xml`` ``<aliases><alias>``) by exact ``<name>``. "
            "safety_level=destructive (same tier + gate as "
            "``pfsense.nat.delete``). Fail-closed dependency check: the call fails "
            "(``referenced``) when the alias is still used by any filter rule, "
            "NAT rule (port-forward / outbound / 1:1), or other alias -- "
            "the error names every referrer -- so a still-referenced alias is never "
            "orphaned out from under a live rule (mirrors pfSense's own "
            "in-use guard). 0 matches is ``not_found`` (an ``ok`` answer); >1 "
            "(``ambiguous``) fails the call. The blast-radius statement names the alias + its "
            "reference count. Deletes exactly one alias via ``pfSsh.php "
            "playback`` (``write_config`` + ``filter_configure``) and verifies "
            "it is gone and the count dropped by exactly one."
        ),
        parameter_schema=_ALIAS_DELETE_PARAMETER_SCHEMA,
        response_schema=_ALIAS_DELETE_RESPONSE_SCHEMA,
        group_key="alias",
        tags=("write", "alias", "delete", "destructive", "pfsense"),
        safety_level="destructive",
        requires_approval=True,
        hard_to_undo="deletes",
        llm_instructions=_ALIAS_DELETE_LLM_INSTRUCTIONS,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
    ),
    PfSenseOp(
        op_id="pfsense.route.static.delete",
        handler_attr="route_static_delete",
        summary="Permanently delete ONE static route by canonical network (governed).",
        description=(
            "Governed destructive delete of a single pfSense static route "
            "(``config.xml`` ``<staticroutes><route>``) by its canonical "
            "``network`` (CIDR) -- the inverse of ``pfsense.route.static.add``, "
            "for a governed environment teardown. safety_level=destructive "
            "(same tier + gate as ``pfsense.nat.delete``): mandatory human "
            "approval, a preview-hash binding, and a blast-radius statement "
            "(the route's network -> gateway). Fail-closed: 0 matches -> "
            "``not_found``, >1 (two routes canonicalising to the same network) "
            "-> ``ambiguous`` (never guesses). Deletes exactly one route via "
            "``pfSsh.php playback`` (``write_config`` + "
            "``system_routing_configure``) and verifies the route is gone and "
            "the count dropped by exactly one. Surgical: touches only "
            "``staticroutes/route``, never interface config."
        ),
        parameter_schema=_ROUTE_DELETE_PARAMETER_SCHEMA,
        response_schema=_ROUTE_DELETE_RESPONSE_SCHEMA,
        group_key="routing",
        tags=("write", "routing", "static-route", "delete", "destructive", "pfsense"),
        safety_level="destructive",
        requires_approval=True,
        hard_to_undo="deletes",
        llm_instructions=_ROUTE_DELETE_LLM_INSTRUCTIONS,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
    ),
    PfSenseOp(
        op_id="pfsense.gateway.delete",
        handler_attr="gateway_delete",
        summary="Permanently delete ONE gateway by exact name (governed, fail-closed).",
        description=(
            "Governed destructive delete of a single pfSense gateway "
            "(``config.xml`` ``<gateways><gateway_item>``) by exact ``name`` -- "
            "the inverse of ``pfsense.gateway.add``, for a governed environment "
            "teardown. safety_level=destructive (same tier + gate as "
            "``pfsense.nat.delete``). Fail-closed dependency check (mirrors "
            "``pfsense.alias.delete``): the call fails (``referenced``) when the "
            "gateway is still used by any static route, gateway group, "
            "default-gateway setting, filter rule, or interface binding -- "
            "the error names every referrer -- so a gateway is "
            "never pulled out from under a live route. 0 "
            "matches is ``not_found`` (an ``ok`` answer); >1 (``ambiguous``) "
            "fails the call. The blast-radius "
            "statement names the gateway + its reference count. Deletes exactly "
            "one gateway via ``pfSsh.php playback`` (``write_config`` + "
            "``system_routing_configure``) and verifies it is gone and the "
            "count dropped by exactly one."
        ),
        parameter_schema=_GATEWAY_DELETE_PARAMETER_SCHEMA,
        response_schema=_GATEWAY_DELETE_RESPONSE_SCHEMA,
        group_key="routing",
        tags=("write", "routing", "gateway", "delete", "destructive", "pfsense"),
        safety_level="destructive",
        requires_approval=True,
        hard_to_undo="deletes",
        llm_instructions=_GATEWAY_DELETE_LLM_INSTRUCTIONS,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
    ),
    PfSenseOp(
        op_id="pfsense.alias.member.remove",
        handler_attr="alias_member_remove",
        summary="Remove ONE member from a firewall alias, keeping the shared alias (governed).",
        description=(
            "Governed destructive removal of ONE member (host / network entry) "
            "from a pfSense firewall alias (``config.xml`` "
            "``<aliases><alias>``) WITHOUT deleting the alias -- the shared-alias "
            "teardown case, where an alias shared across environments keeps its "
            "other members and its identity while one environment's entry is "
            "trimmed out. safety_level=destructive (same tier + gate as "
            "``pfsense.nat.delete``): mandatory human approval, a preview-hash "
            "binding, and a blast-radius statement (the alias + the member "
            "being removed + the residual member count). A read-modify-write on "
            "``<address>`` (and its positionally-aligned ``<detail>``). "
            "Fail-closed: ``not_found`` (alias absent) and "
            "``member_not_found`` (value not a member) are ``ok`` answers; "
            "``ambiguous`` (duplicate alias name or duplicate member) and "
            "``last_member`` fail the call -- "
            "never empties a shared alias into deletion (that is "
            "``pfsense.alias.delete``'s job). Removes exactly the named member "
            "via ``pfSsh.php playback`` (``write_config`` + ``filter_configure``) "
            "and verifies the member is gone, the alias is retained, and every "
            "other member survives."
        ),
        parameter_schema=_ALIAS_MEMBER_REMOVE_PARAMETER_SCHEMA,
        response_schema=_ALIAS_MEMBER_REMOVE_RESPONSE_SCHEMA,
        group_key="alias",
        tags=("write", "alias", "member", "delete", "destructive", "pfsense"),
        safety_level="destructive",
        requires_approval=True,
        changes_rights=True,
        llm_instructions=_ALIAS_MEMBER_REMOVE_LLM_INSTRUCTIONS,
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
    ),
)


# Import-time side-effect: register the blast-radius builders (mirrors the
# argocd ``ops_write_preview`` import and ``_preview._register_builtin_builders``).
register_pfsense_delete_preview_builders()
