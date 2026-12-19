# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Declarative topology projection engine for passive read harvesting & connector discovery.

Allows any connector (built-in, profiled, or external connector package)
to turn standard REST / API read payloads into canonical :class:`TopologyHints`
using ~15 lines of typed, safe declarative rules (Python or YAML) — zero custom
per-op glue, no ``eval``, and no arbitrary scripting DSL.

Rules plug directly into :func:`~meho_backplane.topology.observe.register_read_projector`
so every matching read operation run by an agent or sensor incrementally enriches
the topology graph, syncs canonical identities, and triggers cross-layer stitching.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from meho_backplane.connectors.schemas import (
    EdgeHint,
    IdentityHint,
    LinkHint,
    NodeHint,
    TopologyHints,
)
from meho_backplane.topology.identity import _extract_endpoint_host
from meho_backplane.topology.observe import (
    ensure_target_root_hint,
    register_read_projector,
)

_SLUG_PATTERN = r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$"

__all__ = [
    "DeclarativeProjectionRule",
    "EdgeProjectionSpec",
    "IdentityProjectionSpec",
    "NodeProjectionSpec",
    "clear_declarative_rules_for_testing",
    "extract_path",
    "extract_values",
    "get_declarative_rules",
    "load_declarative_rules_from_yaml",
    "merge_topology_hints",
    "project_payload_with_rule",
    "register_declarative_rule",
    "register_declarative_rules",
]

_TEMPLATE_TOKEN_RE = re.compile(r"\{([^{}]+)\}")
_MAX_PATH_DEPTH = 12


def _iter_path_values(obj: Any, segments: list[str], depth: int = 0) -> list[Any]:
    if obj is None or depth > _MAX_PATH_DEPTH:
        return []
    if not segments:
        return [obj]

    head, *tail = segments
    wildcard = False
    if head.endswith("[*]"):
        head = head[:-3]
        wildcard = True
    elif head.endswith("[]"):
        head = head[:-2]
        wildcard = True

    if head == "" and wildcard:
        if isinstance(obj, list):
            out: list[Any] = []
            for elem in obj:
                out.extend(_iter_path_values(elem, tail, depth + 1))
            return out
        return []

    if isinstance(obj, Mapping):
        if head not in obj:
            return []
        nxt = obj[head]
    else:
        return []

    if wildcard:
        if isinstance(nxt, list):
            out = []
            for elem in nxt:
                out.extend(_iter_path_values(elem, tail, depth + 1))
            return out
        return []

    return _iter_path_values(nxt, tail, depth + 1)


def extract_values(obj: Any, path: str) -> list[Any]:
    """Extract all values matching a safe dot/wildcard *path* (e.g. ``nics[*].mac``)."""
    clean = path.strip()
    if not clean or clean == "$":
        return [obj] if obj is not None else []
    if clean.startswith("$."):
        clean = clean[2:]
    elif clean.startswith("$"):
        clean = clean[1:]
    segments = [seg for seg in clean.split(".") if seg]
    return _iter_path_values(obj, segments)


def extract_path(obj: Any, path: str) -> Any:
    """Return the first value matching *path*, or ``None`` if absent."""
    vals = extract_values(obj, path)
    return vals[0] if vals else None


def _render_template(
    template: str,
    item: Mapping[str, Any],
    target_name: str,
    root_payload: Any = None,
) -> str | None:
    missing = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal missing
        token = match.group(1).strip()
        if token == "$target":
            return target_name
        if token.startswith("$root."):
            val = extract_path(root_payload, token[len("$root.") :])
        else:
            val = extract_path(item, token)
        if val is None or str(val).strip() == "":
            missing = True
            return ""
        return str(val).strip()

    rendered = _TEMPLATE_TOKEN_RE.sub(_replace, template).strip()
    if missing or not rendered:
        return None
    return rendered


def _resolve_items(
    payload: Any,
    items_path: str,
    *,
    map_key_field: str | None = None,
) -> list[Mapping[str, Any]]:
    if payload is None:
        return []
    if items_path:
        raw_vals = extract_values(payload, items_path)
        items: list[Mapping[str, Any]] = []
        for val in raw_vals:
            if isinstance(val, list):
                items.extend(elem for elem in val if isinstance(elem, Mapping))
            elif isinstance(val, Mapping):
                if map_key_field:
                    for key, entry in val.items():
                        if isinstance(entry, Mapping):
                            items.append({**entry, map_key_field: str(key)})
                else:
                    items.append(val)
        return items
    if isinstance(payload, list):
        return [elem for elem in payload if isinstance(elem, Mapping)]
    if isinstance(payload, Mapping):
        if map_key_field:
            return [
                {**entry, map_key_field: str(key)}
                for key, entry in payload.items()
                if isinstance(entry, Mapping)
            ]
        # Common REST envelope auto-unwrap when items_path is omitted
        for key in ("results", "elements", "items", "value", "data", "servers", "hosts"):
            candidate = payload.get(key)
            if isinstance(candidate, list) and all(isinstance(x, Mapping) for x in candidate):
                return list(candidate)
        return [payload]
    return []


class IdentityProjectionSpec(BaseModel):
    """Maps a dot-path on each projected item to one or more :class:`IdentityHint`s."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    key_type: str = Field(min_length=1, max_length=64, pattern=_SLUG_PATTERN)
    path: str = Field(min_length=1, max_length=256)
    exclude_values: tuple[str, ...] = ()


class EdgeProjectionSpec(BaseModel):
    """Emits an :class:`EdgeHint` from (or to) each projected node."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: str = Field(min_length=1, max_length=64, pattern=_SLUG_PATTERN)
    to_kind: str = Field(default="target", min_length=1, max_length=64, pattern=_SLUG_PATTERN)
    to_name_path: str | None = Field(default=None, max_length=256)
    to_name_template: str | None = Field(default=None, max_length=256)
    to_target_root: bool = False
    direction: Literal["outgoing", "incoming"] = "outgoing"
    emit_stub_peer: bool = False

    @model_validator(mode="after")
    def _validate_destination(self) -> EdgeProjectionSpec:
        if not self.to_target_root and not self.to_name_path and not self.to_name_template:
            raise ValueError(
                "EdgeProjectionSpec requires to_target_root=True, to_name_path, or to_name_template"
            )
        return self


class NodeProjectionSpec(BaseModel):
    """Declarative mapping from one API item dict to a :class:`NodeHint` + edges."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: str = Field(min_length=1, max_length=64, pattern=_SLUG_PATTERN)
    name_path: str | None = Field(default=None, max_length=256)
    name_paths: tuple[str, ...] = ()
    name_template: str | None = Field(default=None, max_length=256)
    properties: dict[str, str] = Field(default_factory=dict)
    static_properties: dict[str, Any] = Field(default_factory=dict)
    identities: tuple[IdentityProjectionSpec, ...] = ()
    edges: tuple[EdgeProjectionSpec, ...] = ()
    skip_if_truthy: str | None = Field(default=None, max_length=256)
    exclude_values: dict[str, tuple[str, ...]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_name(self) -> NodeProjectionSpec:
        if not self.name_path and not self.name_paths and not self.name_template:
            raise ValueError("NodeProjectionSpec requires name_path, name_paths, or name_template")
        return self


class DeclarativeProjectionRule(BaseModel):
    """Top-level declarative rule mapping ``(product, op_id_prefix)`` responses to topology."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    product: str = Field(min_length=1, max_length=64)
    op_id_prefix: str = Field(min_length=1, max_length=128)
    items_path: str = Field(default="", max_length=256)
    map_key_field: str | None = Field(default=None, min_length=1, max_length=64)
    node: NodeProjectionSpec
    include_target_root: bool = True
    seed_in_refresh: bool = False
    seed_params: dict[str, Any] = Field(default_factory=dict)


def _extract_scalar_or_list(val: Any) -> Any:
    if isinstance(val, (str, int, float, bool)):
        return val
    if isinstance(val, list):
        clean = [x for x in val if isinstance(x, (str, int, float, bool))]
        return clean if clean else None
    return None


def _item_excluded(item: Mapping[str, Any], exclude_values: Mapping[str, tuple[str, ...]]) -> bool:
    for field_path, forbidden in exclude_values.items():
        val = extract_path(item, field_path)
        if val is None:
            continue
        sval = str(val).strip().lower()
        if any(sval == f.strip().lower() for f in forbidden):
            return True
    return False


def _resolve_node_name(
    spec: NodeProjectionSpec,
    item: Mapping[str, Any],
    target_name: str,
    root_payload: Any,
) -> str | None:
    if spec.name_template:
        rendered = _render_template(spec.name_template, item, target_name, root_payload)
        if rendered:
            return rendered
    candidate_paths: list[str] = []
    if spec.name_path:
        candidate_paths.append(spec.name_path)
    candidate_paths.extend(spec.name_paths)
    for path in candidate_paths:
        raw_name = extract_path(item, path)
        if raw_name is not None:
            text = str(raw_name).strip()
            if text:
                return text
    return None


def _extract_identities(
    spec: NodeProjectionSpec,
    item: Mapping[str, Any],
) -> list[IdentityHint]:
    idents: list[IdentityHint] = []
    seen_idents: set[tuple[str, str]] = set()
    for ident_spec in spec.identities:
        excluded = {v.strip().lower() for v in ident_spec.exclude_values}
        for raw_val in extract_values(item, ident_spec.path):
            candidates = raw_val if isinstance(raw_val, list) else [raw_val]
            for cand in candidates:
                if not isinstance(cand, (str, int)):
                    continue
                sval = str(cand).strip()
                if not sval or len(sval) > 255:
                    continue
                if excluded and (
                    sval.lower() in excluded
                    or (
                        ident_spec.key_type in ("fqdn", "hostname", "ip")
                        and _extract_endpoint_host(sval) in excluded
                    )
                ):
                    continue
                pair = (ident_spec.key_type, sval)
                if pair not in seen_idents:
                    seen_idents.add(pair)
                    idents.append(IdentityHint(key_type=ident_spec.key_type, key_value=sval))
    return idents


def project_payload_with_rule(
    rule: DeclarativeProjectionRule,
    target: Any,
    payload: Any,
    *,
    discovered_at: datetime | None = None,
) -> TopologyHints | None:
    """Apply *rule* to *payload* and return :class:`TopologyHints`, or ``None`` if empty."""
    items = _resolve_items(payload, rule.items_path, map_key_field=rule.map_key_field)
    if not items:
        return None

    target_name = str(getattr(target, "name", "") or "").strip()
    nodes_by_key: dict[tuple[str, str], NodeHint] = {}
    edges_seen: set[tuple[str, str, str, str, str]] = set()
    edges: list[EdgeHint] = []

    spec = rule.node
    for item in items:
        if spec.skip_if_truthy and extract_path(item, spec.skip_if_truthy):
            continue
        if spec.exclude_values and _item_excluded(item, spec.exclude_values):
            continue

        node_name = _resolve_node_name(spec, item, target_name, payload)
        if not node_name:
            continue

        props: dict[str, Any] = dict(spec.static_properties)
        for prop_key, path in spec.properties.items():
            vals = extract_values(item, path)
            if not vals:
                continue
            val = vals[0] if len(vals) == 1 else vals
            cleaned = _extract_scalar_or_list(val)
            if cleaned is not None and cleaned != "":
                props[prop_key] = cleaned

        idents = _extract_identities(spec, item)

        nkey = (spec.kind, node_name)
        existing = nodes_by_key.get(nkey)
        if existing is None:
            nodes_by_key[nkey] = NodeHint(
                kind=spec.kind,
                name=node_name,
                properties=props,
                identities=tuple(idents),
            )
        else:
            merged_props = {**existing.properties, **props}
            merged_idents = list(existing.identities)
            existing_pairs = {(i.key_type, i.key_value) for i in existing.identities}
            for ident in idents:
                if (ident.key_type, ident.key_value) not in existing_pairs:
                    existing_pairs.add((ident.key_type, ident.key_value))
                    merged_idents.append(ident)
            nodes_by_key[nkey] = NodeHint(
                kind=spec.kind,
                name=node_name,
                properties=merged_props,
                identities=tuple(merged_idents),
            )

        for edge_spec in spec.edges:
            if edge_spec.to_target_root:
                peer_names = [target_name] if target_name else []
                peer_kind = "target"
            elif edge_spec.to_name_template:
                rendered = _render_template(edge_spec.to_name_template, item, target_name, payload)
                peer_names = [rendered] if rendered else []
                peer_kind = edge_spec.to_kind
            else:
                raw_peers = extract_values(item, edge_spec.to_name_path or "")
                peer_names = []
                for rp in raw_peers:
                    if isinstance(rp, list):
                        peer_names.extend(
                            str(x).strip()
                            for x in rp
                            if isinstance(x, (str, int)) and str(x).strip()
                        )
                    elif isinstance(rp, (str, int)) and str(rp).strip():
                        peer_names.append(str(rp).strip())
                peer_kind = edge_spec.to_kind

            for peer_name in peer_names:
                if (spec.kind, node_name) == (peer_kind, peer_name):
                    continue
                if edge_spec.emit_stub_peer and (peer_kind, peer_name) not in nodes_by_key:
                    nodes_by_key[(peer_kind, peer_name)] = NodeHint(
                        kind=peer_kind,
                        name=peer_name,
                    )
                if edge_spec.direction == "outgoing":
                    ekey = (spec.kind, node_name, peer_kind, peer_name, edge_spec.kind)
                else:
                    ekey = (peer_kind, peer_name, spec.kind, node_name, edge_spec.kind)
                if ekey not in edges_seen:
                    edges_seen.add(ekey)
                    edges.append(
                        EdgeHint(
                            from_kind=ekey[0],
                            from_name=ekey[1],
                            to_kind=ekey[2],
                            to_name=ekey[3],
                            kind=ekey[4],
                        )
                    )

    if not nodes_by_key:
        return None

    hints = TopologyHints(
        nodes=tuple(nodes_by_key.values()),
        edges=tuple(edges),
        discovered_at=discovered_at or datetime.now(UTC),
    )
    if rule.include_target_root:
        hints = ensure_target_root_hint(target, hints)
    return hints


def merge_topology_hints(
    target: Any,
    hint_sets: Iterable[TopologyHints | None],
    *,
    include_target_root: bool = True,
    discovered_at: datetime | None = None,
) -> TopologyHints:
    """Merge multiple :class:`TopologyHints` snapshots cleanly into one deduplicated snapshot."""
    merged_props: dict[tuple[str, str], dict[str, Any]] = {}
    merged_idents: dict[tuple[str, str], dict[tuple[str, str], IdentityHint]] = {}
    merged_edges: dict[tuple[str, str, str, str, str], EdgeHint] = {}
    merged_links: dict[tuple[str, str, str, tuple[str, ...], tuple[str, ...], str], LinkHint] = {}

    for h in hint_sets:
        if h is None:
            continue
        for n in h.nodes:
            nkey = (n.kind, n.name)
            props = merged_props.setdefault(nkey, {})
            for k, v in dict(n.properties or {}).items():
                if v is not None:
                    props[k] = v
            id_map = merged_idents.setdefault(nkey, {})
            for ident in n.identities:
                id_map[(ident.key_type, ident.key_value)] = ident
        for e in h.edges:
            ekey = (e.from_kind, e.from_name, e.to_kind, e.to_name, e.kind)
            if ekey not in merged_edges:
                merged_edges[ekey] = e
        for link in h.links:
            lkey = (
                link.from_kind,
                link.from_name,
                link.kind,
                link.to_kinds,
                link.match_names,
                json.dumps(dict(link.properties), sort_keys=True, default=str),
            )
            if lkey not in merged_links:
                merged_links[lkey] = link

    nodes = tuple(
        NodeHint(
            kind=kind,
            name=name,
            properties=merged_props[(kind, name)],
            identities=tuple(merged_idents[(kind, name)].values()),
        )
        for (kind, name) in merged_props
    )
    hints = TopologyHints(
        nodes=nodes,
        edges=tuple(merged_edges.values()),
        links=tuple(merged_links.values()),
        discovered_at=discovered_at or datetime.now(UTC),
    )
    if include_target_root:
        hints = ensure_target_root_hint(target, hints)
    return hints


#: Module-level registry of declarative projection rules.
_DECLARATIVE_RULES: list[DeclarativeProjectionRule] = []


def register_declarative_rule(rule: DeclarativeProjectionRule) -> None:
    """Register *rule* for passive read harvesting and optional discovery seeding."""
    key = (rule.product.strip().lower(), rule.op_id_prefix.strip().lower())
    replaced = False
    for idx, existing in enumerate(_DECLARATIVE_RULES):
        if (existing.product.strip().lower(), existing.op_id_prefix.strip().lower()) == key:
            _DECLARATIVE_RULES[idx] = rule
            replaced = True
            break
    if not replaced:
        _DECLARATIVE_RULES.append(rule)

    def _projector(target: Any, _op_id: str, payload: Any) -> TopologyHints | None:
        return project_payload_with_rule(rule, target, payload)

    register_read_projector(rule.product, rule.op_id_prefix, _projector)


def register_declarative_rules(rules: Iterable[DeclarativeProjectionRule]) -> int:
    """Register a sequence of declarative rules; return count registered."""
    count = 0
    for rule in rules:
        register_declarative_rule(rule)
        count += 1
    return count


def get_declarative_rules(
    product: str | None = None,
    *,
    seed_only: bool = False,
) -> tuple[DeclarativeProjectionRule, ...]:
    """Return registered declarative rules, optionally filtered by *product* and *seed_only*."""
    prod_l = product.strip().lower() if product else None
    out = [
        r
        for r in _DECLARATIVE_RULES
        if (prod_l is None or r.product.strip().lower() == prod_l)
        and (not seed_only or r.seed_in_refresh)
    ]
    return tuple(out)


def clear_declarative_rules_for_testing() -> None:
    """Reset the declarative rule registry (tests only)."""
    _DECLARATIVE_RULES.clear()


def load_declarative_rules_from_yaml(path: Path) -> list[DeclarativeProjectionRule]:
    """Load and validate one or more :class:`DeclarativeProjectionRule` objects from YAML."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return []
    entries = raw.get("rules", []) if isinstance(raw, Mapping) else raw
    if not isinstance(entries, list):
        raise ValueError(f"Expected a list or {{rules: [...]}} in {path}")
    return [DeclarativeProjectionRule.model_validate(entry) for entry in entries]
