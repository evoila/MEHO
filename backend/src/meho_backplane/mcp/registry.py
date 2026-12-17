# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# code-quality-allow: file-size — this module is the single coherent MCP
# registry substrate (tool + resource registration, RBAC/capability
# filtering, wire serialisation). It was already over the 600-line limit
# on main; #1625's removal of the deprecated-alias machinery shrank it.
# Splitting the two registries into separate modules is a behaviour-
# preserving refactor out of scope for an alias-removal task.

"""MCP tool + resource registries — the substrate G3-G9 verbs register against.

Two parallel registries, mirroring the MCP 2025-06-18 separation of tools
(active — invoked by ``tools/call``) and resources (passive — fetched by
``resources/read``):

* **Tool registry** — name → ``(ToolDefinition, ToolHandler)``. The
  definition carries the JSON-Schema ``inputSchema`` MCP clients pass to
  the LLM as the tool's contract, plus two internal fields used for
  server-side filtering (``required_role``, ``op_class``). The handler
  receives the validated :class:`Operator` and the (jsonschema-validated)
  arguments dict, and returns a structured result.
* **Resource-template registry** — uriTemplate → ``(ResourceTemplateDefinition,
  ResourceHandler)``. v0.2 ships only templated resources (every URI carries
  at least one ``{var}`` placeholder); concrete-URI resources can be added
  later by registering a template with zero variables. The handler receives
  the bound template variables as a dict and returns the resource contents.

Spec correctness note (vs. issue #248 body)
===========================================

The issue body's AC says ``resources/list`` returns the registered
resources. The MCP 2025-06-18 spec is stricter: **concrete** resources go
through ``resources/list``; **templated** resources go through
``resources/templates/list``. This module separates the two faithfully
— every resource registered in v0.2 carries a template, so v0.2's
``resources/list`` response is empty and ``resources/templates/list``
carries the registry. The cost of this divergence is one extra
JSON-RPC method (`/resources/templates/list`) vs. the issue body's
conflation; the benefit is that spec-conforming clients (MCP Inspector,
Claude Desktop) get the right shape and don't have to guess which
resources are templated vs. concrete.

RBAC filtering
==============

Every registered item carries a ``required_role`` (one of the three
:class:`~meho_backplane.auth.operator.TenantRole` values). The list
methods filter the registry against the calling operator's role; tools
or resources above the operator's role rank don't appear in the
response. The role ranking is the order the closed enum was declared
(``read_only`` < ``operator`` < ``tenant_admin``) — see
:func:`role_at_least`.

Eager import
============

The :func:`eager_import_mcp_modules` helper walks every module under
``meho_backplane.mcp.tools`` and ``meho_backplane.mcp.resources`` so the
side-effect-only registration calls at the top of each module file run
at app boot. Called from the FastAPI ``lifespan`` so the first incoming
``tools/list`` request finds the registry already populated.
"""

from __future__ import annotations

import importlib
import pkgutil
import re
from collections.abc import Awaitable, Callable, Iterator
from enum import StrEnum
from typing import Any, Final
from urllib.parse import unquote

import structlog
from pydantic import BaseModel, ConfigDict, Field, field_validator

from meho_backplane.auth.operator import Operator, TenantRole, is_human_principal
from meho_backplane.features import FEATURE_MATURITY
from meho_backplane.mcp.profiles import profile_admits
from meho_backplane.settings import get_settings

__all__ = [
    "MCP_ADMIN_SCOPE",
    "ConcreteUriProvider",
    "ResourceHandler",
    "ResourceTemplateDefinition",
    "ToolDefinition",
    "ToolHandler",
    "ToolSurface",
    "addon_family_active",
    "all_listed_resources_for",
    "all_resource_templates_for",
    "all_tools_for",
    "capability_satisfied",
    "clear_registries",
    "eager_import_mcp_modules",
    "get_resource_for_uri",
    "get_tool",
    "has_addon_gated_tools",
    "plain_role_refusal",
    "register_mcp_resource",
    "register_mcp_tool",
    "registered_resource_templates",
    "registered_tool_names",
    "role_at_least",
    "surface_visible",
    "tool_for_settings",
    "tool_role_gate_met",
    "tool_role_refusal",
    "tool_surface",
    "tool_visible_for_settings",
]

_log = structlog.get_logger(__name__)


# ---------------------------------------------------------------------------
# Handler type aliases
# ---------------------------------------------------------------------------


#: A tool handler receives the validated operator and the
#: jsonschema-validated arguments dict, and returns a JSON-serialisable dict
#: that the :func:`~meho_backplane.mcp.handlers.handle_tools_call` wrapper
#: packs into the MCP ``content`` array. The wrapper sets ``isError``
#: (tool-execution errors per MCP spec §Error Handling) from the
#: ``status`` of an ``OperationResult`` envelope; handlers never set it.
ToolHandler = Callable[[Operator, dict[str, Any]], Awaitable[dict[str, Any]]]

#: A resource handler receives the operator and the URI-template variables
#: bound from the concrete URI, and returns the resource contents.
ResourceHandler = Callable[[Operator, dict[str, str]], Awaitable[dict[str, Any]]]

#: A concrete-URI provider materialises the operator-specific concrete
#: resource URIs a template contributes to ``resources/list`` (#2746). Most
#: templates contribute none — they are discoverable only via
#: ``resources/templates/list``. The tenant-info resource returns the
#: caller's own ``meho://tenant/<tenant_id>/info`` so a discovery-driven MCP
#: client (Claude Desktop's attachment picker lists via ``resources/list``)
#: can offer it without the operator knowing their tenant UUID.
ConcreteUriProvider = Callable[[Operator], list[str]]


# ---------------------------------------------------------------------------
# Definitions
# ---------------------------------------------------------------------------


class ToolSurface(StrEnum):
    """Which MCP surface a tool belongs to (Initiative #3153, #3154).

    A third gating axis, **orthogonal** to :class:`TenantRole` and the
    ``required_capability`` set, that carves the registered tools into
    the two faces of the narrow-waist postulate (CLAUDE.md postulate 5):

    * :attr:`WORKING` — the default agent surface every session sees:
      do-work + coordinate (status, discovery, execution, knowledge,
      memory, docs, broadcast trio, target/topology reads, runbook run
      family). Visible to any session that clears the role + capability
      gates, with no elevation required.
    * :attr:`OPERATOR` — the governance / lifecycle planes (connector
      lifecycle, agents / principals / grants, scheduler, sensors,
      runbook template authoring, broadcast overrides, topology
      mutations, target registration, approvals read, audit query).
      Visible only when the session is explicitly elevated — its
      :attr:`~meho_backplane.auth.operator.Operator.scopes` set carries
      :data:`MCP_ADMIN_SCOPE`.

    The field is **required with no default** on :class:`ToolDefinition`
    (see there): a registration that omits it raises at construction —
    i.e. at module-import time, pre-traffic — exactly like the
    duplicate-name and unknown-``feature`` guards. There is no silent
    default bucket, so every new tool must make an explicit surface
    decision.
    """

    WORKING = "working"
    OPERATOR = "operator"


#: The OAuth 2.0 scope value that elevates an MCP session to the operator
#: surface (Initiative #3153, #3154). A session whose
#: :attr:`~meho_backplane.auth.operator.Operator.scopes` set contains this
#: value additionally lists / can call :attr:`ToolSurface.OPERATOR` tools;
#: without it a session sees only :attr:`ToolSurface.WORKING`. Modelled as
#: an OAuth scope (not a tenant capability) because elevation is a
#: per-session, explicit opt-in — the client requests it via
#: ``MEHO_MCP_SCOPES`` (#3156) and the realm mints it into the token's
#: ``scope`` claim — whereas ``capabilities`` are tenant-wide provisioned
#: add-ons and ``platform_admin`` is a standing cross-tenant flag. Kept a
#: module constant (like ``docs.py``'s ``meho-docs`` capability key) so the
#: elevation contract is greppable and single-source across the filter, the
#: call-time re-check, and the docs.
MCP_ADMIN_SCOPE: Final[str] = "mcp:admin"


#: Ordering of :class:`TenantRole` from least-privileged to most-privileged.
#: A pinned tuple — not a runtime sort of ``TenantRole`` members — because
#: the closed enum's declaration order is the policy contract; sorting at
#: runtime would couple this module to the ``StrEnum`` member iteration
#: order, which is fragile across Python versions.
_ROLE_RANK: tuple[TenantRole, ...] = (
    TenantRole.READ_ONLY,
    TenantRole.OPERATOR,
    TenantRole.TENANT_ADMIN,
)


def role_at_least(actual: TenantRole, required: TenantRole) -> bool:
    """Return True when *actual* meets or exceeds *required* in :data:`_ROLE_RANK`.

    Centralised so the RBAC filter shape stays single-source for both
    :func:`all_tools_for` / :func:`all_resource_templates_for` (list-time
    filter) and the call-time re-check in
    :mod:`~meho_backplane.mcp.handlers`. Public so the handlers module
    can import it at module level rather than dipping into a private
    sibling symbol.
    """
    return _ROLE_RANK.index(actual) >= _ROLE_RANK.index(required)


def capability_satisfied(
    operator: Operator,
    required_capability: str | None,
) -> bool:
    """Return True when *operator* is admitted past the capability gate.

    A tool / resource with ``required_capability=None`` has no capability
    gate and is always admitted (only its role gate applies). When a
    capability *is* required, the operator passes iff the key is in
    :attr:`~meho_backplane.auth.operator.Operator.capabilities`. The
    operator's set is fail-closed — empty when the JWT carries no
    capability claim — so an unprovisioned tenant never satisfies a
    capability gate.

    Centralised so the gate shape stays single-source for both
    :func:`all_tools_for` (list-time true-absence filter) and the
    call-time re-check in :mod:`~meho_backplane.mcp.handlers`. Public so
    the handlers module imports it at module level rather than dipping
    into a private sibling symbol, exactly like :func:`role_at_least`.
    """
    if required_capability is None:
        return True
    return required_capability in operator.capabilities


def surface_visible(operator: Operator, surface: ToolSurface) -> bool:
    """Return True when *operator*'s session may see tools on *surface*.

    The surface gate (Initiative #3153, #3154) is the third axis, AND-ed
    with the role and capability gates. :attr:`ToolSurface.WORKING` is
    always admitted — the default narrow-waist surface every session
    holds. :attr:`ToolSurface.OPERATOR` is admitted only for an
    **explicitly elevated** session: one whose
    :attr:`~meho_backplane.auth.operator.Operator.scopes` set carries
    :data:`MCP_ADMIN_SCOPE`. The scope set is fail-closed (empty when the
    token carries no ``scope`` claim), so a default session never sees the
    operator planes.

    Centralised so the gate shape stays single-source for both
    :func:`all_tools_for` (list-time filter) and the call-time re-check in
    :mod:`~meho_backplane.mcp.handlers`. Public so the handlers module
    imports it at module level rather than dipping into a private sibling
    symbol, exactly like :func:`role_at_least` / :func:`capability_satisfied`.
    """
    if surface is ToolSurface.WORKING:
        return True
    return MCP_ADMIN_SCOPE in operator.scopes


#: The one working-surface tool an operator can move off the default list,
#: with ``MCP_TOPOLOGY_OFF_DEFAULT_LIST`` (:attr:`Settings.mcp_topology_off_default_list`).
_TOPOLOGY_TOOL: Final[str] = "query_topology"


def tool_visible_for_settings(defn: ToolDefinition) -> bool:
    """Return True when *defn* has no settings visibility predicate or it returns True."""
    if defn.visible_for_settings is None:
        return True
    return bool(defn.visible_for_settings())


def tool_surface(defn: ToolDefinition) -> ToolSurface:
    """Return the surface *defn* is on in this deploy.

    This is :attr:`ToolDefinition.surface`, except for ``query_topology``
    when the operator turned on ``MCP_TOPOLOGY_OFF_DEFAULT_LIST``: then the
    tool is on :attr:`ToolSurface.OPERATOR`, so only an ``mcp:admin``
    session lists and calls it. The list filter and the call-time check
    both use this function, so the two always agree.
    """
    if defn.name == _TOPOLOGY_TOOL and get_settings().mcp_topology_off_default_list:
        return ToolSurface.OPERATOR
    return defn.surface


def addon_family_active(
    active_addon_families: frozenset[str],
    required_addon_family: str | None,
) -> bool:
    """Return True when *required_addon_family* is currently activated.

    The **paired-surface** gate (Initiative #2900, Task #3029) — a fourth
    axis AND-ed with role / capability / surface. A tool with
    ``required_addon_family=None`` has no add-on gate and is always admitted.
    When a family *is* required, the tool is admitted iff that family name is
    in *active_addon_families* — the set of meta-tool families a **paired,
    contract-healthy** add-on advertises for the caller's tenant
    (:meth:`~meho_backplane.operations.addon_capability.AddonCapabilityService.active_meta_tool_families`).
    The caller resolves that set once (an async DB read against the add-on
    pairing / capability plane) and passes it in, keeping this gate a pure
    membership test — the same shape as :func:`capability_satisfied` and
    :func:`surface_visible`.

    Fail-closed: the set is empty when nothing is paired, so an **unpaired**
    backplane never admits an add-on-gated tool — its ``tools/list`` stays
    byte-identical to a build that never had the paired family. Unlike the
    ``required_capability`` axis (a static tenant JWT claim resolved in
    :func:`capability_satisfied`), this axis reflects **live pairing health**:
    the tool drops out the moment its add-on unpairs or drifts
    contract-incompatible, and reappears when health recovers, without any
    tool being re-registered.
    """
    if required_addon_family is None:
        return True
    return required_addon_family in active_addon_families


#: JSON-Schema combinator keywords the Anthropic Messages API rejects at
#: the *top level* of a tool's ``input_schema``. A request carrying one
#: 400s with ``input_schema does not support oneOf, allOf, or anyOf at
#: the top level`` — and because the API validates the whole ``tools``
#: array, a single offender poisons *every* call in that session, not
#: just its own. MEHO uses top-level ``allOf`` (``query_topology``'s
#: per-``kind`` conditional required-args) and ``oneOf``
#: (``meho_topology_unannotate``'s XOR selector) for *server-side*
#: jsonschema validation in :mod:`~meho_backplane.mcp.handlers`; those
#: stay on ``inputSchema`` and keep validating. Only the wire copy
#: published via :meth:`ToolDefinition.to_wire` drops them. Nested
#: occurrences (inside ``properties`` / ``items`` / ``$defs`` / …) are
#: legal and preserved — the restriction is top-level only.
_WIRE_FORBIDDEN_TOPLEVEL_KEYS: tuple[str, ...] = ("oneOf", "allOf", "anyOf")


#: Keywords whose value is plain data, not a schema. An ``enum`` key inside such
#: a value is not a rule of the schema, so it stays as it is.
_LITERAL_KEYWORDS: frozenset[str] = frozenset({"default", "const", "enum", "examples", "example"})

#: Keywords where a narrower schema can make the whole schema accept more.
#: ``not`` refuses what its schema accepts, and ``if`` picks the branch.
#: ``oneOf`` needs exactly one branch to match: a value that matched two
#: branches may match only one after a change, and then it passes. The rewrite
#: leaves these schemas as they are, and also each schema they point to with
#: ``$ref``. ``contains`` is the same when ``maxContains`` is next to it.
_KEPT_KEYWORDS: frozenset[str] = frozenset({"not", "if", "oneOf"})

#: Keywords whose value maps a name to a schema or to plain data (a list of
#: property names for ``dependentRequired``, ``true`` or ``false`` for
#: ``$vocabulary``). The names are free text (a property may be called
#: ``default`` or ``$ref``), so they are never read as keywords.
_NAME_MAP_KEYWORDS: frozenset[str] = frozenset(
    {
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
        "dependentRequired",
        "dependencies",
        "$vocabulary",
    }
)


def _enum_rule_still_accepting_null(schema: dict[str, Any], members: list[Any]) -> dict[str, Any]:
    """Return the rules that take the place of the ``enum`` *members* of an output schema.

    An output schema must accept every answer the server gives, and the server
    answers ``null`` for these fields. So ``null`` leaves the ``enum`` and an
    ``anyOf`` takes it: the other members, or ``null``. An ``anyOf`` that
    *schema* already has stays, inside an ``allOf``. The other keywords of
    *schema* stay where they are.
    """
    kept = [member for member in members if member is not None]
    rule = {"anyOf": [{"enum": kept}, {"type": "null"}]}
    if "anyOf" in schema:
        return {"allOf": [*schema.get("allOf", []), rule]}
    return rule


def _enum_rule_without_null(schema: dict[str, Any], members: list[Any]) -> dict[str, Any]:
    """Return the rule that takes the place of the ``enum`` *members* of *schema*.

    Only the direct ``None`` members go. When nothing else is left, the rule
    becomes ``const: null``, so the sent schema does not accept more than the
    server does. When *schema* already has a ``const`` other than ``null``, no
    value passes both rules, and an empty ``enum`` says so.
    """
    kept = [member for member in members if member is not None]
    if not kept and schema.get("const") is None:
        return {"const": None}
    return {"enum": kept}


def _with_enum_rule(
    schema: dict[str, Any], members: list[Any], *, accept_null: bool
) -> dict[str, Any]:
    """Return *schema* with its ``enum`` *members* replaced by the rule without ``null``.

    *schema* is a node whose other keywords are already rewritten, so the
    rule is added once, after them, and does not depend on the order of the
    keys. A keyword that the rule sets (for example ``allOf``) keeps its place.
    """
    rule_for = _enum_rule_still_accepting_null if accept_null else _enum_rule_without_null
    rule = rule_for(schema, members)
    out: dict[str, Any] = {}
    for key, value in schema.items():
        if key == "enum":
            out.update(rule)
        elif key not in rule:
            out[key] = value
        else:
            out[key] = rule[key]
    return out


def _is_kept(schema: dict[str, Any], key: str) -> bool:
    """True when the input rewrite must leave the value of *key* in *schema* as it is."""
    return key in _KEPT_KEYWORDS or (key == "contains" and "maxContains" in schema)


def _kept_subschemas(node: Any, *, names_are_keys: bool = False) -> Iterator[Any]:
    """Yield each schema under *node* that the rewrite leaves as it is."""
    if isinstance(node, list):
        for item in node:
            yield from _kept_subschemas(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            if not names_are_keys and key in _LITERAL_KEYWORDS:
                continue
            if not names_are_keys and _is_kept(node, key):
                yield value
                continue
            yield from _kept_subschemas(
                value, names_are_keys=not names_are_keys and key in _NAME_MAP_KEYWORDS
            )


def _values_of(node: Any, wanted: frozenset[str], *, names_are_keys: bool = False) -> Iterator[Any]:
    """Yield the value of every schema keyword in *wanted*, at any depth under *node*.

    A key counts in every place but two. A key inside the value of
    ``default``, ``const``, ``enum``, ``examples`` or ``example`` is data. A
    key of the value of ``properties``, ``patternProperties``, ``$defs``,
    ``definitions``, ``dependentSchemas``, ``dependentRequired``,
    ``dependencies`` or ``$vocabulary`` is a name (see
    :data:`_NAME_MAP_KEYWORDS`). Neither is a keyword.
    """
    if isinstance(node, dict):
        for key, value in node.items():
            if not names_are_keys and key in _LITERAL_KEYWORDS:
                continue
            if not names_are_keys and key in wanted:
                yield value
            yield from _values_of(
                value, wanted, names_are_keys=not names_are_keys and key in _NAME_MAP_KEYWORDS
            )
    elif isinstance(node, list):
        for item in node:
            yield from _values_of(item, wanted)


_REFERENCE_KEYWORDS: frozenset[str] = frozenset({"$ref", "$dynamicRef", "$recursiveRef"})
_ID_KEYWORD: frozenset[str] = frozenset({"$id"})


def _ref_path(ref: Any) -> tuple[str, ...] | None:
    """The path of a local ``$ref`` such as ``#/$defs/name``, or ``None`` for any other form."""
    if not isinstance(ref, str) or not ref.startswith("#"):
        return None
    pointer = unquote(ref[1:])
    if pointer == "":
        return ()
    if not pointer.startswith("/"):
        return None
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in pointer.split("/")[1:])


_PLAIN_INDEX: Final = re.compile(r"0|[1-9][0-9]*")
_NOT_PLAIN: Final = object()


def _at_path(node: Any, path: tuple[str, ...]) -> Any:
    """The part of *node* at *path*, or ``None`` when there is no such part.

    A part steps into a list only when it is an index written the plain way:
    ASCII digits with no leading zero, sign or space. Any other part on a list
    gives :data:`_NOT_PLAIN`, because a validator may read it as an index too.
    """
    for part in path:
        if isinstance(node, dict):
            node = node.get(part)
        elif isinstance(node, list):
            if not _PLAIN_INDEX.fullmatch(part):
                return _NOT_PLAIN
            index = int(part)
            if index >= len(node):
                return None
            node = node[index]
        else:
            return None
    return node


def _has_nested_id(schema: Any) -> bool:
    """True when a schema object below the top of *schema* has an ``$id`` keyword."""
    if not isinstance(schema, dict):
        return False
    return any(
        True
        for key, value in schema.items()
        if key not in _LITERAL_KEYWORDS
        for _ in _values_of(value, _ID_KEYWORD, names_are_keys=key in _NAME_MAP_KEYWORDS)
    )


def _kept_paths(schema: Any) -> set[tuple[str, ...]]:
    """The path of each schema a kept schema points to, also through other ``$ref``.

    A ``$ref``, ``$dynamicRef`` or ``$recursiveRef`` with a plain local path
    (``#/...``) is followed. Three cases keep the whole schema, because the
    path a reference points to is then not known for sure: such a reference
    in another form (``#name``, another file); a local path with a part on a
    list that is not an index written the plain way (ASCII digits with no
    leading zero, sign or space, see :func:`_at_path`); and an ``$id`` in a
    schema object below the top.

    A ``$ref`` or ``$id`` key does not count in two places only: inside the
    value of ``default``, ``const``, ``enum``, ``examples`` or ``example``, and
    as a key under ``properties``, ``patternProperties``, ``$defs``,
    ``definitions``, ``dependentSchemas``, ``dependentRequired``,
    ``dependencies`` or ``$vocabulary``. Every other ``$ref`` or ``$id`` key
    counts.
    """
    if _has_nested_id(schema):
        return {()}
    refs = [
        ref for kept in _kept_subschemas(schema) for ref in _values_of(kept, _REFERENCE_KEYWORDS)
    ]
    paths: set[tuple[str, ...]] = set()
    while refs:
        path = _ref_path(refs.pop())
        if path is None:
            return {()}
        if path not in paths:
            paths.add(path)
            target = _at_path(schema, path)
            if target is _NOT_PLAIN:
                return {()}
            refs.extend(_values_of(target, _REFERENCE_KEYWORDS))
    return paths


def _without_null_enum_members(schema: Any, *, accept_null: bool = False) -> Any:
    """Return *schema* with ``None`` removed from every ``enum`` list.

    Used for the wire copy of each tool schema. It goes to any depth. Nothing else
    changes: a ``type`` list such as ``["string", "null"]`` stays, and so do
    the values under ``default``, ``const`` and ``examples``. The members of an
    ``enum`` are values too, so an object among them stays as it is. An
    ``enum`` of only ``null`` becomes ``const: null``. One exception: when the
    schema also has a ``const`` that is not ``null``, that ``const`` stays and
    the ``enum`` becomes empty, so no value passes, the same as in the full schema.
    An ``enum`` without ``null``, also an empty one, stays.

    In an input schema some parts are left as they are, because there the
    rewrite could make the sent copy accept a value that the full schema
    refuses: the schema under ``not``, ``if`` and ``oneOf``, under ``contains``
    next to ``maxContains``, and each schema these point to with a reference
    (``$ref``, ``$dynamicRef`` or ``$recursiveRef``). The whole schema stays
    as it is when such a reference is not a plain local path (``#/...``), when
    its path steps into a list with an index not written the plain way, or
    when a schema object below the top has an ``$id`` (see :func:`_kept_paths`).

    *accept_null* is true for an output schema: there ``null`` still passes
    (see :func:`_enum_rule_still_accepting_null`), so the meaning stays the
    same everywhere and no part is left out. *schema* is not mutated. A node
    with nothing to change is returned as the same object.
    """
    kept = set() if accept_null else _kept_paths(schema)
    return _drop_null_members(schema, (), kept, accept_null=accept_null)


def _drop_null_members(
    node: Any,
    path: tuple[str, ...],
    kept: set[tuple[str, ...]],
    *,
    names_are_keys: bool = False,
    accept_null: bool = False,
) -> Any:
    """The walk of :func:`_without_null_enum_members`; *path* is where *node* is.

    *names_are_keys* is true for the value of ``properties`` and the like,
    where the keys are names, not keywords. *accept_null* is true for an output
    schema: ``null`` still passes, through an ``anyOf`` (see
    :func:`_enum_rule_still_accepting_null`), and the parts that an input
    schema keeps as they are (see :func:`_is_kept`) are rewritten too.
    """
    if path in kept:
        return node
    if isinstance(node, dict):
        changed = False
        null_enum: list[Any] | None = None
        out: dict[str, Any] = {}
        for key, value in node.items():
            if not names_are_keys and key == "enum" and isinstance(value, list) and None in value:
                null_enum = value
                out[key] = value
                changed = True
                continue
            if not names_are_keys and (
                key in _LITERAL_KEYWORDS or (not accept_null and _is_kept(node, key))
            ):
                out[key] = value
                continue
            new_value = _drop_null_members(
                value,
                (*path, key),
                kept,
                names_are_keys=not names_are_keys and key in _NAME_MAP_KEYWORDS,
                accept_null=accept_null,
            )
            changed = changed or new_value is not value
            out[key] = new_value
        if null_enum is not None:
            out = _with_enum_rule(out, null_enum, accept_null=accept_null)
        return out if changed else node
    if isinstance(node, list):
        items = [
            _drop_null_members(item, (*path, str(i)), kept, accept_null=accept_null)
            for i, item in enumerate(node)
        ]
        if any(new is not old for new, old in zip(items, node, strict=True)):
            return items
    return node


def _wire_safe_input_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Return the copy of *schema* that ``tools/list`` sends.

    Two rewrites. The top-level ``oneOf``, ``allOf`` and ``anyOf`` go (see
    :data:`_WIRE_FORBIDDEN_TOPLEVEL_KEYS` for why). A direct ``null`` member of
    an ``enum`` goes at any depth, and an ``enum`` of only ``null`` becomes
    ``const: null``, except next to a ``const`` that is not ``null`` (see
    :func:`_without_null_enum_members`). Nested combinators stay: the
    restriction is top-level only.

    An ``enum`` keeps its ``null`` in these parts, because a change there could
    let the sent copy accept a value that the full schema refuses: the schema
    under ``not``, ``if`` and ``oneOf``, under ``contains`` next to
    ``maxContains``, and each schema these point to with a reference
    (``$ref``, ``$dynamicRef`` or ``$recursiveRef``). The whole schema stays as
    it is in three cases: such a reference is not a plain local path
    (``#/...``); its path steps into a list with an index not written the
    plain way (ASCII digits with no leading zero, sign or space); or a schema
    object below the top has an ``$id`` (see :func:`_kept_paths`). A tool
    whose sent schema still holds ``null`` in an ``enum`` is caught by the
    test of the registry.

    *schema* is not mutated. When there is nothing to change (no top-level
    combinator and no ``null`` in an ``enum`` the rewrite touches), the same
    object is returned. Otherwise a new object is returned.
    """
    if any(key in schema for key in _WIRE_FORBIDDEN_TOPLEVEL_KEYS):
        schema = {
            key: value for key, value in schema.items() if key not in _WIRE_FORBIDDEN_TOPLEVEL_KEYS
        }
    stripped: dict[str, Any] = _without_null_enum_members(schema)
    return stripped


def _wire_safe_output_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Return *schema* (an output schema) with no ``null`` inside any ``enum``.

    A client may check the structured content of a result against the sent
    output schema, and MEHO answers ``null`` for some enum fields. So ``null``
    is not dropped: ``anyOf`` accepts it instead. This keeps the meaning, so
    every ``enum`` is rewritten, also under ``not``, ``if``, ``oneOf`` and
    ``contains``: the parts left as they are apply to input schemas only.
    *schema* is not mutated.
    """
    stripped: dict[str, Any] = _without_null_enum_members(schema, accept_null=True)
    return stripped


class ToolAnnotations(BaseModel):
    """MCP tool hints (``Tool.annotations`` in the MCP 2025-06-18 schema).

    Clients use these hints to decide whether to ask the user before a call.
    For example, a client may run a tool with ``readOnlyHint=True`` without
    asking. They are hints only: the spec says a client must not trust them
    from an untrusted server, and MEHO's own role, grant and approval checks
    stay in force whatever a tool declares. A field left ``None`` is not sent,
    so the spec default applies (``readOnlyHint`` false, ``destructiveHint``
    true, ``idempotentHint`` false, ``openWorldHint`` true).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    readOnlyHint: bool | None = None  # noqa: N815 — wire field is camelCase per MCP spec
    destructiveHint: bool | None = None  # noqa: N815
    idempotentHint: bool | None = None  # noqa: N815
    openWorldHint: bool | None = None  # noqa: N815


#: Hints for a tool that only reads and changes nothing (#4202).
READ_ONLY: Final[ToolAnnotations] = ToolAnnotations(readOnlyHint=True)


class ToolDefinition(BaseModel):
    """MCP tool definition + internal RBAC metadata.

    The wire shape exposed via ``tools/list`` is derived through
    :meth:`to_wire`, which drops the internal fields (``required_role``,
    ``op_class``, ``required_capability``, ``surface``, ``required_addon_family``)
    — clients don't need them and they'd leak server-side policy detail.

    ``inputSchema`` is a JSON Schema 2020-12 object the handler validates
    incoming ``tools/call.arguments`` against. ``outputSchema`` is
    optional; when present the dispatcher emits the handler's return
    value as ``structuredContent`` alongside the serialised text block
    (MCP 2025-06-18 §Tools/Output Schema — a declaring tool MUST return
    conforming structured results; #2774). Conformance is validated at
    emission time in tests
    (``tests/test_mcp_output_schema_conformance.py``), not per-request
    in prod.

    ``required_capability`` (G4.5-T1) is an optional second gating axis
    *orthogonal* to ``required_role``. When set, the tool is filtered out
    of ``tools/list`` and rejected at ``tools/call`` for any operator
    whose :attr:`~meho_backplane.auth.operator.Operator.capabilities`
    set lacks the key — true absence for unprovisioned tenants, mirroring
    the connector enable model rather than a packaging/entitlement
    system. ``None`` (the default) means "no capability gate", so every
    existing tool keeps its role-only behaviour.

    ``surface`` (Initiative #3153, #3154) classifies the tool onto one of
    the two agent-facing surfaces — :attr:`ToolSurface.WORKING` (the
    default narrow-waist surface every session lists) or
    :attr:`ToolSurface.OPERATOR` (the governance planes an
    :data:`MCP_ADMIN_SCOPE`-elevated session additionally lists). It is
    **required with no default**: every registration site must classify
    its tool explicitly, so a new registration that forgets raises a
    pydantic ``ValidationError`` at construction — which, because the
    registry is populated at module-import time, fails app boot / test
    collection loudly rather than defaulting into a silent bucket
    (mirrors the required-no-default ``feature`` contract). AND-composed
    with the role + capability gates by :func:`surface_visible`;
    internal — dropped from the wire shape like the RBAC fields.

    ``required_addon_family`` (Initiative #2900, Task #3029) is an optional
    fourth gating axis, *orthogonal* to the other three, that binds a tool to
    a **paired add-on's** advertised meta-tool family. When set, the tool is
    filtered out of ``tools/list`` and rejected at ``tools/call`` unless a
    **paired, contract-healthy** add-on advertises a ``meta_tool_family``
    capability of that name for the caller's tenant — true absence for an
    unpaired backplane, so the surface appears only while the add-on is paired
    and healthy and disappears cleanly on unpair. Distinct from
    ``required_capability`` (a static tenant JWT claim): this axis reflects
    live pairing health resolved from the add-on capability plane, so the gate
    is applied by :func:`addon_family_active` against a per-request-resolved
    active-family set rather than a pure operator-claim membership test.
    ``None`` (the default) means "no add-on gate", so every existing tool
    keeps its behaviour. internal — dropped from the wire shape like the
    RBAC fields.

    ``feature`` (#2675) names the tool's owning entry in
    :data:`~meho_backplane.features.FEATURE_MATURITY` so
    :func:`register_mcp_tool` can resolve the tool's maturity tier and
    prefix non-GA descriptions with ``[beta]`` / ``[experimental]`` at
    registration time — labels are never hardcoded per tool. The field
    is **required with no default**: every registration site must either
    name a registry key (validated — an unknown key raises at
    construction, loud and pre-traffic like the duplicate-name guard) or
    pass an explicit ``None``, which declares "this surface is
    deliberately outside the maturity classification" (the
    :data:`~meho_backplane.features._READY_ENTRY_FEATURE` ``mcp``-entry
    precedent — e.g. ``meho_status``, a health mirror, and the runbooks
    surface, which the provisional #2664 table does not classify).
    Explicit ``None`` stays greppable for the #2678 drift guard.
    internal: dropped from the wire shape like the RBAC fields.

    ``broadcast_omit_args`` (#3948) names argument keys the dispatcher never
    puts on the broadcast feed. A ``tools/call`` with full-detail broadcast
    otherwise copies the raw arguments into the event every co-tenant
    subscriber reads; a tool whose argument is as sensitive as data the caller
    is entitled to (``read_docs``'s ``read_handle`` carries a few words of a
    hit) lists it here. The audit row is unaffected (it stores only the
    arguments' hash). Empty by default. internal: dropped from the wire
    shape like the RBAC fields.

    ``approver_may_call`` widens the role gate of one tool: a person who
    can decide approvals in the tenant (:attr:`Operator.approver`, a human
    principal) may list and call it even below ``required_role``. Those
    people are the tenant's reviewers. ``False`` by default.
    internal: dropped from the wire shape like the RBAC fields.

    ``caller_check`` (#5770) is an optional check of who calls. The
    dispatcher runs it after the role, capability, surface and add-on gates
    and before the input check, so a caller the tool always refuses gets
    that refusal on the first try, not an input error. It raises
    :class:`~meho_backplane.mcp.server.McpInvalidParamsError` to refuse.
    ``None`` by default. internal: dropped from the wire shape like the
    RBAC fields.

    ``for_settings`` is an optional function that gives the tool as it is
    shown under the current settings, to the session of the given
    :class:`Operator` (a session can ask for the short tool texts, see
    :mod:`meho_backplane.mcp.short_texts`). A tool whose text or input talks about
    a feature behind a switch uses it to leave that text out while the
    switch is off, so an agent reads nothing about a feature that is off.
    :func:`all_tools_for` and the ``tools/call`` handler apply it (through
    :func:`tool_for_settings`), so ``tools/list`` and the ``tools/call``
    input check use the same tool. ``None`` by default. internal:
    dropped from the wire shape like the RBAC fields.

    ``annotations`` (#4202) are the MCP tool hints, see
    :class:`ToolAnnotations`. A tool that only reads passes
    :data:`READ_ONLY`. ``meta`` is the MCP ``_meta`` object of the tool, for
    keys a client reads (for example ``anthropic/requiresUserInteraction``).
    Both are sent on the wire only when set.
    """

    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    inputSchema: dict[str, Any]  # noqa: N815 — wire field is camelCase per MCP spec
    feature: str | None
    surface: ToolSurface
    title: str | None = None
    outputSchema: dict[str, Any] | None = None  # noqa: N815
    required_role: TenantRole = TenantRole.OPERATOR
    op_class: str = "read"
    #: The tool reads MEHO's own records of past calls: its row is the row
    #: of an audit query and gets no ``caller`` block (#8031). Internal.
    audit_query: bool = False
    required_capability: str | None = None
    required_addon_family: str | None = None
    visible_for_settings: Callable[[], bool] | None = None
    broadcast_omit_args: frozenset[str] = frozenset()
    approver_may_call: bool = False
    caller_check: Callable[[Operator], None] | None = None
    for_settings: Callable[[ToolDefinition, Operator], ToolDefinition] | None = None
    annotations: ToolAnnotations | None = None
    meta: dict[str, Any] | None = None

    @field_validator("feature")
    @classmethod
    def _feature_key_known(cls, value: str | None) -> str | None:
        """Reject feature keys absent from :data:`FEATURE_MATURITY`.

        A typo'd key would otherwise silently resolve to "no maturity
        label" — exactly the overstatement failure mode the #2664
        program exists to prevent. ``None`` stays legal as the explicit
        deliberately-unclassified declaration.
        """
        if value is not None and value not in FEATURE_MATURITY:
            known = ", ".join(sorted(FEATURE_MATURITY))
            raise ValueError(
                f"unknown feature key {value!r}; must be one of [{known}] "
                "or None (deliberately unclassified — see "
                "meho_backplane.features.FEATURE_MATURITY / #2675)",
            )
        return value

    def to_wire(self) -> dict[str, Any]:
        """Serialise to the MCP wire shape, dropping internal fields.

        Spec fields kept: ``name``, ``description``, ``inputSchema``,
        optional ``title`` / ``outputSchema`` / ``annotations`` / ``_meta``
        (the last from :attr:`meta`). MEHO fields dropped:
        ``required_role``, ``op_class``, ``required_capability``,
        ``surface``, ``required_addon_family``. The drop is deliberate —
        clients don't need server-side RBAC / capability / surface /
        pairing details and shouldn't see them.

        ``inputSchema`` is additionally passed through
        :func:`_wire_safe_input_schema`, which strips top-level
        ``oneOf`` / ``allOf`` / ``anyOf`` — the Anthropic Messages API
        rejects those at the top level of a tool's ``input_schema`` and
        the rejection poisons the whole session. ``null`` is also dropped from
        every ``enum``, because a strict model gateway refuses it. The full schema (with
        the combinators) is retained on ``self.inputSchema`` so
        server-side jsonschema validation in
        :mod:`~meho_backplane.mcp.handlers` is unaffected.
        """
        out: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "inputSchema": _wire_safe_input_schema(self.inputSchema),
        }
        if self.title is not None:
            out["title"] = self.title
        if self.outputSchema is not None:
            out["outputSchema"] = _wire_safe_output_schema(self.outputSchema)
        if self.annotations is not None:
            out["annotations"] = self.annotations.model_dump(exclude_none=True)
        if self.meta is not None:
            out["_meta"] = self.meta
        return out


class ResourceTemplateDefinition(BaseModel):
    """MCP resource-template definition + internal RBAC metadata.

    The wire shape exposed via ``resources/templates/list`` is derived
    through :meth:`to_wire`; ``required_role`` and ``required_capability``
    are dropped for the same reason they are on :class:`ToolDefinition`.

    ``uriTemplate`` follows the RFC 6570 syntax for ``{var}`` substitution.
    v0.2 supports only simple variable substitution (no expression
    operators like ``+`` / ``#`` / ``?``); :func:`_match_uri_template`
    documents what it actually parses.

    ``required_capability`` (G4.5-T1) gates the template the same way it
    gates a tool: a capability-gated template is absent from
    ``resources/templates/list`` and 403s on ``resources/read`` for an
    operator lacking the key. ``None`` (the default) means no capability
    gate. T4's companion ``meho://docs/{...}`` resource is the first
    consumer.

    ``audit_redact_uri`` (G0.5-T9) opts the template out of persisting
    its concrete URI in the audit trail. Most resources encode opaque
    identifiers (slugs, chunk ids, tenant UUIDs) whose presence in
    ``audit_log.path`` / ``payload.uri`` is harmless or useful. The
    ``meho://retrieve/{query}`` resource is different: its variable is a
    free-form retrieval query that leaks operator intent, so the row must
    not carry it. When ``True``,
    :func:`~meho_backplane.mcp.handlers.handle_resources_read` substitutes
    a query-stripped sentinel (the template prefix up to the first
    variable, plus ``<redacted>``) for both the audit ``path`` and
    ``payload.uri``; the resource handler is expected to bind a
    privacy-preserving identity (e.g. ``audit_query_hash``) via the
    ``audit_*`` contextvar convention so the row stays correlatable.
    ``False`` (the default) preserves the per-URI forensic path every
    other resource relies on.
    """

    model_config = ConfigDict(frozen=True)

    uriTemplate: str = Field(min_length=1)  # noqa: N815 — wire field per MCP spec
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    mimeType: str = "application/json"  # noqa: N815
    title: str | None = None
    required_role: TenantRole = TenantRole.OPERATOR
    required_capability: str | None = None
    audit_redact_uri: bool = False

    def to_wire(self) -> dict[str, Any]:
        """Serialise to the MCP wire shape, dropping internal fields."""
        out: dict[str, Any] = {
            "uriTemplate": self.uriTemplate,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mimeType,
        }
        if self.title is not None:
            out["title"] = self.title
        return out

    def to_listed_wire(self, uri: str) -> dict[str, Any]:
        """Serialise as a concrete ``Resource`` (``resources/list`` wire shape).

        Same descriptive fields as :meth:`to_wire` but keyed by a concrete
        ``uri`` instead of ``uriTemplate`` — the MCP 2025-06-18 ``Resource``
        object a discovery-driven client renders as a selectable item. The
        name / description / mimeType stay single-sourced on the template so
        the listed and templated views can never drift.
        """
        out: dict[str, Any] = {
            "uri": uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mimeType,
        }
        if self.title is not None:
            out["title"] = self.title
        return out


# ---------------------------------------------------------------------------
# Module-level state
# ---------------------------------------------------------------------------


_TOOLS: dict[str, tuple[ToolDefinition, ToolHandler]] = {}
_RESOURCES: dict[str, tuple[ResourceTemplateDefinition, ResourceHandler]] = {}
#: Concrete-URI providers keyed by the owning template's ``uriTemplate``
#: (#2746). Populated by :func:`register_mcp_resource` when a resource opts
#: into ``resources/list`` visibility; read by :func:`all_listed_resources_for`.
_LISTED_URI_PROVIDERS: dict[str, ConcreteUriProvider] = {}


# ---------------------------------------------------------------------------
# Registration API
# ---------------------------------------------------------------------------


def _with_maturity_prefix(definition: ToolDefinition) -> ToolDefinition:
    """Return *definition* with its description carrying the maturity prefix.

    #2675: non-GA tools advertise their tier as a ``[beta]`` /
    ``[experimental]`` description prefix resolved from
    :data:`~meho_backplane.features.FEATURE_MATURITY` — never hardcoded
    per tool, so a registry retier relabels every surface with zero
    tool-module edits. GA tools and deliberately-unclassified tools
    (``feature=None``) return unchanged (same object, no copy). The
    prefix is applied to the *stored* definition rather than in
    :meth:`ToolDefinition.to_wire` so every description consumer — the
    ``tools/list`` wire shape and the hosted-agent toolset bridge
    (:mod:`meho_backplane.agent.toolset`), which reads
    ``definition.description`` directly — sees one consistent label.
    """
    if definition.feature is None:
        return definition
    maturity = FEATURE_MATURITY[definition.feature]["maturity"]
    if maturity == "ga":
        return definition
    return definition.model_copy(
        update={"description": f"[{maturity}] {definition.description}"},
    )


def register_mcp_tool(definition: ToolDefinition, handler: ToolHandler) -> None:
    """Register a tool keyed by :attr:`ToolDefinition.name`.

    Idempotent in the sense that double-registration of the same name is a
    programmer error and surfaces immediately. The error is a
    :class:`RuntimeError` (not a wire-error) because the registry is
    populated at module-import time; a duplicate is a configuration bug
    the operator must fix before the process accepts traffic.

    The stored definition is the maturity-labelled variant produced by
    :func:`_with_maturity_prefix` (#2675) — callers pass the plain
    description; the registry owns the label.
    """
    if definition.name in _TOOLS:
        raise RuntimeError(f"MCP tool already registered: {definition.name!r}")
    _TOOLS[definition.name] = (_with_maturity_prefix(definition), handler)
    _log.info("mcp_tool_registered", name=definition.name)


def register_mcp_resource(
    definition: ResourceTemplateDefinition,
    handler: ResourceHandler,
    *,
    list_uris: ConcreteUriProvider | None = None,
) -> None:
    """Register a resource template keyed by :attr:`ResourceTemplateDefinition.uriTemplate`.

    Same idempotency contract as :func:`register_mcp_tool` — duplicates
    raise immediately because the registry is populated at module-import
    time and a collision indicates two modules trying to own the same
    URI namespace.

    ``list_uris`` (#2746, optional) opts the resource into ``resources/list``
    visibility — a provider ``(operator) -> [uri, ...]`` yielding the concrete
    URIs the template exposes (default: template-only, off ``resources/list``).

    Three flavours of bad input are rejected:

    * **Duplicate placeholder names** — the ``uriTemplate`` reuses the
      same ``{var}`` name more than once (e.g.
      ``meho://tenant/{id}/{id}``). :func:`_match_uri_template` would
      build a regex with two identically-named capture groups, which
      Python's :mod:`re` engine raises :class:`re.error` on at compile
      time. The crash would surface at first ``resources/read`` match
      attempt as a JSON-RPC INTERNAL_ERROR; reject at registration
      instead so the misconfiguration is loud and pre-traffic.
    * **Exact duplicate** — the ``uriTemplate`` string is already
      registered.
    * **Same-shape collision** — two templates that differ only in
      variable names (e.g. ``meho://kb/{slug}`` vs ``meho://kb/{id}``)
      would produce identical match regexes in
      :func:`_match_uri_template` and silently shadow each other in
      :func:`get_resource_for_uri` based on registration order. Reject
      these at registration time so the failure surfaces immediately
      instead of as a dead-code handler the operator can't see fire.
    """
    var_names = _TEMPLATE_VAR_RE.findall(definition.uriTemplate)
    if len(var_names) != len(set(var_names)):
        raise RuntimeError(
            f"MCP resource template reuses placeholder names: {definition.uriTemplate!r}",
        )
    if definition.uriTemplate in _RESOURCES:
        raise RuntimeError(
            f"MCP resource template already registered: {definition.uriTemplate!r}",
        )
    incoming_shape = _canonical_template_shape(definition.uriTemplate)
    for existing_template in _RESOURCES:
        if _canonical_template_shape(existing_template) == incoming_shape:
            raise RuntimeError(
                "MCP resource template shape already registered: "
                f"{definition.uriTemplate!r} conflicts with "
                f"{existing_template!r} (variable names differ but the "
                "match shape is identical)",
            )
    _RESOURCES[definition.uriTemplate] = (definition, handler)
    if list_uris is not None:
        _LISTED_URI_PROVIDERS[definition.uriTemplate] = list_uris
    _log.info("mcp_resource_registered", uri_template=definition.uriTemplate)


def get_tool(name: str) -> tuple[ToolDefinition, ToolHandler] | None:
    """Return ``(definition, handler)`` for *name*, or ``None`` if unregistered.

    The definition is the registered one. :func:`tool_for_settings` gives
    the one shown under the current settings.
    """
    return _TOOLS.get(name)


def tool_for_settings(definition: ToolDefinition, operator: Operator) -> ToolDefinition:
    """Return *definition* as *operator*'s session sees it under the current settings.

    A session that sees the short tool texts (``MCP_SHORT_TOOL_TEXTS``, or
    ``?texts=short``; see :mod:`meho_backplane.mcp.short_texts`) also gets
    no ``outputSchema`` (#4714). The output schema is optional in MCP, and
    the result stays the same JSON in the text block. The ``tools/call``
    handler uses this tool too, so it sends ``structuredContent`` only when
    the session's listing has an output schema.
    """
    shown = (
        definition
        if definition.for_settings is None
        else definition.for_settings(definition, operator)
    )
    if shown.outputSchema is not None and (
        get_settings().mcp_short_tool_texts or operator.mcp_short_tool_texts
    ):
        return shown.model_copy(update={"outputSchema": None})
    return shown


def registered_tool_names() -> frozenset[str]:
    """Return the name of every registered tool (request usage route catalog, #3734)."""
    return frozenset(_TOOLS)


def registered_resource_templates() -> frozenset[str]:
    """Return every registered resource ``uriTemplate`` (request usage route catalog, #3734)."""
    return frozenset(_RESOURCES)


def get_resource_for_uri(
    uri: str,
) -> tuple[ResourceTemplateDefinition, ResourceHandler, dict[str, str]] | None:
    """Match a concrete URI against every registered template.

    Returns ``(definition, handler, bound_params)`` on the first matching
    template, or ``None`` if no template matches. Iteration order is
    registration order, which is deterministic per process (Python 3.7+
    dict guarantee); collisions in the URI namespace would have failed
    :func:`register_mcp_resource` earlier so the first-match rule never
    has to disambiguate.
    """
    for template, (defn, handler) in _RESOURCES.items():
        bound = _match_uri_template(uri, template)
        if bound is not None:
            return defn, handler, bound
    return None


def all_tools_for(
    operator: Operator,
    *,
    active_addon_families: frozenset[str] = frozenset(),
) -> list[ToolDefinition]:
    """Return tools the operator may see, in registration order.

    Four orthogonal gates, all AND-ed:

    * **role** — the operator's :class:`TenantRole` must meet
      ``required_role``.
    * **capability** — when the tool declares a ``required_capability``,
      that key must be in the operator's provisioned
      :attr:`Operator.capabilities`. A capability-gated tool the tenant
      hasn't provisioned is *absent* (true absence, G4.5-T1).
    * **surface** — the tool's :attr:`ToolDefinition.surface` must be
      visible to the session per :func:`surface_visible`. A default
      session lists only :attr:`ToolSurface.WORKING`; the
      :attr:`ToolSurface.OPERATOR` planes are absent unless the session
      is :data:`MCP_ADMIN_SCOPE`-elevated (Initiative #3153, #3154).
    * **add-on family** — when the tool declares a ``required_addon_family``,
      that family must be in *active_addon_families* (the meta-tool families a
      paired, contract-healthy add-on advertises for the tenant, per
      :func:`addon_family_active`). Callers that can resolve the active set
      (the listing handler) pass it; callers that cannot leave it empty, which
      fail-closed hides every add-on-gated tool (Initiative #2900, #3029).

    All four are *absence* gates (true absence, not a greyed-out entry),
    so a tool a session may not use never appears in its ``tools/list``.

    Last, the session's tool profile (#4172,
    :attr:`Operator.mcp_tool_profile`) keeps only the tools of that
    profile. It only removes tools; see :mod:`meho_backplane.mcp.profiles`.

    Each tool is the one shown under the current settings (see
    :attr:`ToolDefinition.for_settings`).
    """
    return [
        tool_for_settings(defn, operator)
        for defn, _ in _TOOLS.values()
        if tool_visible_for_settings(defn)
        and tool_role_gate_met(operator, defn)
        and capability_satisfied(operator, defn.required_capability)
        and surface_visible(operator, tool_surface(defn))
        and addon_family_active(active_addon_families, defn.required_addon_family)
        and profile_admits(operator.mcp_tool_profile, defn.name)
    ]


def tool_role_gate_met(operator: Operator, defn: ToolDefinition) -> bool:
    """Return True when *operator* passes the role gate of the tool *defn*.

    The role must meet ``required_role``. A tool with
    ``approver_may_call`` also admits a human who can decide approvals.
    """
    if role_at_least(operator.effective_tenant_role, defn.required_role):
        return True
    return defn.approver_may_call and operator.approver and is_human_principal(operator)


#: Tool classes that only read. Any other class asks for a change.
_READ_TOOL_CLASSES: Final[frozenset[str]] = frozenset({"read", "audit_query"})


def plain_role_refusal(name: str) -> str:
    """The error text of a role refusal that is not about a change."""
    return f"forbidden: {name!r} requires a higher role"


def tool_role_refusal(name: str, defn: ToolDefinition, operator: Operator) -> str:
    """The error text when *operator*'s role is below the role of the tool *defn*.

    A Reader who calls a tool that asks for a change (a write tool that
    needs the ``operator`` role) gets the code and the plain sentence of
    :func:`~meho_backplane.operations.role_floors.reader_change_refusal`.
    Any other refusal is :func:`plain_role_refusal`.
    """
    from meho_backplane.operations.role_floors import READER_CHANGE_CODE, reader_change_refusal

    sentence = reader_change_refusal(
        operator.effective_tenant_role,
        is_change=defn.required_role is TenantRole.OPERATOR
        and defn.op_class not in _READ_TOOL_CLASSES,
    )
    if sentence is not None:
        return f"{READER_CHANGE_CODE}: {sentence}"
    return plain_role_refusal(name)


def has_addon_gated_tools() -> bool:
    """Return True when any registered tool declares a ``required_addon_family``.

    The listing handler consults this before doing the (async, DB-backed)
    active-family resolution: with no add-on-gated tool registered the
    resolution can only ever remove nothing, so it is skipped and
    ``tools/list`` stays a pure in-memory registry filter — the common case.
    A single-pass registry scan, cheap relative to the DB round-trip it guards.
    """
    return any(defn.required_addon_family is not None for defn, _ in _TOOLS.values())


def all_resource_templates_for(
    operator: Operator,
) -> list[ResourceTemplateDefinition]:
    """Return resource templates the operator may see, in registration order.

    Same two-gate (role AND capability) filter as :func:`all_tools_for`.
    """
    return [
        defn
        for defn, _ in _RESOURCES.values()
        if role_at_least(operator.effective_tenant_role, defn.required_role)
        and capability_satisfied(operator, defn.required_capability)
    ]


def all_listed_resources_for(operator: Operator) -> list[dict[str, Any]]:
    """Return concrete ``resources/list`` entries the operator may see.

    Each registered template may contribute zero or more concrete URIs via
    the ``list_uris`` provider passed to :func:`register_mcp_resource`
    (default: none). For every contributed URI the concrete
    :class:`Resource` wire object is built from the owning template
    (:meth:`ResourceTemplateDefinition.to_listed_wire`). The same two-gate
    (role AND capability) filter as :func:`all_resource_templates_for` is
    applied on the *owning template*, so a concrete resource never leaks
    past the gate its template enforces. Registration order is preserved
    (the Python dict guarantee) for a deterministic wire shape (#2746).
    """
    listed: list[dict[str, Any]] = []
    for template, (defn, _handler) in _RESOURCES.items():
        provider = _LISTED_URI_PROVIDERS.get(template)
        if provider is None:
            continue
        if not (
            role_at_least(operator.effective_tenant_role, defn.required_role)
            and capability_satisfied(operator, defn.required_capability)
        ):
            continue
        listed.extend(defn.to_listed_wire(uri) for uri in provider(operator))
    return listed


# ---------------------------------------------------------------------------
# URI-template matching (RFC 6570 simple-expansion subset)
# ---------------------------------------------------------------------------


#: Regex matching a single ``{var}`` placeholder in an RFC 6570 template.
#: v0.2 supports only this simple-expansion subset; the expression-operator
#: syntax (``{+var}`` reserved expansion, ``{#var}`` fragment, ``{?var}``
#: query, ``{var*}`` exploded) is intentionally unsupported — the spec
#: allows servers to accept any subset, and v0.2's resources never need
#: query/fragment/explosion semantics.
_TEMPLATE_VAR_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _canonical_template_shape(template: str) -> str:
    """Strip variable *names* from a URI template so structurally-equal
    templates collapse to the same key.

    The matcher in :func:`_match_uri_template` builds its regex from the
    *positions* of the ``{var}`` placeholders; the variable names show
    up only as named groups inside that template's own compiled regex.
    Two templates differing only in variable name (``meho://kb/{slug}``
    vs ``meho://kb/{id}``) therefore produce identical match behaviour
    and would silently shadow each other in :func:`get_resource_for_uri`
    based on registration order.

    Collapsing each ``{var}`` to a fixed ``{}`` placeholder yields a
    canonical shape key that :func:`register_mcp_resource` checks for
    collisions at registration time so the failure is loud (RuntimeError
    at boot) rather than silent (the second handler never fires).
    """
    return _TEMPLATE_VAR_RE.sub("{}", template)


def redacted_audit_uri(template: str) -> str:
    """Return a query-stripped sentinel for an ``audit_redact_uri`` template.

    Takes the literal prefix of *template* up to its first ``{var}``
    placeholder and appends ``<redacted>``, so ``meho://retrieve/{query}``
    collapses to ``meho://retrieve/<redacted>``. Used by
    :func:`~meho_backplane.mcp.handlers.handle_resources_read` to keep the
    free-form variable portion (a retrieval query that leaks operator
    intent) out of ``audit_log.path`` / ``payload.uri`` while preserving a
    stable, greppable prefix that identifies *which* resource was read.

    Templates with no placeholder (none exist in v0.2 — every registered
    resource is templated) fall back to the template verbatim plus the
    sentinel suffix, which is the harmless degenerate case.
    """
    first = _TEMPLATE_VAR_RE.search(template)
    prefix = template[: first.start()] if first is not None else template
    return f"{prefix}<redacted>"


def _match_uri_template(uri: str, template: str) -> dict[str, str] | None:
    """Match *uri* against *template* and return the bound variables.

    Compiles the template into a regex by replacing each ``{var}`` with a
    non-greedy capture and anchoring the result. Returns ``None`` when the
    URI doesn't match the template's shape, or a dict of
    ``{var_name: captured_value}`` when it does. Non-variable portions of
    the template must match exactly (literal, character-for-character).

    Examples::

        _match_uri_template("meho://tenant/abc/info", "meho://tenant/{id}/info")
            == {"id": "abc"}
        _match_uri_template("meho://kb/notes", "meho://tenant/{id}/info")
            == None
    """
    # Replace each `{var}` with a named regex capture; escape literal parts.
    var_names: list[str] = []

    def _to_capture(match: re.Match[str]) -> str:
        var = match.group(1)
        var_names.append(var)
        # Non-greedy `[^/]+` keeps a variable from eating across path
        # segments — `meho://tenant/{id}/info` against
        # `meho://tenant/a/b/info` should NOT match (would otherwise bind
        # `id="a/b"`).
        return f"(?P<{var}>[^/]+)"

    # Escape literal portions piece-wise so the `{var}` placeholders stay
    # un-escaped, then run the substitution.
    parts: list[str] = []
    cursor = 0
    for placeholder in _TEMPLATE_VAR_RE.finditer(template):
        parts.append(re.escape(template[cursor : placeholder.start()]))
        parts.append(_to_capture(placeholder))
        cursor = placeholder.end()
    parts.append(re.escape(template[cursor:]))
    pattern = "^" + "".join(parts) + "$"

    match = re.match(pattern, uri)
    if match is None:
        return None
    return {name: match.group(name) for name in var_names}


# ---------------------------------------------------------------------------
# Eager-import sweep (called from FastAPI lifespan)
# ---------------------------------------------------------------------------


def eager_import_mcp_modules() -> None:
    """Import every module under ``meho_backplane.mcp.tools`` / ``...resources``.

    Each tool / resource module calls :func:`register_mcp_tool` or
    :func:`register_mcp_resource` at its top level; importing the module
    runs that side effect. The lifespan calls this once at startup so the
    first ``tools/list`` request finds the registry populated.

    Either subpackage being empty (no ``tools/<x>.py`` files yet — the
    state through G0.5-T3) is normal and silently skipped. An
    :class:`ImportError` on the subpackage itself bubbles — that's a
    real configuration bug (the subpackage's ``__init__.py`` is broken).
    """
    for subpkg_name in ("tools", "resources"):
        subpkg = importlib.import_module(f"meho_backplane.mcp.{subpkg_name}")
        if not hasattr(subpkg, "__path__"):
            continue
        for _finder, name, _ispkg in pkgutil.iter_modules(subpkg.__path__):
            importlib.import_module(f"meho_backplane.mcp.{subpkg_name}.{name}")


# ---------------------------------------------------------------------------
# Test-only helper
# ---------------------------------------------------------------------------


def clear_registries() -> None:
    """Reset both registries. **Test-only — never call from production.**

    The registries are populated at module-import time and meant to live
    for the process lifetime; clearing them mid-flight would leave any
    in-flight ``tools/call`` with a dangling handler reference. Tests
    that exercise :func:`register_mcp_tool` / :func:`register_mcp_resource`
    use this to restore a clean slate between cases.
    """
    _TOOLS.clear()
    _RESOURCES.clear()
    _LISTED_URI_PROVIDERS.clear()
