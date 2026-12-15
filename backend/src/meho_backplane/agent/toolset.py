# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Toolset resolution + handler-to-agent-tool adapter (G11.1-T3 / #810).

This module turns an agent definition's *toolset spec* plus the run's
*identity* into the concrete list of :class:`pydantic_ai.Tool` objects the
:class:`~meho_backplane.agent.run.PydanticAgentRun` loop registers. The
registered set is the **intersection** of two sets:

* **toolset spec** — what the definition author asked for (a free-shaped
  JSON object persisted on
  :class:`~meho_backplane.db.models.AgentDefinition.toolset`; T2 #809 only
  stores it, this Task resolves it).
* **identity permissions** — what the agent's identity is allowed to call.
  The permission *model* (a per-op grant table) is G11.2; until it lands,
  the permission an identity carries today is its tenant role, gated the
  same way every other MEHO surface gates it: each meta-tool declares a
  :class:`~meho_backplane.auth.operator.TenantRole` floor and
  :func:`~meho_backplane.mcp.registry.role_at_least` decides admission.
  This Task *consumes* that gate; it does not invent a new one.

A meta-tool the identity may not call is **not registered** — it is absent
from the agent's tool surface, so the model cannot even attempt it. This is
the least-privilege posture: the safest tool is one that does not exist on
the surface (ai_engineering best practices, tool-surface minimisation).

Why the agent surface is meta-tools, not per-op tools
=====================================================

CLAUDE.md postulate 5 is load-bearing: the agent never sees vendor-specific
tools (no ``k8s.pod.list`` in the tool list). All execution flows through
``call_operation(connector_id, op_id, ...)``. So "connector-ops ∩ identity
permissions" is **not** "register one Pydantic AI tool per connector op" —
that would put vendor identifiers in tool names, which the architecture
forbids. Connector-op scoping instead rides on the ``call_operation`` tool:
the toolset spec may carry a ``connectors`` allow-list, and the wrapped
``call_operation`` rejects a dispatch to a connector outside that list with
a structured, agent-reasonable error (a :class:`pydantic_ai.ModelRetry`,
not a crash). Per-op RBAC + tenant scoping + audit + sanitization still fire
unchanged inside :func:`~meho_backplane.operations.dispatch` — the agent
layer adds connector-level scoping on top, it does not replace the
dispatch-time gate.

Toolset spec shape
==================

The spec is intentionally small and forward-compatible (JSON-shaped so it
can grow without a migration — the T2 design constraint):

.. code-block:: json

    {
      "meta_tools": ["list_operation_groups", "search_operations", "call_operation"],
      "connectors": ["k8s-1.x", "vault-1.x"]
    }

* ``meta_tools`` — the allow-list of meta-tool names to register. Omitted /
  ``null`` means "all meta-tools the identity's role admits", except the
  opt-in context tools (see below) — the safe default for a definition that
  just wants the standard discovery + execution surface. An empty list
  registers no tools.
* ``connectors`` — an optional allow-list of ``connector_id`` values the
  agent may reach through ``call_operation`` (and inspect through
  ``preview_operation``, ``list_operation_groups`` and
  ``search_operations``). ``meho_connector_list`` shows only these
  connectors, so the agent finds the ones it may use (#4233). Omitted /
  ``null`` means "no connector-level restriction beyond what dispatch
  already enforces" (the tenant boundary + per-op RBAC still apply). An
  empty list forbids every connector — ``call_operation`` is registered
  but every dispatch is rejected before it reaches the dispatcher. The
  list is bound around every tool call
  (:func:`~meho_backplane.operations._target_connector_limit.connector_limit`):
  the dispatcher checks the connector each target picks, every stored
  result keeps the list, ``result_query`` reads only results stored
  under a list inside the agent's own, and ``list_targets`` and the
  near-match targets of a ``no_target`` or ``ambiguous_target`` answer
  name only targets of connectors in the list. Memory, knowledge and the
  broadcast stay shared: the list does not limit them. With the
  ``agent_topology_off_with_connector_list`` setting on (off by default),
  ``query_topology`` is not registered for an agent with a list
  (``outside_connector_list``): the topology links objects of every
  connector. A refusal names no
  connector outside the list.

Unknown keys in the spec are ignored (forward-compat): a future spec field
must not break an older runtime.

Configured versus legacy surface
================================

A definition with a toolset spec (even ``{}``) resolves through this module:
the connector-execution tools, the governed status, discovery and
result-handle tools (``meho_status`` from #4233; ``meho_connector_list``,
``list_targets``, ``preview_operation``, ``result_query`` from #3737), and
the broadcast tools, each subject to the intersection above. A definition
with **no** spec (``toolset is None``) keeps the legacy two-tool fallback in
:mod:`meho_backplane.agent.run` until its definition is migrated to a spec.
Stored definitions always have a spec (the database column defaults to
``{}``), so every hosted run takes the configured path; ``toolset is None``
only happens for definitions built in code. Runbook, approval, and admin
tools are not in the catalog on purpose.

Missing versus disabled tools (#3737)
=====================================

:func:`resolve_agent_toolset` reports the two cases apart so a definition
author can tell them from the ``agent_toolset_resolved`` log line:

* **missing** — the spec names a tool this runtime does not ship (a typo or
  a newer tool). Nothing can be registered for it.
* **disabled** — the tool exists, but this run does not get it: the spec's
  ``meta_tools`` list leaves it out (``not_in_allow_list``), the run's role
  is below the tool's floor (``role_below_floor``), the tenant lacks the
  tool's capability (``capability_missing``), or the spec has a
  ``connectors`` list, the tool cannot keep to it and the
  ``agent_topology_off_with_connector_list`` setting is on
  (``outside_connector_list``).

A disabled tool is still not registered, so the model never sees it.

Opt-in context, write and docs tools (#3759, #5852)
===================================================

The write tools ``add_to_memory`` and ``add_to_knowledge`` and the docs
tools ``list_doc_collections``, ``search_docs`` and ``read_docs`` are opt-in
too (bridged by :mod:`meho_backplane.agent.toolset_discovery`). A docs tool
also needs the tenant's ``meho-docs`` capability, as on MCP; without it the
tool is reported ``capability_missing``.

Four tools return stored tenant text: ``query_topology``, ``search_memory``,
``search_knowledge`` (bridged from MCP by
:func:`~meho_backplane.agent.toolset_discovery.build_retrieval_meta_tools`)
and the hosted-only ``read_context_resource``
(:mod:`meho_backplane.agent.hosted_context`). They are listed in
:data:`OPT_IN_META_TOOL_NAMES` and register only when the spec's
``meta_tools`` list names them. An omitted ``meta_tools`` does not add them,
so existing definitions keep their surface; such a tool is reported
``not_in_allow_list``.

Child runs (``invoke_agent``)
=============================

``invoke_agent`` is not in the catalog: :mod:`meho_backplane.agent.run`
adds it when the runtime can start child runs and the spec's
``meta_tools`` list names it (:func:`toolset_admits_invoke_agent`). An
omitted or empty list does not add it. A child run gets at most what both
specs allow: :func:`narrow_child_toolset` limits the child's spec by the
parent's, and a grandchild is limited by that result in turn.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Any, Literal

import structlog
from pydantic_ai import RunContext, Tool

from meho_backplane.agent.approval_wait import resume_or_surface_awaiting_approval
from meho_backplane.agent.hosted_context import (
    READ_CONTEXT_RESOURCE,
    build_read_context_resource_tool,
)
from meho_backplane.agent.meta_tool import MetaToolSpec, connector_errors_reach_model
from meho_backplane.agent.tool_audit import ToolRefusedRetry
from meho_backplane.agent.toolset_broadcast import build_broadcast_meta_tools
from meho_backplane.agent.toolset_discovery import (
    CONNECTOR_LIST,
    DOCS_META_TOOL_NAMES,
    RETRIEVAL_META_TOOL_NAMES,
    WRITE_META_TOOL_NAMES,
    build_discovery_meta_tools,
    build_docs_meta_tools,
    build_query_topology_meta_tool,
    build_retrieval_meta_tools,
    build_search_knowledge_meta_tool,
    build_write_meta_tools,
    keep_allowed_connectors,
)
from meho_backplane.agent.toolset_operations import (
    INCLUDE_RAW_TOOLS,
    build_operation_meta_tools,
    check_arguments,
    with_include_raw_input,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.mcp.registry import capability_satisfied, role_at_least
from meho_backplane.mcp.tools._preview_typed_writes_text import k8s_apply_dry_run_description
from meho_backplane.mcp.tools.connector_admin import reduce_connector_list
from meho_backplane.operation_picks.recorder import recorded_meta_tool
from meho_backplane.operations._target_connector_limit import connector_limit
from meho_backplane.operations.deny_reasons import (
    CONNECTOR_NOT_ALLOWED,
    INSUFFICIENT_ROLE,
    ROLE_INSUFFICIENT,
)
from meho_backplane.operations.meta_tools import (
    call_operation,
    list_operation_groups,
    search_operations,
)
from meho_backplane.operations.role_floors import reader_change_refusal
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import caller_view

__all__ = [
    "INVOKE_AGENT",
    "META_TOOL_NAMES",
    "OPT_IN_META_TOOL_NAMES",
    "RUNBOOK_EXECUTION_META_TOOL_NAMES",
    "DisabledReason",
    "MetaToolSpec",
    "ToolsetResolution",
    "capability_versions",
    "narrow_child_toolset",
    "resolve_agent_tools",
    "resolve_agent_toolset",
    "toolset_admits_invoke_agent",
    "toolset_admits_runbook_execution",
]

_log = structlog.get_logger(__name__)


#: Argument key on the ``call_operation`` meta-tool that names the connector
#: the dispatch targets. Lifted to a constant so the connector allow-list
#: check and the schema stay in lock-step.
_CONNECTOR_ID_ARG = "connector_id"

#: Meta-tools that name a connector in ``connector_id``: to run or preview an
#: operation on it, or to list or search its operations. The spec's
#: ``connectors`` allow-list is checked for these before the handler runs, so
#: the agent cannot look at a connector it may not call.
_CONNECTOR_SCOPED_TOOLS: frozenset[str] = frozenset(
    {"call_operation", "preview_operation", "list_operation_groups", "search_operations"}
)

#: Meta-tools an agent with a ``connectors`` list does not get when the
#: ``agent_topology_off_with_connector_list`` setting is on: their answers
#: cannot be kept to the connectors of the list.
_NOT_WITH_CONNECTOR_LIST: frozenset[str] = frozenset({"query_topology"})


def _outside_connector_list(tool_name: str, allowed_connectors: frozenset[str] | None) -> bool:
    """Return whether a run with *allowed_connectors* does not get *tool_name*."""
    return (
        allowed_connectors is not None
        and tool_name in _NOT_WITH_CONNECTOR_LIST
        and get_settings().agent_topology_off_with_connector_list
    )


def _with_argument_check(*specs: MetaToolSpec) -> tuple[MetaToolSpec, ...]:
    """Return *specs* with each handler behind a check of its own schema.

    ``pydantic_ai.Tool.from_schema`` does not check the arguments against the
    schema, so :func:`check_arguments` does it before the handler runs. A
    bad argument, or a field the schema does not name, goes back to the model
    as a retry (#4754).
    """
    return tuple(
        MetaToolSpec(
            name=spec.name,
            handler=check_arguments(spec.name, spec.parameter_schema, spec.handler),
            description=spec.description,
            parameter_schema=spec.parameter_schema,
            required_role=spec.required_role,
            required_capability=spec.required_capability,
        )
        for spec in specs
    )


#: The connector-execution meta-tools. These three form the agent's working
#: surface over the G0.6 substrate (CLAUDE.md "the load-bearing pattern":
#: pick connector → list operation groups → search operations → call). These
#: are the older hand-written copies. They differ from the MCP tools in
#: :mod:`meho_backplane.mcp.tools.operations` (no exact-op mode, no
#: ``preview_hash``). With the ``agent_operation_tools_from_mcp`` setting on,
#: :func:`_active_catalog` uses the tools of
#: :func:`~meho_backplane.agent.toolset_operations.build_operation_meta_tools`
#: in their place (#4754). The full :data:`_META_TOOL_CATALOG` appends the discovery,
#: broadcast and context tools.
#:
#: Each handler first checks the arguments against the tool's own
#: ``parameter_schema`` (:func:`_with_argument_check`), the same check the
#: tools built from the MCP tools run. Each schema has
#: ``additionalProperties: false``, so a field it does not name goes back to
#: the model as a retry and never reaches the handler.
async def _list_groups_without_operations(
    operator: Operator, arguments: dict[str, Any]
) -> dict[str, Any]:
    """Run :func:`list_operation_groups` without the operation lines (#4713).

    The hand-written copy has no ``cursor`` input. The operation lines can
    end an answer early to keep it small, and this copy could not ask for
    the rest, so it keeps the listing as it was.
    """
    return await list_operation_groups(operator, arguments, list_operations=False)


_HAND_WRITTEN_OPERATION_TOOLS: tuple[MetaToolSpec, ...] = (
    MetaToolSpec(
        name="list_operation_groups",
        handler=_list_groups_without_operations,
        description=(
            "List a connector's enabled operation groups so you can scope a "
            "later operation search. Call this FIRST when you don't yet know "
            "which operation to invoke: it narrows hundreds of operations to "
            "a handful of relevant groups, each with a `when_to_use` blurb. "
            "Argument: `connector_id` in `<impl_id>-<version>` form (e.g. "
            '"k8s-1.x", "vault-1.x") — not the bare product name.'
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "connector_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": (
                        "Connector identifier in `<impl_id>-<version>` form "
                        '(e.g. "k8s-1.x", "vault-1.x").'
                    ),
                },
            },
            "required": ["connector_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
    ),
    MetaToolSpec(
        name="search_operations",
        handler=search_operations,
        description=(
            "Hybrid lexical + semantic search over a connector's enabled "
            "operations. Use this AFTER `list_operation_groups` has narrowed "
            "the surface to one group, or directly when the query is specific "
            "enough. Returns ranked operations; inspect each hit's "
            "`safety_level` and `requires_approval` before calling it. "
            "Check `outcome` first: call a hit only when it is `matched`. "
            "For any other outcome, including `ambiguous`, do not call; "
            "follow `advisory` and `narrowing` and narrow the search first. "
            "Arguments: `connector_id` (required), `query` (required, "
            "free-form), `group` (optional group_key), `limit` (default 10, "
            "max 50)."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "connector_id": {"type": "string", "minLength": 1},
                "query": {"type": "string", "minLength": 1},
                "group": {"type": ["string", "null"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
            },
            "required": ["connector_id", "query"],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
    ),
    MetaToolSpec(
        name="call_operation",
        handler=call_operation,
        description=(
            "Invoke an operation through MEHO's governed dispatch path. Use "
            "ONLY after `search_operations` returned an `op_id` you've "
            "confirmed is appropriate (check `safety_level` and "
            "`requires_approval`). The dispatcher validates `params` against "
            "the operation's parameter schema and returns either the result "
            '(`status="ok"`) or a structured error in the same envelope. '
            "Arguments: `connector_id` (required), `op_id` (required), "
            '`target` (optional `{"name": "<slug>"}` for ops acting on a '
            "managed target), `params` (operation-specific)."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "connector_id": {"type": "string", "minLength": 1},
                "op_id": {"type": "string", "minLength": 1},
                "target": {
                    "type": ["object", "null"],
                    "properties": {
                        "name": {"type": "string", "minLength": 1},
                        "fqdn": {"type": "string", "minLength": 1},
                    },
                },
                "params": {"type": "object"},
            },
            "required": ["connector_id", "op_id"],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
    ),
)
_OPERATIONS_META_TOOLS: tuple[MetaToolSpec, ...] = _with_argument_check(
    *_HAND_WRITTEN_OPERATION_TOOLS
)

#: The hand-written discovery tools with the ``include_raw`` input, by name.
#: They take the place of the plain copies while ``SEARCH_TYPED_FIRST`` is on
#: (#4712), because the shared handlers then hide raw operations.
_OPERATIONS_META_TOOLS_WITH_RAW: dict[str, MetaToolSpec] = {
    spec.name: spec
    for spec in _with_argument_check(
        *(
            with_include_raw_input(spec)
            for spec in _HAND_WRITTEN_OPERATION_TOOLS
            if spec.name in INCLUDE_RAW_TOOLS
        )
    )
}


#: The full agent meta-tool catalog: the connector-execution tools, the
#: governed discovery and result-handle tools (#3737,
#: :mod:`meho_backplane.agent.toolset_discovery`), the broadcast
#: coordination tools (#2548, :mod:`meho_backplane.agent.toolset_broadcast`),
#: and the opt-in context tools (#3759).
#: Catalog order is the order tools are advertised to the model.
_META_TOOL_CATALOG: tuple[MetaToolSpec, ...] = (
    *_OPERATIONS_META_TOOLS,
    *build_discovery_meta_tools(),
    *build_broadcast_meta_tools(),
    *build_retrieval_meta_tools(),
    build_read_context_resource_tool(),
    *build_write_meta_tools(),
    *build_docs_meta_tools(),
)


#: The hosted tool whose text follows ``K8S_APPLY_PREVIEW_DRY_RUN``.
_PREVIEW_OPERATION = "preview_operation"


def _active_catalog() -> tuple[MetaToolSpec, ...]:
    """Return the catalog for a run, with the operation tools the setting picks.

    With ``K8S_APPLY_PREVIEW_DRY_RUN`` on, ``preview_operation`` gets the
    text that names the dry run of ``k8s.apply``
    (:func:`_preview_with_k8s_apply_dry_run`). With ``TOPOLOGY_ESTATE_GRAPH``
    on, ``query_topology`` is built again with the facets the switch adds.
    With ``KB_WIKI_INTERLEAVE`` or ``KB_SEARCH_WORD_HINT`` on,
    ``search_knowledge`` is built again with the texts these switches set.

    With these switches, ``AGENT_OPERATION_TOOLS_FROM_MCP`` and
    ``SEARCH_TYPED_FIRST`` all off: :data:`_META_TOOL_CATALOG` as it is.
    With ``AGENT_OPERATION_TOOLS_FROM_MCP`` on: the same catalog, with the
    three operation tools built from the MCP tools in the place of the
    hand-written copies. Tool names and order do not change.

    The ``include_raw`` input of the two discovery tools follows the
    ``SEARCH_TYPED_FIRST`` switch in both forms (#4712). So the MCP-based
    tools are built here, for each run, and with the setting off the
    hand-written copies with the input take the place of the plain ones.
    """
    settings = get_settings()
    swap: dict[str, MetaToolSpec]
    if settings.agent_operation_tools_from_mcp:
        swap = {spec.name: spec for spec in build_operation_meta_tools()}
    elif settings.search_typed_first:
        swap = dict(_OPERATIONS_META_TOOLS_WITH_RAW)
    else:
        swap = {}
    if settings.k8s_apply_preview_dry_run:
        swap[_PREVIEW_OPERATION] = _preview_with_k8s_apply_dry_run()
    if settings.topology_estate_graph:
        query_topology = build_query_topology_meta_tool()
        swap[query_topology.name] = query_topology
    if settings.kb_wiki_interleave or settings.kb_search_word_hint:
        search_knowledge = build_search_knowledge_meta_tool()
        swap[search_knowledge.name] = search_knowledge
    if not swap:
        return _META_TOOL_CATALOG
    return tuple(swap.get(m.name, m) for m in _META_TOOL_CATALOG)


def _preview_with_k8s_apply_dry_run() -> MetaToolSpec:
    """The hosted ``preview_operation`` whose text names the dry run of ``k8s.apply``.

    Only while ``K8S_APPLY_PREVIEW_DRY_RUN`` is on: the preview then sends a
    dry run to the cluster, and the registered text says it sends nothing.
    """
    spec = next(m for m in _META_TOOL_CATALOG if m.name == _PREVIEW_OPERATION)
    return MetaToolSpec(
        name=spec.name,
        handler=spec.handler,
        description=k8s_apply_dry_run_description(spec.description),
        parameter_schema=spec.parameter_schema,
        required_role=spec.required_role,
        required_capability=spec.required_capability,
    )


#: Catalog tools a spec must name in ``meta_tools`` to get (#3759, #5852).
#: They return stored tenant text or vendor docs, or write Memory and
#: knowledge entries, so an omitted allow-list does not add them.
OPT_IN_META_TOOL_NAMES: frozenset[str] = frozenset(
    {
        *RETRIEVAL_META_TOOL_NAMES,
        READ_CONTEXT_RESOURCE,
        *WRITE_META_TOOL_NAMES,
        *DOCS_META_TOOL_NAMES,
    },
)

#: The set of meta-tool names the agent surface knows about. Public so a
#: toolset spec validator (or a test) can check an allow-list against the
#: real catalog without importing the catalog tuple itself.
META_TOOL_NAMES: frozenset[str] = frozenset(spec.name for spec in _META_TOOL_CATALOG)

#: Meta-tools that can *execute a runbook*. Empty on purpose (#2077):
#: runbook execution (``meho_runbook_start`` / ``meho_runbook_next`` /
#: ``meho_runbook_abort``) is an **operator** MCP surface, not part of the
#: agent meta-tool catalog — runbook steps are confirm-gated by design
#: ("Only the human operator can answer — do not auto-confirm on the
#: human's behalf"), so an autonomous loop cannot legitimately complete
#: one. The run-start guard
#: (:func:`~meho_backplane.agent.invocation.AgentInvoker` via
#: :func:`toolset_admits_runbook_execution`) fails a run whose prompt
#: instructs runbook execution instead of letting the model confabulate a
#: success. If an agent-executable runbook tool is ever added to
#: :data:`_META_TOOL_CATALOG`, list its name here so the guard admits
#: definitions that carry it.
RUNBOOK_EXECUTION_META_TOOL_NAMES: frozenset[str] = frozenset()


def toolset_admits_runbook_execution(toolset: dict[str, Any] | None) -> bool:
    """Return ``True`` when *toolset* could register a runbook-execution tool.

    The explicit agent↔runbook capability check (#2077): the current agent
    meta-tool catalog contains **no** runbook-execution tool
    (:data:`RUNBOOK_EXECUTION_META_TOOL_NAMES` is empty), so today this
    returns ``False`` for every spec — a prompt that instructs the agent to
    execute a runbook can never be satisfied and the run-start guard fails
    the run closed instead of letting the model hallucinate an answer.

    Kept capability-shaped (catalog ∩ allow-list) rather than hard-coded
    ``False`` so a future agent-executable runbook tool only has to be
    named in :data:`RUNBOOK_EXECUTION_META_TOOL_NAMES` for the guard to
    admit definitions that request it. Role floors are deliberately not
    consulted: they can only *shrink* the registered set, and an empty
    capability catalog is already the fail-closed answer.

    A mis-shaped spec (``meta_tools`` present but not a list of strings)
    answers ``False`` — the same fail-closed posture; the authoritative
    :class:`ValueError` for the authoring bug is raised by
    :func:`resolve_agent_tools` when the run builds its agent.
    """
    if not RUNBOOK_EXECUTION_META_TOOL_NAMES:
        return False
    spec = toolset or {}
    try:
        requested = _extract_str_list(spec, "meta_tools")
    except ValueError:
        return False
    if requested is None:
        # Omitted allow-list means "all meta-tools the role admits" — the
        # catalog's runbook-execution tool is on the surface.
        return True
    return bool(frozenset(requested) & RUNBOOK_EXECUTION_META_TOOL_NAMES)


#: The name of the child-run tool. It is not in the catalog: the run adds it
#: only when the spec's ``meta_tools`` list names it.
INVOKE_AGENT = "invoke_agent"


def toolset_admits_invoke_agent(toolset: dict[str, Any] | None) -> bool:
    """Return ``True`` when *toolset*'s ``meta_tools`` list names ``invoke_agent``.

    ``invoke_agent`` is opt-in like the tools in
    :data:`OPT_IN_META_TOOL_NAMES`: no spec, an omitted list, or a list
    without the name gives no child-run tool. A mis-shaped spec answers
    ``False``; :func:`resolve_agent_tools` raises for it when the run builds
    its agent.
    """
    if toolset is None:
        return False
    try:
        requested = _extract_str_list(toolset, "meta_tools")
    except ValueError:
        return False
    return requested is not None and INVOKE_AGENT in requested


def _default_tool_names() -> frozenset[str]:
    """The names an omitted ``meta_tools`` list stands for."""
    return META_TOOL_NAMES - OPT_IN_META_TOOL_NAMES


def _narrow_list(parent: list[str] | None, child: list[str] | None) -> list[str] | None:
    """Return the connector ids both lists allow; ``None`` means no limit."""
    if parent is None:
        return child
    if child is None:
        return list(parent)
    return [item for item in child if item in parent]


def narrow_child_toolset(
    parent: dict[str, Any] | None,
    child: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return *child*'s toolset spec limited to what *parent*'s spec allows.

    A child run gets at most what both specs allow:

    * ``meta_tools`` -- the tools on both lists. An omitted list stands for
      the default set (every catalog tool except the opt-in ones), and
      ``invoke_agent`` stays only when both lists name it.
    * ``connectors`` -- the connector ids on both lists. An omitted list
      means no limit, so the other list counts.

    Other keys of *child* stay as they are. The result is a spec, so the
    child always resolves through :func:`resolve_agent_toolset`.

    Raises:
        ValueError: when a ``meta_tools`` or ``connectors`` field is present
            but not a list of strings.
    """
    parent_spec = parent or {}
    child_spec = dict(child or {})
    parent_tools = _extract_str_list(parent_spec, "meta_tools")
    child_tools = _extract_str_list(child_spec, "meta_tools")
    if parent_tools is not None or child_tools is not None:
        allowed = frozenset(parent_tools) if parent_tools is not None else _default_tool_names()
        wanted = child_tools if child_tools is not None else sorted(_default_tool_names())
        child_spec["meta_tools"] = [name for name in wanted if name in allowed]
    child_spec["connectors"] = _narrow_list(
        _extract_str_list(parent_spec, "connectors"),
        _extract_str_list(child_spec, "connectors"),
    )
    return child_spec


def _extract_str_list(spec: dict[str, Any], key: str) -> list[str] | None:
    """Return *spec[key]* as a list of strings, or ``None`` if absent.

    A missing key (or an explicit ``null``) returns ``None`` — the "no
    restriction" sentinel both ``meta_tools`` and ``connectors`` use. A
    present-but-non-list value, or a list with a non-string element, raises
    :class:`ValueError`: a mis-shaped spec is a definition-authoring bug that
    should fail loud at resolution time, not silently widen or narrow the
    agent's surface.
    """
    if key not in spec or spec[key] is None:
        return None
    value = spec[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(
            f"toolset spec field {key!r} must be a list of strings when present; "
            f"got {type(value).__name__}"
        )
    return value


def _refuse_disallowed_connector(
    tool_name: str,
    connector_id: Any,
    allowed_connectors: frozenset[str],
    operator: Operator,
) -> None:
    """Raise :class:`ToolRefusedRetry` when *connector_id* is not allowed.

    Mirrors the dispatcher's ``denied`` envelope shape but raises it as a
    ModelRetry, so the model receives a tool-level retry prompt it can
    reason about (pick an allowed connector) rather than a tool-execution
    crash.
    """
    if connector_id in allowed_connectors:
        return
    _log.info(
        "agent_tool_connector_denied",
        meta_tool=tool_name,
        connector_id=connector_id,
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
    )
    raise ToolRefusedRetry(
        f"The connector_id is not in this agent's allowed connectors "
        f"{sorted(allowed_connectors)!r}. Pick an allowed connector or stop.",
        reason_code=CONNECTOR_NOT_ALLOWED,
        reason=f"{tool_name}: the connector is not in this agent's allowed connectors",
    )


def _refuse_role_below_floor(meta: MetaToolSpec, operator: Operator) -> None:
    """Raise :class:`ToolRefusedRetry` when *operator*'s role is below *meta*'s floor.

    A Reader at a write tool (``add_to_memory``, ``add_to_knowledge``) gets
    the code ``insufficient_role`` and the Reader sentence.
    """
    if role_at_least(operator.tenant_role, meta.required_role):
        return
    _log.warning(
        "agent_tool_role_denied",
        meta_tool=meta.name,
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
    )
    sentence = reader_change_refusal(
        operator.tenant_role, is_change=meta.name in WRITE_META_TOOL_NAMES
    )
    if sentence is not None:
        raise ToolRefusedRetry(
            f"{INSUFFICIENT_ROLE}: {sentence} Do not retry it.",
            reason_code=INSUFFICIENT_ROLE,
            reason=f"{INSUFFICIENT_ROLE}: {sentence}",
        )
    raise ToolRefusedRetry(
        f"forbidden: {meta.name!r} requires a higher role. Do not retry it.",
        reason_code=ROLE_INSUFFICIENT,
        reason=(
            f"{meta.name} needs the {meta.required_role.value} role; "
            f"the role in this run is {operator.tenant_role.value}"
        ),
    )


async def _finish_connector_list(
    operator: Operator,
    result: dict[str, Any],
    allowed_connectors: frozenset[str] | None,
) -> dict[str, Any]:
    """Apply the allow-list to ``meho_connector_list`` rows, then reduce them.

    The list is reduced like the MCP tool does: a long list comes back as a
    result handle (#4121). The filter runs first, so the handle holds only
    allowed rows.
    """
    if allowed_connectors is not None:
        result = keep_allowed_connectors(result, allowed_connectors)
    return await reduce_connector_list(operator, result)


def _make_meta_tool(
    meta: MetaToolSpec,
    *,
    allowed_connectors: frozenset[str] | None,
) -> Tool[Operator]:
    """Build one :class:`pydantic_ai.Tool` wrapping *meta*'s handler.

    The wrapper adapts the framework's ``RunContext``-first, keyword-only
    tool call onto the ``(operator, arguments) -> dict`` handler shape: the
    operator comes from ``ctx.deps`` (so dispatch-time RBAC + audit + the
    sanitizing reducer all see the run's real principal), and the validated
    keyword arguments are repacked into the ``arguments`` dict the handler
    reads.

    Every call re-checks the tool's role floor against the operator of that
    call (``ctx.deps``). The resolver already left out tools the role does
    not admit; the re-check makes sure a tool call can never run under an
    identity the floor refuses (#3737).

    For ``call_operation``, ``preview_operation``, ``list_operation_groups``
    and ``search_operations`` with a connector allow-list, the wrapper
    checks the ``connector_id`` before the handler runs and raises
    :class:`ModelRetry` — an agent-reasonable structured error, not a
    crash — when the requested connector is outside the spec's
    ``connectors`` list. With a list, every tool binds it
    (:func:`~meho_backplane.operations._target_connector_limit.connector_limit`):
    the dispatcher refuses a target whose connector is outside the list
    with ``connector_not_allowed``, every stored result keeps the list, and
    ``result_query`` reads only results stored under a list inside it.

    An unknown or not-yet-ingested ``connector_id`` from the handler goes
    back to the model as a failed tool result (#4232), so the model can pick
    another id and the run goes on.

    For ``meho_connector_list`` with a connector allow-list, the wrapper
    keeps only the rows whose ``connector_id`` is in the list (#4233), so
    the agent is not shown connectors it cannot call.

    For ``call_operation`` specifically the wrapper also threads the G11.1-T9
    (#1117) approval-resume substrate: when the dispatch returns
    ``status="awaiting_approval"``, the wrapper blocks on
    :func:`~meho_backplane.agent.approval_wait.wait_for_approval_decision`
    (subscribing to the per-tenant broadcast feed for an
    ``approval.{approved,rejected}`` event keyed on the request id) and
    either re-dispatches with ``_approved=True`` (approved) or surfaces the
    decision to the model (rejected / timeout). This implements the
    operator/agent split: the operator's decision flows through the durable
    approval queue + broadcast, the agent's resume flows through the
    re-dispatch substrate here. Every other path (and every other meta-tool)
    flows straight through to the handler.
    """

    handler = meta.handler
    is_call_operation = meta.name == "call_operation"
    is_connector_scoped = meta.name in _CONNECTOR_SCOPED_TOOLS
    is_connector_list = meta.name == CONNECTOR_LIST

    async def _tool(ctx: RunContext[Operator], **arguments: Any) -> dict[str, Any]:
        _refuse_role_below_floor(meta, ctx.deps)
        if is_connector_scoped and allowed_connectors is not None:
            _refuse_disallowed_connector(
                meta.name, arguments.get(_CONNECTOR_ID_ARG), allowed_connectors, ctx.deps
            )
        call_arguments = dict(arguments)
        # The dispatcher checks the connector the target picks against the
        # same list, for the call, its preview and the steps it runs. A
        # stored result keeps the list, and a read of one checks it.
        bind = is_connector_scoped or allowed_connectors is not None
        # The tool reads targets with the agent's view: its connector list.
        with connector_limit(allowed_connectors) if bind else nullcontext(), caller_view(ctx.deps):
            with connector_errors_reach_model():
                # A search or call writes its record; other tools do not.
                result = await recorded_meta_tool(
                    meta.name,
                    ctx.deps,
                    call_arguments,
                    run=lambda: handler(ctx.deps, call_arguments),
                )
            if is_connector_list:
                result = await _finish_connector_list(ctx.deps, result, allowed_connectors)
            if is_call_operation and result.get("status") == "awaiting_approval":
                settings = get_settings()
                return await resume_or_surface_awaiting_approval(
                    operator=ctx.deps,
                    call_arguments=call_arguments,
                    awaiting_envelope=result,
                    timeout_seconds=settings.agent_approval_wait_timeout_seconds,
                )
            return result

    return Tool.from_schema(
        _tool,
        name=meta.name,
        description=meta.description,
        json_schema=meta.parameter_schema,
        takes_ctx=True,
    )


#: Why a catalog tool was not registered for a run.
DisabledReason = Literal[
    "not_in_allow_list", "role_below_floor", "capability_missing", "outside_connector_list"
]


@dataclass(frozen=True)
class ToolsetResolution:
    """The outcome of resolving one toolset spec for one operator.

    * ``tools`` — the :class:`pydantic_ai.Tool` objects to register, in
      catalog order.
    * ``missing`` — names the spec asked for that this runtime does not ship.
    * ``disabled`` — catalog tools that exist but were not registered, with
      the reason: left out of the spec's ``meta_tools`` list, the role is
      below the tool's floor, or the tenant lacks the tool's capability.
    """

    tools: list[Tool[Operator]]
    missing: tuple[str, ...] = ()
    disabled: dict[str, DisabledReason] = field(default_factory=dict)


def resolve_agent_toolset(
    toolset: dict[str, Any] | None,
    operator: Operator,
) -> ToolsetResolution:
    """Resolve the toolset spec ∩ identity permissions, with the reasons.

    The registered set is the intersection of:

    * the spec's ``meta_tools`` allow-list (or, when omitted, every
      meta-tool except the opt-in ones in :data:`OPT_IN_META_TOOL_NAMES`),
      and
    * the meta-tools the *operator*'s role admits (via
      :func:`~meho_backplane.mcp.registry.role_at_least`).

    A meta-tool failing either side is absent from ``tools`` (the
    least-privilege default) and listed in ``disabled`` with the side it
    failed. A name in the spec that the catalog does not know is listed in
    ``missing`` and logged as a warning (forward-compat: an allow-list may
    name a tool a newer runtime ships; an older runtime simply can't
    register it).

    The spec's ``connectors`` allow-list (when present) is threaded into the
    ``call_operation``, ``preview_operation``, ``list_operation_groups`` and
    ``search_operations`` tools so a request to a connector outside the list
    is rejected with a structured, agent-reasonable error before it reaches
    the handler.

    Args:
        toolset: the definition's toolset spec (``AgentDefinition.toolset``),
            or ``None`` for the whole catalog. See the module docstring for
            the shape. (The legacy two-tool fallback for a definition with no
            toolset lives in :mod:`meho_backplane.agent.run`, not here.)
        operator: the run's principal; its ``tenant_role`` is the identity
            permission the meta-tool floors are intersected against.

    Raises:
        ValueError: when ``meta_tools`` or ``connectors`` is present but not
            a list of strings.
    """
    spec = toolset or {}
    requested_names = _extract_str_list(spec, "meta_tools")
    connectors = _extract_str_list(spec, "connectors")
    allowed_connectors = frozenset(connectors) if connectors is not None else None

    # An unknown name in the spec is forward-compat noise, not an error;
    # log it once so a definition author sees the typo / version gap.
    missing: tuple[str, ...] = ()
    if requested_names is not None:
        missing = tuple(
            name for name in requested_names if name not in META_TOOL_NAMES and name != INVOKE_AGENT
        )
        for name in missing:
            _log.warning(
                "agent_toolset_unknown_meta_tool",
                meta_tool=name,
                known=sorted(META_TOOL_NAMES),
            )

    tools: list[Tool[Operator]] = []
    disabled: dict[str, DisabledReason] = {}
    for meta in _active_catalog():
        # Side 1 — toolset spec: omitted allow-list means "all"; a present
        # list must contain the name.
        # Opt-in tools additionally need an explicit allow-list entry.
        if requested_names is None:
            if meta.name in OPT_IN_META_TOOL_NAMES:
                disabled[meta.name] = "not_in_allow_list"
                continue
        elif meta.name not in requested_names:
            disabled[meta.name] = "not_in_allow_list"
            continue
        # Side 2 — identity permissions: the role must meet the tool's floor.
        # A tool the identity can't call is simply not registered.
        if not role_at_least(operator.tenant_role, meta.required_role):
            disabled[meta.name] = "role_below_floor"
            continue
        if not capability_satisfied(operator, meta.required_capability):
            disabled[meta.name] = "capability_missing"
            continue
        if _outside_connector_list(meta.name, allowed_connectors):
            disabled[meta.name] = "outside_connector_list"
            continue
        tools.append(_make_meta_tool(meta, allowed_connectors=allowed_connectors))

    connector_allow_list = sorted(allowed_connectors) if allowed_connectors is not None else None
    _log.info(
        "agent_toolset_resolved",
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
        tenant_role=operator.tenant_role.value,
        registered=[t.name for t in tools],
        missing=list(missing),
        disabled=disabled,
        connector_allow_list=connector_allow_list,
    )
    return ToolsetResolution(tools=tools, missing=missing, disabled=disabled)


def resolve_agent_tools(
    toolset: dict[str, Any] | None,
    operator: Operator,
) -> list[Tool[Operator]]:
    """Return only the tools of :func:`resolve_agent_toolset`.

    The run loop needs just the tools to register; callers that want the
    missing / disabled report call :func:`resolve_agent_toolset`.
    """
    return resolve_agent_toolset(toolset, operator).tools


def capability_versions(tools: Iterable[Tool[Operator]]) -> dict[str, str]:
    """Return ``{tool name: version}`` for *tools* (#3763).

    The version is the first 12 hex characters of a SHA-256 over the
    name, description, and input schema the model is shown. It changes
    when any of them changes, so a delivery receipt can say which shape
    of each tool a run had without copying the text.
    """
    versions: dict[str, str] = {}
    for tool in tools:
        definition = tool.tool_def
        shown = {
            "name": definition.name,
            "description": definition.description,
            "parameters": definition.parameters_json_schema,
        }
        encoded = json.dumps(shown, sort_keys=True, separators=(",", ":")).encode()
        versions[definition.name] = hashlib.sha256(encoded).hexdigest()[:12]
    return versions
