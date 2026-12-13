# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Governed discovery and result-handle meta-tools for hosted agent runs (#3737).

A hosted run that only has ``call_operation`` and the discovery pair cannot
find a connector, name a target, check a request before it runs, or read the
rest of a large result. This module gives configured definitions five more
tools, each one the MCP working-surface tool of the same name:

* ``meho_status`` — whether MEHO itself is healthy (#4233).
* ``meho_connector_list`` — which connectors the tenant can use. When the
  definition has a ``connectors`` allow-list, the toolset keeps only those
  rows (#4233).
* ``list_targets`` — which managed targets the tenant has (a large page comes
  back as a JSONFlux result handle).
* ``preview_operation`` — the request ``call_operation`` would send, without
  sending it.
* ``result_query`` — read rows back from a JSONFlux result handle.

The agent front-end does NOT re-implement them. Like the broadcast bridge
(:mod:`meho_backplane.agent.toolset_broadcast`), it resolves the
``(definition, handler)`` pair the MCP surface registered and reuses the
handler verbatim. So tenant scoping, target authorization (the cross-tenant
``platform_admin`` check in ``list_targets``), the per-principal rate limit on
``preview_operation``, and the result-handle owner check in ``result_query``
are the same code on both surfaces.

The MCP ``tools/call`` path runs gates *before* the handler that the agent
loop does not run on its own. :func:`_governed_handler` repeats them on every
call:

* role and capability, read from the run's operator at call time;
* the registered ``inputSchema`` (JSON Schema 2020-12). Some handlers rely on
  that schema for their bounds (``list_targets`` and ``result_query`` page
  ``limit``), and ``pydantic_ai.Tool.from_schema`` does not validate
  arguments against the advertised schema.

A failed gate, and any ``McpInvalidParamsError`` / ``McpRateLimitedError`` the
handler raises, reaches the model as :class:`~pydantic_ai.ModelRetry` (tool
feedback it can act on) instead of aborting the run.

``meho_status`` (#4233) builds the same health payload as the MCP tool and
``GET /api/v1/health``, then drops the fields that only describe an MCP
session (protocol version, session id capture, OAuth scopes, and the list of
MCP tools). A hosted run has none of these, and the MCP tool list would tell
the model it has tools it does not have. Its hosted role floor is
``OPERATOR``, the same as ``GET /api/v1/health``, because the check reads a
credential through Vault.

Retrieval tools (#3759)
=======================

:func:`build_retrieval_meta_tools` bridges three more working-surface tools
the same way: ``query_topology``, ``search_memory``, and ``search_knowledge``.
They return stored text from the tenant (Memory and knowledge base entries,
topology names), so the toolset resolver registers them only when a
definition names them in its ``meta_tools`` list. The two search tools' MCP
descriptions say to read a hit's ``locator`` or ``uri`` with
``resources/read``; a hosted run has no ``resources/read``, so their hosted
description adds one sentence that points at ``read_context_resource``.

Write and docs tools (#5852)
============================

Two more groups come from the MCP working surface through the same bridge.
Both are opt-in, like the retrieval tools:

* :func:`build_write_meta_tools` — ``add_to_memory`` and ``add_to_knowledge``.
  The MCP handler runs with the run's operator, so Memory RBAC (only a
  ``tenant_admin`` writes ``tenant`` scope) and the knowledge owner check
  (an ``operator`` changes only its own entries) are the same code as on MCP.
  A direct run narrows a ``tenant_admin`` caller to ``operator``, so these
  writes get the agent's limits.
* :func:`build_docs_meta_tools` — ``list_doc_collections``, ``search_docs``
  and ``read_docs``. They keep the MCP ``meho-docs`` capability: a tenant
  without the docs add-on does not get them. A docs backend that is down or a
  collection that is not ready goes back to the model as a failed tool
  result; it does not end the run.

``ask_docs`` is not bridged: it makes its own model call outside the run.
``docs/codebase/agent-runtime.md`` lists every working-surface tool a hosted
run does not get, with the reason.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import jsonschema
from pydantic_ai import ModelRetry, ToolFailed

from meho_backplane.agent.meta_tool import MetaToolSpec, _MetaToolHandler
from meho_backplane.auth.corpus import CorpusUnavailable
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.docs_search import CollectionNotReadyError
from meho_backplane.input_refusal import refusal_text
from meho_backplane.mcp.registry import (
    ToolDefinition,
    ToolSurface,
    capability_satisfied,
    get_tool,
    role_at_least,
    tool_role_refusal,
)
from meho_backplane.mcp.server import McpInvalidParamsError, McpRateLimitedError

# Imported for their registration side effect: each module runs the
# ``register_mcp_tool`` call for one of the bridged tools, so :func:`get_tool`
# can resolve its (definition, handler) pair below. ``connector_admin`` also
# gives the not-yet-reduced connector rows (#4121).
from meho_backplane.mcp.tools import doc_collections as _doc_collection_tools  # noqa: F401
from meho_backplane.mcp.tools import docs as _docs_tools  # noqa: F401
from meho_backplane.mcp.tools import knowledge as _knowledge_tools  # noqa: F401
from meho_backplane.mcp.tools import memory as _memory_tools  # noqa: F401
from meho_backplane.mcp.tools import operations as _operations_tools  # noqa: F401
from meho_backplane.mcp.tools import result_query as _result_query_tools  # noqa: F401
from meho_backplane.mcp.tools import topology as _topology_tools  # noqa: F401
from meho_backplane.mcp.tools._kb_wiki_order_text import with_wiki_order_text
from meho_backplane.mcp.tools._kb_word_hint import with_word_hint
from meho_backplane.mcp.tools.connector_admin import keep_connector_rows, list_connector_rows
from meho_backplane.mcp.tools.topology import estate_graph_for_settings

__all__ = [
    "CONNECTOR_LIST",
    "DISCOVERY_META_TOOL_NAMES",
    "DOCS_META_TOOL_NAMES",
    "RETRIEVAL_META_TOOL_NAMES",
    "WRITE_META_TOOL_NAMES",
    "build_discovery_meta_tools",
    "build_docs_meta_tools",
    "build_query_topology_meta_tool",
    "build_retrieval_meta_tools",
    "build_search_knowledge_meta_tool",
    "build_write_meta_tools",
    "keep_allowed_connectors",
]


_MEHO_STATUS = "meho_status"
CONNECTOR_LIST = "meho_connector_list"
_LIST_TARGETS = "list_targets"
_PREVIEW_OPERATION = "preview_operation"
_RESULT_QUERY = "result_query"

#: The bridged tools, in the order they are advertised to the model. The
#: agent name is the MCP name, so an allow-list reads the same on both
#: surfaces.
DISCOVERY_META_TOOL_NAMES: tuple[str, ...] = (
    _MEHO_STATUS,
    CONNECTOR_LIST,
    _LIST_TARGETS,
    _PREVIEW_OPERATION,
    _RESULT_QUERY,
)

_QUERY_TOPOLOGY = "query_topology"
_SEARCH_MEMORY = "search_memory"
_SEARCH_KNOWLEDGE = "search_knowledge"

#: The bridged retrieval tools (#3759), in advertised order. Opt-in: see
#: :data:`~meho_backplane.agent.toolset.OPT_IN_META_TOOL_NAMES`.
RETRIEVAL_META_TOOL_NAMES: tuple[str, ...] = (
    _QUERY_TOPOLOGY,
    _SEARCH_MEMORY,
    _SEARCH_KNOWLEDGE,
)

#: The bridged write tools (#5852), in advertised order. Opt-in.
WRITE_META_TOOL_NAMES: tuple[str, ...] = ("add_to_memory", "add_to_knowledge")

_SEARCH_DOCS = "search_docs"

#: The bridged docs tools (#5852), in advertised order. Opt-in, and only for
#: a tenant with the ``meho-docs`` capability.
DOCS_META_TOOL_NAMES: tuple[str, ...] = ("list_doc_collections", _SEARCH_DOCS, "read_docs")

#: Added to the MCP ``add_to_knowledge`` description: the MCP text says to
#: read an entry through ``resources/read``.
_HOSTED_KB_READ_NOTE = (
    " In this hosted run, read an existing entry with `read_context_resource` "
    "when you have that tool."
)

#: Added to the MCP ``search_docs`` description: the MCP text says to read a
#: hit through ``resources/read``.
_HOSTED_DOCS_READ_NOTE = (
    " In this hosted run there is no `resources/read`: read more with "
    "`read_docs` and the hit's `read_handle` when you have that tool, "
    "otherwise work from the chunk text."
)

#: What the model sees when the docs backend cannot answer. Fixed text: the
#: error itself may name the backend.
_DOCS_UNAVAILABLE = "The docs backend is not available right now. Go on without docs."

#: Added to the MCP description of a bridged retrieval tool. The MCP text
#: names ``resources/read``, which a hosted run does not have.
_HOSTED_READ_NOTE = (
    " In this hosted run there is no `resources/read`: read a hit's `locator` "
    "or `uri` with `read_context_resource` when you have that tool, otherwise "
    "work from the snippet or passages returned here."
)

#: Hosted description for ``meho_status``. The MCP text talks about OAuth
#: scopes and the MCP tool list, which the hosted result leaves out.
_STATUS_DESCRIPTION = (
    "Check whether MEHO itself is healthy. Returns who you run as (tenant and "
    "role), whether MEHO can reach its credential store (`vault`), whether the "
    "database is migrated (`db`), the sensor runner state, and add-on "
    "pairings. Call this when the task asks about MEHO's own status, or when "
    "calls fail and you need to know if MEHO is the cause. No arguments. "
    "Read-only."
)

#: ``meho_status`` fields that only describe an MCP session. A hosted run is
#: not an MCP session, so the hosted tool leaves them out.
_MCP_SESSION_STATUS_FIELDS: frozenset[str] = frozenset(
    {"mcp_session_id_capture", "mcp_protocol_version", "granted_scopes", "surface_summary"}
)

#: Hosted description for ``meho_connector_list``. The MCP text points at
#: ``meho_connector_review``, an operator tool a hosted run does not have.
_CONNECTOR_LIST_DESCRIPTION = (
    "List the connectors your tenant can use (tenant-ingested plus built-in). "
    "Call this FIRST when you do not yet know which `connector_id` to pass to "
    "`list_operation_groups`, `search_operations`, or `call_operation`. Each "
    "row has the `connector_id`, `product`, `version`, its review `status`, "
    "`dispatchable` (true when you can call its operations), and `scope`. "
    'Pass `product` to list one product only, and `detail: "full"` for '
    "counts such as `enabled_operation_count`. Pass `target` (a target name) "
    "to see only the connectors that fit that target, with a `target_fit` "
    "summary; it does not choose one. A long list comes back as a "
    "`handle`; read its rows with `result_query`. Optional `status` filter: "
    "`enabled`, `staged`, `disabled`, or `all` (default). Read-only."
)


def _mcp_tool(name: str) -> tuple[ToolDefinition, _MetaToolHandler]:
    """Return a registered working-surface MCP tool's ``(definition, handler)``.

    Missing registration, or a tool that moved off the working surface, is a
    configuration bug, so it fails loud instead of silently changing what a
    hosted run can reach.
    """
    entry = get_tool(name)
    if entry is None:  # pragma: no cover - defensive; the imports register all four
        raise RuntimeError(f"discovery bridge requires MCP tool {name!r} to be registered")
    definition, handler = entry
    if definition.surface is not ToolSurface.WORKING:  # pragma: no cover - defensive
        raise RuntimeError(f"discovery bridge only bridges working-surface tools; {name!r} is not")
    return definition, handler


def _governed_handler(definition: ToolDefinition, handler: _MetaToolHandler) -> _MetaToolHandler:
    """Wrap *handler* with the gates MCP ``tools/call`` runs before it.

    Role and capability are read from the operator of *this call*, so a
    model tool call cannot reach the handler under an identity the gate
    would refuse, even if the tool was registered. The arguments are checked
    against the registered ``inputSchema`` with the same validator and format
    checker :func:`~meho_backplane.mcp.handlers.handle_tools_call` uses.
    """
    name = definition.name

    async def _wrapped(operator: Operator, arguments: dict[str, Any]) -> dict[str, Any]:
        if not role_at_least(operator.tenant_role, definition.required_role):
            # A Reader at a write tool gets the code and the Reader sentence.
            refusal = tool_role_refusal(name, definition, operator).removesuffix(".")
            raise ModelRetry(f"{refusal}. Do not retry it.")
        if not capability_satisfied(operator, definition.required_capability):
            raise ModelRetry(
                f"forbidden: {name!r} requires a capability this tenant does not have. "
                "Do not retry it."
            )
        try:
            jsonschema.validate(
                instance=arguments,
                schema=definition.inputSchema,
                cls=jsonschema.Draft202012Validator,
                format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
            )
        except jsonschema.ValidationError as exc:
            raise ModelRetry(f"{name}: invalid arguments: {refusal_text(exc)}") from exc
        try:
            return await handler(operator, arguments)
        except (McpInvalidParamsError, McpRateLimitedError) as exc:
            raise ModelRetry(str(exc)) from exc

    return _wrapped


#: The ``target_fit`` hint when connectors fit the target but this agent
#: may use none of them.
_NO_ALLOWED_CONNECTOR_HINT = (
    "Connectors in MEHO fit the target, but this agent may use none of them. "
    "Ask an operator to add one to the agent's connectors."
)


def keep_allowed_connectors(
    result: dict[str, Any],
    allowed_connectors: frozenset[str],
) -> dict[str, Any]:
    """Return a ``meho_connector_list`` *result* with only the allowed rows.

    The toolset calls this when the spec has a ``connectors`` allow-list, so
    the agent is shown only the connectors it may call (#4233). When a
    ``target_fit`` summary had rows and none of them is allowed, the summary
    says ``no_connector``: no connector this agent may use fits the target.
    A ``product_filter`` block keeps only the products of the allowed rows
    (:func:`~meho_backplane.mcp.tools._connector_product_filter.keep_allowed_product_filter`).
    The filter itself is shared with the MCP tool profiles
    (:func:`~meho_backplane.mcp.tools.connector_admin.keep_connector_rows`).
    """
    return keep_connector_rows(
        result, allowed_connectors, no_connector_hint=_NO_ALLOWED_CONNECTOR_HINT
    )


async def _hosted_status(operator: Operator, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return the ``meho_status`` health payload without the MCP-session fields.

    Same payload builder as the MCP tool and ``GET /api/v1/health``.
    """
    # Imported here: the health module imports the agent package, so a
    # module-level import would be circular.
    from meho_backplane.api.v1.health import build_health_response

    if arguments:
        raise ModelRetry(f"{_MEHO_STATUS} takes no arguments.")
    health = (await build_health_response(operator)).model_dump(mode="json")
    return {k: v for k, v in health.items() if k not in _MCP_SESSION_STATUS_FIELDS}


def _bridge(
    name: str,
    *,
    description: str | None = None,
    handler: _MetaToolHandler | None = None,
    for_settings: Callable[[ToolDefinition], ToolDefinition] | None = None,
) -> MetaToolSpec:
    """Build one :class:`MetaToolSpec` from the registered MCP tool *name*.

    The schema is the MCP **wire** schema (``to_wire()``), deep-copied, for
    the same reason the broadcast bridge uses it (#2644): it strips the
    top-level combinators the Anthropic Messages API rejects. The role floor
    is the MCP tool's own ``required_role``, and the capability its own
    ``required_capability``. *handler* replaces the MCP handler; the MCP
    gates still run in front of it. *for_settings* gives the definition as
    the current settings show it; the tool is built from that definition,
    so call this for each run when the settings can change.
    """
    definition, mcp_handler = _mcp_tool(name)
    if for_settings is not None:
        definition = for_settings(definition)
    return MetaToolSpec(
        name=name,
        handler=_governed_handler(definition, handler or mcp_handler),
        description=description if description is not None else definition.description,
        parameter_schema=copy.deepcopy(definition.to_wire()["inputSchema"]),
        required_role=definition.required_role,
        required_capability=definition.required_capability,
    )


def build_discovery_meta_tools() -> tuple[MetaToolSpec, ...]:
    """Build the five governed status, discovery, and result-handle meta-tools."""
    # Built here, not with _bridge: the MCP module for this tool imports the
    # agent package, so it is not registered yet when this catalog is built.
    # The hosted floor is OPERATOR, like GET /api/v1/health, because the
    # check reads a credential through Vault. The MCP floor is lower.
    status = MetaToolSpec(
        name=_MEHO_STATUS,
        handler=_hosted_status,
        description=_STATUS_DESCRIPTION,
        parameter_schema={"type": "object", "properties": {}, "additionalProperties": False},
        required_role=TenantRole.OPERATOR,
    )
    return (
        status,
        # The rows come back not yet reduced: the toolset first drops the
        # connectors outside the allow-list, then reduces (#4121).
        _bridge(
            CONNECTOR_LIST,
            description=_CONNECTOR_LIST_DESCRIPTION,
            handler=list_connector_rows,
        ),
        _bridge(_LIST_TARGETS),
        _bridge(_PREVIEW_OPERATION),
        _bridge(_RESULT_QUERY),
    )


def build_retrieval_meta_tools() -> tuple[MetaToolSpec, ...]:
    """Build the three governed retrieval meta-tools (#3759).

    Same bridge as :func:`build_discovery_meta_tools`, so the MCP handler,
    tenant scoping, Memory RBAC, the untrusted-text envelope on stored text,
    and the response size limits are the same code as on MCP.
    """
    search_tools = tuple(
        _bridge(name, description=_mcp_tool(name)[0].description + _HOSTED_READ_NOTE)
        for name in (_SEARCH_MEMORY, _SEARCH_KNOWLEDGE)
    )
    return (_bridge(_QUERY_TOPOLOGY), *search_tools)


def build_query_topology_meta_tool() -> MetaToolSpec:
    """The hosted ``query_topology`` as the current settings show it.

    With ``TOPOLOGY_ESTATE_GRAPH`` on, its text and input name the
    ``search``, ``inspect`` and ``impact`` facets, and the argument check
    accepts them. :func:`build_retrieval_meta_tools` builds the registered
    tool; the agent toolset builds this one for each run while the switch
    is on.
    """
    return _bridge(_QUERY_TOPOLOGY, for_settings=estate_graph_for_settings)


def _full_text(definition: ToolDefinition, _operator: Any) -> ToolDefinition:
    """The registered full text: a hosted run gets no short tool text."""
    return definition


def _search_knowledge_for_settings(definition: ToolDefinition) -> ToolDefinition:
    """``search_knowledge`` with the texts of the knowledge search switches, as on MCP.

    The same steps as the MCP tool for ``KB_WIKI_INTERLEAVE`` (the order of
    the hits) and ``KB_SEARCH_WORD_HINT`` (the ``query`` hint), at full
    length, then :data:`_HOSTED_READ_NOTE`.
    """
    shown = with_wiki_order_text(with_word_hint(_full_text))(definition, None)
    return shown.model_copy(update={"description": shown.description + _HOSTED_READ_NOTE})


def build_search_knowledge_meta_tool() -> MetaToolSpec:
    """The hosted ``search_knowledge`` as the current settings show it.

    :func:`build_retrieval_meta_tools` builds the registered tool; the agent
    toolset builds this one for each run while ``KB_WIKI_INTERLEAVE`` or
    ``KB_SEARCH_WORD_HINT`` is on, so the text names the order and the
    ``word_match`` hint of the answer.
    """
    return _bridge(_SEARCH_KNOWLEDGE, for_settings=_search_knowledge_for_settings)


def build_write_meta_tools() -> tuple[MetaToolSpec, ...]:
    """Build the two governed write meta-tools (#5852).

    The MCP handler, input schema and role floor, unchanged, so Memory RBAC
    and the knowledge owner check run as on MCP.
    """
    memory, knowledge = WRITE_META_TOOL_NAMES
    return (
        _bridge(memory),
        _bridge(knowledge, description=_mcp_tool(knowledge)[0].description + _HOSTED_KB_READ_NOTE),
    )


def _docs_errors_reach_model(handler: _MetaToolHandler) -> _MetaToolHandler:
    """Turn a docs backend outage into a failed tool result.

    On MCP these errors are a retryable internal error. In a hosted run any
    other exception ends the run, so the model gets a failed tool result and
    can go on without docs. A ``ToolFailed`` does not use the retry budget.
    """

    async def _wrapped(operator: Operator, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            return await handler(operator, arguments)
        except CorpusUnavailable as exc:
            raise ToolFailed(_DOCS_UNAVAILABLE) from exc
        except CollectionNotReadyError as exc:
            raise ToolFailed(f"{exc}. Try again later, or go on without docs.") from exc

    return _wrapped


def build_docs_meta_tools() -> tuple[MetaToolSpec, ...]:
    """Build the three governed docs meta-tools (#5852).

    Each keeps the MCP ``meho-docs`` capability, so the toolset registers it
    only for a tenant that has the docs add-on.
    """
    specs: list[MetaToolSpec] = []
    for name in DOCS_META_TOOL_NAMES:
        definition, mcp_handler = _mcp_tool(name)
        description = definition.description
        if name == _SEARCH_DOCS:
            description += _HOSTED_DOCS_READ_NOTE
        specs.append(
            _bridge(name, description=description, handler=_docs_errors_reach_model(mcp_handler))
        )
    return tuple(specs)
