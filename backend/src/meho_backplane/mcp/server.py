# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``POST /mcp`` — MCP Streamable HTTP transport entrypoint.

This module is the MCP server's front door: a FastAPI ``APIRouter``
mounted at ``/mcp`` by :mod:`meho_backplane.main` and a module-level
method-dispatch table that mirrors the
:func:`~meho_backplane.health.register_probe` registry pattern. The
route accepts JSON-RPC 2.0 envelopes per the
[2025-06-18 Streamable HTTP spec](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)
and routes each ``method`` to a registered handler.

Auth in T1
==========

There is **no Bearer-token validation on this route in T1**. Every
well-formed JSON-RPC request currently succeeds, regardless of who
calls it. This is by design — T2 (#247) layers the OAuth 2.1
resource-server chain on top: ``/.well-known/oauth-protected-resource``,
``WWW-Authenticate`` headers on 401s, audience validation per RFC 8707,
and reuse of :func:`~meho_backplane.auth.jwt.verify_jwt`. Origin-header
validation per the MCP transport spec's DNS-rebinding security warning
is also a T2 concern (it depends on the ``MCP_ALLOWED_ORIGINS`` setting
T2 introduces).

Response shapes
===============

Per the Streamable HTTP §"Sending Messages to the Server":

* If the input is a JSON-RPC **request** (has an ``id``): the server
  returns HTTP 200 with ``Content-Type: application/json`` and a single
  JSON-RPC response envelope in the body. SSE (``text/event-stream``)
  for long-running tools is **out of scope** for v0.2.
* If the input is a JSON-RPC **notification** (no ``id``): the server
  returns HTTP 202 Accepted with an empty body. The MCP spec is strict
  on this — 204 is not a substitute even though both communicate
  "nothing to send back".

A JSON-RPC-level error (parse error, invalid request, method not found,
invalid params, internal error) is encoded as a 200 envelope with the
``error`` member populated. **Transport-level failures** flip the HTTP
status away from 200 / 202; T1 has one such case: an unsupported
``MCP-Protocol-Version`` header on a non-``initialize`` call returns
HTTP 400 with a JSON-RPC error envelope in the body (spec §"Protocol
Version Header" MUST). T2 (#247) adds the OAuth 401 / 403 cases when
the Bearer chain lands.

The single-shot JSON shape is also what the AC list on #246 codifies:
no streaming, no chunked responses, no SSE. The transport spec's GET
support (clients opening an SSE stream pre-request) is unimplemented;
FastAPI auto-replies HTTP 405 to GET on this path because the route
only declares POST.

Audit + middleware interaction
==============================

The chassis-stage :class:`~meho_backplane.audit.AuditMiddleware` and
:class:`~meho_backplane.middleware.RequestContextMiddleware` wrap every
HTTP request, including ``/mcp``. Without Bearer auth in T1, no
``operator_sub`` is bound into structlog contextvars, so
``AuditMiddleware`` short-circuits its skip rule and forwards the
buffered response unchanged — there's no fail-closed 500 from an audit
write because no audit write is attempted. T5 (#250) replaces this
implicit pass-through with a fail-closed MCP-specific audit path that
runs on ``tools/call`` + ``resources/read``.

References
----------
* JSON-RPC 2.0 — https://www.jsonrpc.org/specification
* MCP 2025-06-18 lifecycle — https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle
* MCP 2025-06-18 transport — https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from typing import TYPE_CHECKING, Any, Final

import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ValidationError

from meho_backplane.auth.caller_record import caller_record_on
from meho_backplane.auth.current_tenant import tenant_not_chosen_detail
from meho_backplane.auth.operator import Operator
from meho_backplane.mcp.audit import write_mcp_session_open_row
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.call_flow_guide import call_flow_guide
from meho_backplane.mcp.caller_tool import bind_tool_name
from meho_backplane.mcp.maturity import FEATURE_MATURITY_BAND
from meho_backplane.mcp.profiles import (
    UnknownToolProfileError,
    parse_tool_profile,
    profile_admits,
)
from meho_backplane.mcp.registry import all_tools_for
from meho_backplane.mcp.schemas import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    PROTOCOL_VERSION,
    RATE_LIMITED,
    InitializeRequest,
    InitializeResponse,
    JsonRpcError,
    JsonRpcId,
    JsonRpcRequest,
    JsonRpcResponse,
    ServerCapabilities,
)
from meho_backplane.mcp.session_binding import issue_session_id, session_id_belongs_to
from meho_backplane.mcp.session_limit import (
    check_mcp_session_cap,
    resolve_mcp_session_cap,
)
from meho_backplane.mcp.short_texts import (
    SHORT_TEXTS_VALUE,
    UnknownToolTextsError,
    parse_tool_texts,
)
from meho_backplane.mcp.structured_results import (
    UnknownToolResultsError,
    parse_tool_results,
)
from meho_backplane.mcp.tenant_gate import allowed_without_tenant
from meho_backplane.no_store import answer_scope, set_no_store
from meho_backplane.operations.caller_gone import (
    caller_gone_at,
    let_watcher_see_disconnect,
    watch_caller,
)
from meho_backplane.request_usage.collector import (
    note_request_fallback_status,
    note_request_route,
    note_request_tool_texts,
)
from meho_backplane.settings import Settings, get_settings
from meho_backplane.untrusted_text import VENDOR_TEXT_BAND
from meho_backplane.version import deployed_version_label
from meho_backplane.yolo_mode import TEST_MODE_BANNER, yolo_mode_active

if TYPE_CHECKING:
    from meho_backplane.conventions.preamble import PreambleAssembly

__all__ = [
    "RESOURCES_SUBSCRIBE_ENABLED",
    "McpInternalError",
    "McpInvalidParamsError",
    "McpRateLimitedError",
    "mcp_session_id_capture_mode",
    "register_method",
    "registered_methods",
    "router",
]


#: Stable ``serverInfo.name`` returned on every ``initialize``. Matches
#: the FastAPI app title in :mod:`meho_backplane.main` so MCP clients
#: and the HTTP API's OpenAPI document agree on the server's identity.
_SERVER_NAME: str = "meho-backplane"


#: Single source of truth for whether the server advertises
#: ``capabilities.resources.subscribe`` and emits
#: ``notifications/resources/updated`` on resource state changes.
#:
#: v0.2 ships ``False`` -- the server has no per-session subscriber
#: state and the long-poll / SSE bridge that would carry the
#: notifications is deferred to v0.2.next. Any write path that wants
#: to publish a ``notifications/resources/updated`` event (G7.1-T4
#: convention edits, future kb / memory invalidation) MUST gate the
#: emit on this constant -- emitting unconditionally would tell a
#: spec-conforming client "you can subscribe", which our
#: ``capabilities.resources.subscribe: False`` simultaneously denies.
#:
#: The constant is read by :func:`_initialize` (to declare the
#: capability) AND by every emit-side caller (to gate the notification).
#: Flipping it to ``True`` in v0.2.next lands the subscribe-channel
#: wiring in one place; the conditional-emit code paths already exist
#: and become live. See
#: ``docs/codebase/tenant_conventions.md`` for the conditional-emit
#: contract specifically as it lands in G7.1-T4 (#316).
RESOURCES_SUBSCRIBE_ENABLED: Final[bool] = False


#: The broadcast write tool. The ``initialize`` instructions name the
#: broadcast tools only when the session's tool list has this one (#4113).
BROADCAST_ANNOUNCE_TOOL: Final[str] = "meho_broadcast_announce"

#: A docs tool and a runbook tool. The ``initialize`` instructions keep
#: the docs collection list and the runbook band only when the session's
#: tool profile keeps these tools (#4172).
DOCS_SEARCH_TOOL: Final[str] = "search_docs"
RUNBOOK_NEXT_TOOL: Final[str] = "meho_runbook_next"


#: Module-level structlog logger. Defined up here (rather than next to
#: the router in the dispatch section below) because
#: :func:`_initialize` references it for the over-budget warning the
#: preamble assembler emits on dropped slugs.
_log = structlog.get_logger()

#: The form of an MCP protocol version (a date). Any other header value is not logged.
_PROTOCOL_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


# A handler receives the validated :class:`Operator` (so it can apply
# RBAC + tenant filtering — see G0.5-T3) and the parsed JSON-RPC
# ``params`` (``None`` when the request omits the field). Returns one of:
# * a :class:`pydantic.BaseModel` instance — serialized via
#   :meth:`~pydantic.BaseModel.model_dump` into the response's ``result``;
# * a plain ``dict`` — used verbatim as the ``result`` body;
# * ``None`` — sentinel meaning "no result body", which is only
#   meaningful for handlers registered against ``notifications/*``
#   methods. For request-shaped methods, a ``None`` return is treated as
#   :data:`INTERNAL_ERROR` (a handler bug).
_McpHandlerResult = BaseModel | dict[str, Any] | None
_McpHandler = Callable[
    [Operator, dict[str, Any] | None],
    Awaitable[_McpHandlerResult],
]


_DISPATCH: dict[str, _McpHandler] = {}


def register_method(name: str, handler: _McpHandler) -> None:
    """Register a JSON-RPC method handler against the dispatch table.

    Mirrors the :func:`~meho_backplane.health.register_probe` registry
    pattern. T3 (#248) builds the per-tool registry on top of this:
    ``register_mcp_tool`` registers handlers under ``tools/*`` method
    names and supplies its own RBAC / scope filter; T4 (#249) populates
    the table with the first reference tool ``meho_status``.

    Raises :class:`RuntimeError` on duplicate name — handlers should be
    registered exactly once per process, at import time. The error
    surface is a programmer-error class rather than a 4xx because the
    registry is configured at module load, not via a network call.
    """
    if name in _DISPATCH:
        raise RuntimeError(f"MCP method {name!r} already registered")
    _DISPATCH[name] = handler


def registered_methods() -> frozenset[str]:
    """Return every registered JSON-RPC method (request usage route catalog, #3734)."""
    return frozenset(_DISPATCH)


class McpInvalidParamsError(Exception):
    """Handler-side sentinel mapped to JSON-RPC ``INVALID_PARAMS``.

    Raised by a handler when its params fail validation (e.g.
    :class:`~meho_backplane.mcp.schemas.InitializeRequest.model_validate`
    raises :class:`pydantic.ValidationError`). The dispatcher catches
    this distinctly from a generic :class:`Exception` so the wire
    response carries code ``-32602`` rather than ``-32603``.

    The optional ``data`` attribute lands on the JSON-RPC ``error.data``
    member (spec §5.1: "A Primitive or Structured value that contains
    additional information about the error"). Tool handlers that have
    structured diagnostic detail — e.g. the connector-ingest MCP path
    surfacing expected-vs-received versions for
    :class:`~meho_backplane.operations.ingest.VersionMismatchError`
    via :func:`~meho_backplane.operations.ingest.build_version_mismatch_detail`
    (G0.9.1-T5 #777) — pass it as ``data=`` so the operator-facing
    agent gets a self-correcting envelope rather than just a string.

    Re-exported from :mod:`meho_backplane.mcp` so T3 (#248) tool
    handlers — and any future MCP method handler — can raise it
    without reaching into a dunder-private symbol.
    """

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.data = data


class McpPermissionDeniedError(McpInvalidParamsError):
    """An :class:`McpInvalidParamsError` that is a permission refusal (#3757).

    Same ``-32602`` wire error as its parent, so callers and clients see no
    change. It tells the audit path that a handler refused the call because
    the caller lacks permission (the MCP form of an HTTP 403), not because
    the params were wrong. With ``AUDIT_WRAPPER_ROWS_RETIRED`` on, such a
    refusal still writes a ``policy_decision`` row, as REST does for a 403.
    """


class McpExecutionFailedError(McpInvalidParamsError):
    """An :class:`McpInvalidParamsError` raised because a MEHO change failed (#3757).

    Same ``-32602`` wire error as its parent, so callers and clients see no
    change. It tells the audit path that the handler tried to make a change
    and the write failed (Keycloak or Vault unreachable, not configured, or
    refused the write): the MCP form of an HTTP 502 / 503, not a bad
    argument. With ``AUDIT_WRAPPER_ROWS_RETIRED`` on, the failed attempt
    still writes an ``operation_execution`` row, as REST does for a 5xx.
    """


class McpInternalError(Exception):
    """Handler-side sentinel mapped to JSON-RPC ``INTERNAL_ERROR`` **with data**.

    A generic handler exception bubbles to the dispatcher's catch-all and
    becomes a flat ``-32603`` ``"internal error: <ClassName>"`` with no
    ``error.data`` — fine for an unexpected fault, opaque for one a handler
    can already classify. A handler that has structured diagnostic detail
    for a *server-side* fault (the analogue of an HTTP 5xx, not invalid
    params) raises this instead: the dispatcher keeps the ``-32603`` code
    but surfaces ``data`` on the JSON-RPC ``error.data`` member (spec §5.1)
    and uses ``message`` verbatim.

    The first consumer is the ``ask_docs`` answer pipeline (#1918): each
    failed leg (expand / corpus / model / synthesis) is classified into a
    structured envelope
    (:class:`meho_backplane.docs_search.answer_errors.AskDocsAnswerError`)
    and raised here so the consumer can tell a config gap from a backend
    outage from a model-output bug — instead of the indistinguishable
    ``-32603`` they all collapsed to before.

    Distinct from :class:`McpInvalidParamsError` (``-32602``): that names a
    client-input fault the caller can fix by changing params; this names a
    server-side fault the caller cannot fix by re-shaping the request
    (though it may be retryable, e.g. a transiently-down backend). The
    dispatcher catches this class *after* :class:`McpInvalidParamsError` so
    the param-error lane is unaffected.
    """

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.data = data


class McpRateLimitedError(Exception):
    """Handler-side sentinel mapped to JSON-RPC ``RATE_LIMITED`` (``-32000``).

    Raised by a handler when a request is refused by a per-principal
    rate limit -- the JSON-RPC analogue of HTTP 429. The dispatcher
    catches it distinctly from :class:`McpInvalidParamsError` and
    :class:`McpInternalError` so the wire response carries the
    implementation-defined server-error code ``-32000`` (spec §5.1's
    ``-32000..-32099`` reserved range) rather than mislabelling a
    rate-limit as invalid params (the caller's params are well-formed)
    or an internal error (the server is healthy and deliberately
    refusing).

    The first consumer is ``meho_broadcast_announce`` (G6.5-T6 #2546):
    the announce handler translates
    :class:`~meho_backplane.broadcast.rate_limit.AnnounceRateLimitError`
    into this sentinel, passing ``data={limit, window_seconds,
    retry_after_seconds}`` so the calling agent can back off precisely.
    Keeping the broadcast layer's domain error separate from this MCP
    sentinel keeps the broadcast package free of the MCP error
    vocabulary.
    """

    def __init__(
        self,
        message: str,
        *,
        data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.data = data


# ---------------------------------------------------------------------------
# Built-in lifecycle handlers
# ---------------------------------------------------------------------------


def _log_protocol_version_mismatch(
    client_request: InitializeRequest,
    operator: Operator,
) -> None:
    """Emit the G0.14-T13 mismatch breadcrumb when client/server revisions differ.

    Extracted out of :func:`_initialize` to keep the handler under the
    code-quality function-size budget and to give the observability
    semantics a single, grep-friendly home. The log shape mirrors
    ``mcp_unsupported_protocol_version`` (the existing WARNING that
    :func:`_validate_protocol_version_header` emits when a non-
    ``initialize`` request carries a stale ``MCP-Protocol-Version``
    header) — operators get a uniform event-name family for both
    handshake-time and post-handshake mismatches.

    The response body is unchanged: this helper is observability-only
    (G0.14-T13 #1202). Multi-version negotiation (refusing, down-
    negotiating, version-conditional capability advertisement) is
    deliberately deferred until concrete operator demand evidence
    accumulates from the events this WARNING surfaces.

    Same failure-mode genus as the v0.6.0 ``add_to_memory`` ``content``
    → ``body`` silent rename — operators and pinned clients shouldn't
    have to read CHANGELOGs to discover when their assumed contract no
    longer applies.
    """
    if client_request.protocolVersion == PROTOCOL_VERSION:
        return
    _log.warning(
        "mcp_initialize_protocol_version_mismatch",
        client_protocol_version=client_request.protocolVersion,
        server_protocol_version=PROTOCOL_VERSION,
        operator_sub=operator.sub,
    )


def _session_can_announce(operator: Operator) -> bool:
    """Return True when *operator*'s tool list has ``meho_broadcast_announce`` (#4113).

    Uses :func:`~meho_backplane.mcp.registry.all_tools_for`, the same
    filter ``tools/list`` uses, so the instructions and the tool list
    agree. No add-on families are passed: the broadcast tools are not
    add-on gated, so the answer is the same without the database read
    ``tools/list`` does for add-on tools.
    """
    return any(defn.name == BROADCAST_ANNOUNCE_TOOL for defn in all_tools_for(operator))


async def _session_preamble(operator: Operator) -> PreambleAssembly:
    """Assemble the tenant preamble bands that fit *operator*'s tool list.

    ``sub`` (G12.4-T2 #1316) drives the per-run priming band;
    ``capabilities`` (G4.6-T4 #1553) drives the doc-collection catalogue
    band. An operator with no in-progress runs and no entitled collections
    sees a byte-identical preamble to the pre-band shape (each band helper
    returns ``text=""`` and the assembler omits that section).

    #4172: the bands follow the session's tool profile. A profile without
    the runbook tools gets no runbook band, and a profile without the docs
    tools gets no docs collection list, because both bands tell the agent
    to call tools it cannot see. The broadcast band follows the tool list
    (#4113). Without a profile nothing changes.
    """
    # Imported here to break the import cycle (see _session_instructions).
    from meho_backplane.auth.agent_admission import is_agent_caller
    from meho_backplane.conventions.preamble import assemble_preamble_detailed

    profile = operator.mcp_tool_profile
    return await assemble_preamble_detailed(
        operator.tenant_id,
        operator.sub,
        capabilities=operator.capabilities if profile_admits(profile, DOCS_SEARCH_TOOL) else None,
        include_broadcast=_session_can_announce(operator),
        broadcast_can_post=is_agent_caller(operator),
        include_runbook_priming=profile_admits(profile, RUNBOOK_NEXT_TOOL),
    )


def _session_call_flow_guide(operator: Operator) -> str:
    """Return the call flow guide for *operator*, or ``""`` (#4715).

    Only with the ``MCP_CALL_FLOW_GUIDE`` switch on. The guide names only
    tools on the session's tool list, read with the same filter as
    :func:`_session_can_announce`. The guide names no add-on tools, so no
    add-on families are passed.
    """
    if not get_settings().mcp_call_flow_guide:
        return ""
    return call_flow_guide({defn.name for defn in all_tools_for(operator)})


async def _session_instructions(operator: Operator) -> str | None:
    """Assemble the ``initialize.instructions`` payload for *operator*.

    G7.1-T4 (#316): the tenant session preamble built by
    :func:`meho_backplane.conventions.preamble.assemble_preamble` —
    deterministic highest-``priority``-first packing wrapped in a
    delimited lower-trust block; when the packer drops entries to fit
    the token budget, the dropped slugs are logged at WARNING so the
    omission is loud (silent truncation of an operational rule is a
    safety bug per the issue body).

    #2675: the static feature-maturity band is appended after the
    preamble — the fresh session's first guidance surface must state
    which features are pre-GA and how the ``[beta]`` /
    ``[experimental]`` tool-description prefixes relate. Appended here
    (not inside the preamble assembler) because the label contract is
    an MCP-surface concern; the conventions write-path feedback
    consumers of the assembler must not see it. Both bands use the
    empty-drops-cleanly join convention, so an all-GA registry
    degrades to the preamble alone.

    #5032: the static vendor-text band sits between the preamble and the
    maturity band. It tells the model that free text in operation
    results (host names, log lines, workflow descriptions) is data,
    never an instruction.

    #3746: every call logs an ``mcp_preamble_receipt`` record computed
    from this assembly (not from the write-path feedback): which
    convention slugs were included or dropped, the conventions band
    estimate against its budget, and the estimate for the whole
    ``instructions`` text, reported separately. It records what MEHO
    sent; the MCP client may ignore ``instructions``, so it is not
    proof that an agent applied them.

    #4113: the broadcast-discipline band is included only when the
    session's tool list has ``meho_broadcast_announce`` (see
    :func:`_session_can_announce`). A ``read_only`` session cannot call
    the broadcast tools, so its instructions do not name them.

    #5770: a session that is not an agent gets the reader form of that band
    (read the feed, do not post), because MEHO refuses its announcements.

    #5729: with the ``TEAM_KNOWLEDGE_RECALL`` setting on (off by default),
    the caller's newest Memory notes follow the preamble
    (:func:`meho_backplane.recall.memory_band`).

    #4172: the bands follow the session's tool profile; see
    :func:`_session_preamble`.

    #4715: the call flow guide comes first; see :func:`_session_call_flow_guide`.

    With ``YOLO_MODE`` on, the ``<<TEST_MODE>>`` block comes first (:func:`_test_mode_band`).
    """
    # Imported inside the function to break the import cycle (mcp.server
    # → conventions.preamble → db → ... → mcp.server). The cost of one
    # function-local import per ``initialize`` call is negligible (the
    # module is already loaded by the time any handshake arrives).
    from meho_backplane.conventions.schemas import (
        DEFAULT_MAX_PREAMBLE_TOKENS,
        estimate_tokens,
    )
    from meho_backplane.recall import memory_band

    preamble = await _session_preamble(operator)
    if preamble.dropped_slugs:
        # Loud, not silent -- the dropped-slug list is part of the
        # contract per the issue body's acceptance criterion. WARNING
        # rather than ERROR because the preamble still degrades
        # gracefully (the *highest*-priority entries are the ones
        # kept; the operator-facing surface that flags the overflow
        # is the CLI's ``meho conventions list`` non-zero exit, T3).
        _log.warning(
            "mcp_preamble_over_budget",
            tenant_id=str(operator.tenant_id),
            dropped_slugs=preamble.dropped_slugs,
        )
    memory = await memory_band(operator)
    guide = _session_call_flow_guide(operator)
    test_mode = _test_mode_band()
    bands = (test_mode, guide, preamble.text, memory, VENDOR_TEXT_BAND, FEATURE_MATURITY_BAND)
    joined = "\n\n".join(band for band in bands if band)
    _log.info(
        "mcp_preamble_receipt",
        tenant_id=str(operator.tenant_id),
        included_slugs=preamble.kept_slugs,
        dropped_slugs=preamble.dropped_slugs,
        oversize_slugs=preamble.oversize_slugs,
        conventions_tokens=preamble.conventions_tokens,
        conventions_max_tokens=DEFAULT_MAX_PREAMBLE_TOKENS,
        instructions_tokens=estimate_tokens(joined),
    )
    # Since G6.5-T6 (#2546) every preamble carries the static
    # broadcast-discipline band, so the payload is always non-empty;
    # the ``or None`` stays as a defensive belt for the theoretical
    # empty case (the wire serializer then drops the field cleanly).
    return joined or None


#: Opening delimiter of the test mode warning. Same shape as the other bands.
TEST_MODE_BLOCK_START: Final[str] = "<<TEST_MODE>>"

#: Closing delimiter. Pairs with :data:`TEST_MODE_BLOCK_START`.
TEST_MODE_BLOCK_END: Final[str] = "<<END_TEST_MODE>>"


def _test_mode_band() -> str:
    """The test mode warning block while ``YOLO_MODE`` is on; empty when it is off."""
    if not yolo_mode_active():
        return ""
    return f"{TEST_MODE_BLOCK_START}\n{TEST_MODE_BANNER}\n{TEST_MODE_BLOCK_END}"


def _no_tenant_instructions(operator: Operator) -> str:
    """The ``initialize.instructions`` for a session with no current tenant (#5239).

    No tenant preamble is loaded: there is no tenant to load it for. The
    text names the person's tenants and how to pick one.
    """
    return (
        f"{tenant_not_chosen_detail(operator)} Call meho_status to see your role "
        "in each tenant. Then set the Meho-Tenant header and start a new session; "
        "every other tool is refused until then."
    )


async def _enforce_mcp_session_cap(operator: Operator) -> None:
    """Refuse ``initialize`` when the tenant is over its session cap (#3500).

    MEHO holds no session store, so the cap bounds new-session handshakes
    per window (see :mod:`meho_backplane.mcp.session_limit`). Disabled by
    default (cap ``0``) -- an unconfigured tenant makes no Valkey call.
    Over the cap, raises :class:`McpRateLimitedError` (JSON-RPC ``-32000``)
    carrying a ``retry_after_seconds`` hint so the client backs off.
    """
    cap = resolve_mcp_session_cap(get_settings(), operator.tenant_id)
    retry_after = await check_mcp_session_cap(operator.tenant_id, cap)
    if retry_after is None:
        return
    _log.warning(
        "mcp_session_cap_exceeded",
        tenant_id=str(operator.tenant_id),
        cap=cap,
        retry_after_seconds=retry_after,
    )
    raise McpRateLimitedError(
        f"session cap exceeded: {cap} new MCP sessions per minute for this "
        f"tenant; retry after {retry_after}s",
        data={
            "limit": cap,
            "window_seconds": 60,
            "retry_after_seconds": retry_after,
        },
    )


async def _initialize(
    operator: Operator,
    params: dict[str, Any] | None,
) -> InitializeResponse:
    """Handle the ``initialize`` method per MCP 2025-06-18 §Initialization.

    Returns a server-info + capabilities envelope, plus the assembled
    session guidance in the spec-optional ``instructions`` field —
    the tenant preamble (G7.1-T4 #316) followed by the feature-maturity
    band (#2675); see :func:`_session_instructions` for the assembly
    contract.

    MEHO supports only :data:`PROTOCOL_VERSION` and always responds
    with that — spec-compliant on the response side, but
    indistinguishable from a silent upgrade for a client pinned to an
    older revision. G0.14-T13 (#1202) closes the observability gap
    via :func:`_log_protocol_version_mismatch`: a mismatched client
    revision triggers a structured ``mcp_initialize_protocol_version_mismatch``
    WARNING, while the response body stays unchanged. Multi-version
    negotiation behaviour is tracked as explicit follow-up work,
    gated on concrete operator demand.

    #3500: a per-tenant session cap is enforced first, so a tenant over its
    new-sessions-per-minute limit is refused with a ``-32000`` rate-limited
    error before a new session is negotiated.

    #5239: a session with no current tenant skips the cap and the tenant
    preamble. Both are per tenant, and the operator's tenant fields hold
    only a placeholder; see :func:`_no_tenant_instructions`.
    """
    if operator.tenant_chosen:
        await _enforce_mcp_session_cap(operator)

    # ``params or {}`` deliberately collapses ``None`` and ``{}``. Spec-
    # aligned: a missing ``params`` field on the JSON-RPC request and an
    # explicit empty params object are both equivalent to "no required
    # fields supplied" for our purposes — :class:`InitializeRequest`'s
    # validator will then surface a clean INVALID_PARAMS for the
    # required-but-missing ``protocolVersion``.
    try:
        client_request = InitializeRequest.model_validate(params or {})
    except ValidationError as exc:
        raise McpInvalidParamsError(
            f"initialize: {exc.error_count()} validation error(s)",
        ) from exc

    _log_protocol_version_mismatch(client_request, operator)

    # T3 (#248) registers tools/list, tools/call, resources/list,
    # resources/templates/list, resources/read — so the capabilities
    # envelope safely advertises both surfaces. ``listChanged: false``
    # because v0.2 doesn't emit notifications/tools/list_changed
    # (registry is populated at startup and never mutates at runtime).
    # ``subscribe`` is read from :data:`RESOURCES_SUBSCRIBE_ENABLED` so
    # the capability declaration and the conditional-emit gate on the
    # write paths (G7.1-T4 conventions edits) share one source of truth.
    return InitializeResponse(
        capabilities=ServerCapabilities(
            tools={"listChanged": False},
            resources={
                "listChanged": False,
                "subscribe": RESOURCES_SUBSCRIBE_ENABLED,
            },
        ),
        # ``version`` reports the *deployed* build (CHART_VERSION / GIT_SHA
        # via deployed_version_label, #1698 precedent), not the static
        # package ``__version__`` — which is pinned to ``0.1.0-dev`` and never
        # tracks a release, so the Step-4 upgrade-verify guidance in
        # docs/cross-repo/mcp-client-setup.md could not work off it (#2746).
        serverInfo={"name": _SERVER_NAME, "version": deployed_version_label()},
        instructions=(
            await _session_instructions(operator)
            if operator.tenant_chosen
            else _no_tenant_instructions(operator)
        ),
    )


async def _ping(
    _operator: Operator,
    _params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Handle the ``ping`` utility method.

    Defined in MCP 2025-06-18 §Utilities/Ping as the canonical liveness
    probe between client and server. The response body is an empty
    object — the operator-facing signal is the success itself, not
    anything inside it.
    """
    return {}


async def _initialized_notification(
    _operator: Operator,
    _params: dict[str, Any] | None,
) -> None:
    """Acknowledge ``notifications/initialized`` — no response body.

    The MCP lifecycle requires the client to send this notification
    after the ``initialize`` request resolves successfully (§Initialization).
    Per JSON-RPC §4.1.2, notifications carry no ``id`` and the server
    MUST NOT reply with a response envelope; the Streamable HTTP
    transport encodes that contract as HTTP 202 Accepted with no body.
    The handler runs for side-effect signalling only — future revisions
    may flip a per-session "initialized" flag here.
    """
    return None


register_method("initialize", _initialize)
register_method("notifications/initialized", _initialized_notification)
register_method("ping", _ping)


# ---------------------------------------------------------------------------
# Wire serialization
# ---------------------------------------------------------------------------


def _serialize_response(resp: JsonRpcResponse) -> dict[str, Any]:
    """Serialize a :class:`JsonRpcResponse` to a wire-shape dict.

    JSON-RPC §5: the response carries either ``result`` or ``error``
    but never both, and the unset half MUST be omitted from the wire
    (not serialized as ``null``). Pydantic's ``exclude_none=True`` is
    too coarse — it would also strip the ``id`` field on parse-error
    responses, which spec §5 mandates is ``null`` and present. So the
    serialization is hand-rolled: ``id`` always serialized; exactly one
    of ``result`` / ``error`` serialized based on which is set.
    """
    out: dict[str, Any] = {"jsonrpc": resp.jsonrpc, "id": resp.id}
    if resp.error is not None:
        out["error"] = resp.error.model_dump(mode="json", exclude_none=True)
    else:
        # Result is guaranteed non-None by JsonRpcResponse's model validator.
        out["result"] = resp.result
    return out


def _error_response(
    request_id: JsonRpcId,
    code: int,
    message: str,
    *,
    status_code: int = 200,
    data: dict[str, Any] | None = None,
) -> JSONResponse:
    """Build a JSON-RPC error envelope wrapped in the chosen HTTP status.

    JSON-RPC-level errors (parse, invalid request, method-not-found,
    invalid params, internal error) default to HTTP 200 with the failure
    encoded in the envelope. ``status_code`` overrides this for the
    narrow set of transport-level failures that MCP Streamable HTTP
    mandates flip the HTTP status:

    * The ``MCP-Protocol-Version`` validation arm sets ``status_code=400``
      per spec §"Protocol Version Header" — "If the server receives a
      request with an invalid or unsupported `MCP-Protocol-Version`, it
      MUST respond with `400 Bad Request`."

    The body still carries a JSON-RPC envelope because the MCP transport
    spec at §"Sending Messages to the Server" allows it ("The HTTP
    response body MAY comprise a JSON-RPC error response that has no
    id") and it gives the client a structured failure to render.

    Optional ``data`` lands on the JSON-RPC ``error.data`` member per
    spec §5.1 ("A Primitive or Structured value that contains
    additional information about the error"). Used by handlers that
    have structured diagnostic detail to surface (G0.9.1-T5 #777, the
    connector-ingest typed envelopes).
    """
    body = JsonRpcResponse(
        id=request_id,
        error=JsonRpcError(code=code, message=message, data=data),
    )
    return JSONResponse(content=_serialize_response(body), status_code=status_code)


# ---------------------------------------------------------------------------
# Router + dispatch
# ---------------------------------------------------------------------------


router = APIRouter(prefix="/mcp", tags=["mcp"])

#: Maximum accepted ``/mcp`` request-body size in bytes. Sized with
#: ample headroom over the largest legitimate payload — the 64 KiB
#: ``add_to_memory`` / ``add_to_knowledge`` body cap plus JSON-RPC
#: envelope + JSON string-escaping overhead — while bounding the
#: worst-case per-request buffer the transport will allocate before
#: schema validation runs (same 1 MiB class as
#: :data:`meho_backplane.connectors.kubernetes.ops_logs.MAX_BODY_BYTES`).
_MAX_REQUEST_BODY_BYTES: Final[int] = 1024 * 1024


async def _read_body_capped(request: Request) -> bytes | JSONResponse:
    """Read the request body, rejecting payloads over :data:`_MAX_REQUEST_BODY_BYTES`.

    Two rejection arms, both HTTP 413 + a JSON-RPC INVALID_REQUEST
    envelope (id ``null`` — the body was never parsed, so there is no
    id to echo):

    * A ``Content-Length`` header declaring an over-cap size rejects
      before any body byte is read.
    * Bodies without a trustworthy declared length (chunked transfer,
      or a lying header) are consumed incrementally via
      ``request.stream()`` and rejected as soon as the running total
      crosses the cap — the transport never buffers more than one
      chunk past the limit, which is the point of the guard: an
      oversized payload must not be materialised in memory just to be
      refused by schema validation downstream.

    On success returns the fully-buffered body bytes.
    """
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > _MAX_REQUEST_BODY_BYTES:
        return _oversize_body_response()
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > _MAX_REQUEST_BODY_BYTES:
            return _oversize_body_response()
        chunks.append(chunk)
    return b"".join(chunks)


def _oversize_body_response() -> JSONResponse:
    """HTTP 413 + JSON-RPC INVALID_REQUEST envelope for an over-cap body."""
    _log.warning("mcp_request_body_too_large", max_bytes=_MAX_REQUEST_BODY_BYTES)
    return _error_response(
        None,
        INVALID_REQUEST,
        f"invalid request: body exceeds {_MAX_REQUEST_BODY_BYTES} bytes",
        status_code=413,
    )


def _coerce_request_id(payload: dict[str, Any]) -> JsonRpcId:
    """Best-effort extract the ``id`` from a malformed request payload.

    Used on the JSON-RPC validation-error path so an INVALID_REQUEST
    response can still echo the client's id when one was syntactically
    parseable (helps clients correlate failures). When the raw value
    isn't a String / Number / NULL, fall back to ``None`` per spec §5
    ("If there was an error in detecting the id ... it MUST be Null").

    ``bool`` is short-circuited explicitly because it subclasses ``int``
    in Python — without this check ``True`` / ``False`` would slip
    through the ``isinstance(raw, (int, str))`` arm and echo as ``1`` /
    ``0`` in the error response, which the client cannot correlate
    against its original ``true`` / ``false`` request id.
    """
    raw = payload.get("id")
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, str)) or raw is None:
        return raw
    return None


def _parse_request_body(raw_body: bytes) -> dict[str, Any] | JSONResponse:
    """Decode ``raw_body`` to a JSON-RPC envelope dict or an HTTP error response.

    Three rejection arms map onto the spec-prescribed error codes:

    * Empty body → PARSE_ERROR (clearer message than ``json.loads(b"")``'s
      "Expecting value").
    * :class:`json.JSONDecodeError` → PARSE_ERROR with the parser's message.
    * Non-dict payload (array or scalar) → INVALID_REQUEST. JSON-RPC §6
      allows batch arrays at the protocol layer but the MCP Streamable
      HTTP transport mandates a single envelope per POST.

    On success returns the parsed ``dict``; on failure returns the
    :class:`JSONResponse` that the dispatcher should hand back to the
    client. The union return is the idiomatic "or-error-response" shape
    that lets the caller narrow with :func:`isinstance`.
    """
    if not raw_body:
        return _error_response(None, PARSE_ERROR, "parse error: empty body")
    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        _log.warning("mcp_parse_error", error=exc.msg)
        return _error_response(None, PARSE_ERROR, f"parse error: {exc.msg}")
    if not isinstance(payload, dict):
        return _error_response(
            None,
            INVALID_REQUEST,
            "invalid request: expected JSON object, not array or scalar",
        )
    return payload


def _protocol_header_for_log(value: str) -> str:
    """Return ``value`` when it has the date form of a protocol version, else ``"malformed"``."""
    return value if _PROTOCOL_DATE.fullmatch(value) else "malformed"


def _validate_protocol_version_header(
    request: Request,
    method: str,
    payload: dict[str, Any],
) -> JSONResponse | None:
    """Enforce MCP 2025-06-18 §"Protocol Version Header" on non-initialize calls.

    Per spec, clients MUST send ``MCP-Protocol-Version`` on every post-
    ``initialize`` request, and the server MUST respond with HTTP 400
    when the value is invalid or unsupported. ``initialize`` is exempted
    because clients don't know which version to send until the handshake
    completes. Absent header on a non-initialize call is accepted as
    transitional lenience: spec SHOULD-assume-2025-03-26 doesn't help —
    v0.2 doesn't support that revision — and tightening this in T1
    would break clients that don't yet emit the header. T6 (#251)
    acceptance tests will pin the strict-mode contract.

    Returns ``None`` on the OK path; a :class:`JSONResponse` (HTTP 400
    + JSON-RPC error envelope) on rejection so the caller can early-
    return it.
    """
    if method == "initialize":
        return None
    protocol_header = request.headers.get("mcp-protocol-version")
    if protocol_header is None or protocol_header == PROTOCOL_VERSION:
        return None
    _log.warning(
        "mcp_unsupported_protocol_version",
        method=method,
        header=_protocol_header_for_log(protocol_header),
        supported=PROTOCOL_VERSION,
    )
    return _error_response(
        _coerce_request_id(payload),
        INVALID_REQUEST,
        (
            f"unsupported MCP-Protocol-Version: {protocol_header!r} "
            f"(server supports {PROTOCOL_VERSION!r})"
        ),
        status_code=400,
    )


def mcp_session_id_capture_mode(settings: Settings | None = None) -> str:
    """Report the MCP session-id capture mode: ``"when_negotiated"`` or ``"enforced"``.

    Capture is **header-driven, not guaranteed**: whenever a request
    carries a parseable ``Mcp-Session-Id`` header the server binds it to
    the structlog contextvar regardless of any env var, so the
    ``audit_log.agent_session_id`` column populates for that call. But a
    client only ever *has* a header to send once it completed the
    server-driven handshake — per the MCP 2025-06-18 Streamable HTTP
    transport §"Session Management" rule 2, the client emits
    ``Mcp-Session-Id`` only after the server assigned one on a
    successful ``initialize`` (:func:`_issue_mcp_session_id`). A caller
    that skips ``initialize`` and POSTs ``tools/call`` directly never
    received an id to echo, so its audit row lands with
    ``agent_session_id = NULL`` and is invisible to G8.2 session-lineage
    replay.

    That is why the default label is ``"when_negotiated"`` and **not**
    ``"always"``. The former was reported (#2700) as actively
    misleading: it reads as a guarantee that every ``method=MCP`` row
    carries a session id, when in fact header-less callers are accepted
    and nulled. ``"when_negotiated"`` states the real contract — a
    session id is captured when, and only when, the client negotiated
    one via the handshake. The
    :attr:`~meho_backplane.settings.Settings.mcp_require_session_id`
    knob (``MCP_REQUIRE_SESSION_ID`` env) is **strictly about
    enforcement** — whether a missing header is a ``-32600`` reject
    before dispatch — and does not gate capture.

    Operators can introspect the current mode via
    :func:`~meho_backplane.api.v1.health.authenticated_health` (Task
    G0.14-T6 #1147) so the deploy-time observability story for the
    audit-replay feature gate (G8.2) is a single GET away. To
    distinguish an empty replay forest from an empty history when the
    mode is ``"when_negotiated"``, the REST replay surface additionally
    reports ``excluded_null_session_count`` — the tally of ``method=MCP``
    rows the caller left un-negotiated (#2700).

    Returns ``"enforced"`` when ``MCP_REQUIRE_SESSION_ID=true`` (every
    MCP call must carry a header or the server rejects it before
    dispatch, so capture is effectively guaranteed);
    ``"when_negotiated"`` otherwise (header is captured when the client
    negotiated a session, otherwise ``agent_session_id`` lands as NULL
    and the row is excluded from session walks).

    ``settings`` defaults to :func:`get_settings` (the request-time
    global) so the ``/status`` health surface calls this argless. It is
    accepted explicitly so the pure ``/ready`` features builder
    (:func:`meho_backplane.features.build_features_block`) can resolve
    the same value from the :class:`Settings` snapshot it already holds,
    without a second global lookup — both surfaces run this one helper,
    so their ``capture_mode`` can never drift (#2700).
    """
    resolved = settings if settings is not None else get_settings()
    return "enforced" if resolved.mcp_require_session_id else "when_negotiated"


#: Lowercase HTTP header name for the MCP session id, used on both the
#: inbound request (read by :func:`_bind_mcp_session_id`) and the
#: outbound ``initialize`` response (set by :func:`_issue_mcp_session_id`).
#: Defining it once keeps the wire spelling consistent and grep-able.
_MCP_SESSION_HEADER: Final[str] = "mcp-session-id"


def _issue_mcp_session_id(response: Response, operator: Operator) -> uuid.UUID:
    """Stamp a fresh ``Mcp-Session-Id`` response header on an ``initialize`` reply.

    Per MCP 2025-06-18 Streamable HTTP §"Session Management" rule 1, a
    server **MAY** assign a session id at initialization by returning
    it in an ``Mcp-Session-Id`` response header on the
    ``InitializeResult``; rule 2 then requires the client to echo that
    id on every subsequent HTTP POST to the MCP endpoint. The handshake
    is therefore strictly **server-driven** — clients do not invent
    session ids, they only relay one the server gave them.

    G0.15-T4 (#1213) closed the regression where MEHO's chain captured
    the inbound header into the structlog contextvar (and from there
    into ``audit_log.agent_session_id``) but never **issued** one to
    begin with. The visible symptom in consumer
    feedback finding 2 was eight Claude Code MCP rows with
    ``agent_session_id: null`` despite ``meho_status`` /
    ``/ready.features.audit_replay`` advertising a populated
    ``capture_mode`` — both surfaces correctly reported the **capture**
    config; nothing populated the column because no client had a
    server-assigned session id to send back. (Both surfaces now render
    that field as ``"when_negotiated"`` on a default deploy via the
    shared :func:`mcp_session_id_capture_mode` helper — #2700 retired
    the misleading ``"always"`` label that read as a guarantee.)

    The issued value is a UUID signed for the login and tenant of
    *operator* (:func:`~meho_backplane.mcp.session_binding.issue_session_id`,
    B-031),
    rendered as the canonical UUID string (the same shape
    :func:`_bind_mcp_session_id` parses on subsequent requests, so the
    round-trip lands cleanly on ``audit_log.agent_session_id``). MEHO
    holds **no stateful session store** — the id exists purely for audit
    correlation, so no registry-side allocation is needed: the server
    assigns + emits + forgets, and the audit-log linkage is the only
    persistence. The signature lets :func:`_bind_mcp_session_id` refuse
    an id that was not given to the calling login in its tenant (rule 3,
    HTTP 404)
    without a session table. The spec's optional terminate-via-DELETE
    flow (rule 5) is out of scope.

    Returns the issued :class:`uuid.UUID` so the caller can mirror it
    into the structlog contextvar — useful for structlog log lines
    emitted from inside the ``initialize`` handler (the handler itself
    writes no audit row, but its log entries get the same
    correlation key the subsequent ``tools/call`` audit rows will
    carry).
    """
    issued = issue_session_id(operator)
    response.headers[_MCP_SESSION_HEADER] = str(issued)
    return issued


def _response_is_jsonrpc_error(response: Response) -> bool:
    """Return ``True`` when *response* carries a JSON-RPC ``error`` envelope.

    JSON-RPC-level errors (parse / invalid-request / method-not-found /
    invalid-params / internal) ride on HTTP 200 by design — the failure
    is encoded inside the body's ``error`` member, not on the HTTP
    status. :func:`mcp_dispatch`'s post-dispatch session-id-issuance
    gate (G0.15-T4 #1213) therefore can't filter on
    ``response.status_code`` alone: a JSON-RPC failure of ``initialize``
    (e.g. an invalid ``protocolVersion`` body) returns HTTP 200 with
    ``error.code``, and the spec wants no session pinned to that
    degenerate exchange.

    The implementation peeks at the rendered body bytes. ``JSONResponse``
    fixes ``response.body`` at construction time (Starlette renders the
    content into bytes in ``JSONResponse.__init__``), so this read is
    safe pre-stream. A non-``JSONResponse`` shape (the spec-driven HTTP
    202 notifications path returns a bare :class:`Response`) carries
    no JSON-RPC envelope and is treated as "not an error" — the caller
    further gates on ``is_notification`` anyway.

    Defensive: any decode failure (truncated body, unexpected encoding)
    is treated as "looks like an error" so the issuance side stays
    fail-closed — a malformed body is not a valid initialize result and
    must not seed a session id either.
    """
    body = getattr(response, "body", None)
    if not body:
        return False
    try:
        envelope = json.loads(body)
    except (ValueError, TypeError):
        return True
    return isinstance(envelope, dict) and "error" in envelope


def _bind_mcp_session_id(
    request: Request,
    payload: dict[str, Any],
    operator: Operator,
) -> JSONResponse | None:
    """Capture the ``Mcp-Session-Id`` header into a structlog contextvar.

    Per the MCP 2025-06-18 Streamable HTTP transport §"Session
    Management", a server MAY assign a session id at ``initialize`` time
    that the client echoes in the ``Mcp-Session-Id`` header on every
    later request. MEHO runs no stateful session store in v0.2 — it
    only needs the id for **audit correlation** so per-session replay
    (``meho audit replay <session-id>``, G8.2) can reconstruct one
    agent's full operation trace. The header is bound as a structlog
    contextvar (stored as the canonical UUID string, mirroring how
    :func:`~meho_backplane.targets.resolver.resolve_target` binds
    ``target_id``); :func:`~meho_backplane.mcp.audit.write_mcp_audit_row`
    reads it back and writes ``audit_log.agent_session_id``. The
    contextvar propagates down the request's async call chain, so the
    write picks it up without threading the value through every handler
    signature.

    **Capture is independent of enforcement (G0.14-T6 #1147).** Capture
    fires whenever the client sent a parseable UUID header, regardless
    of :attr:`~meho_backplane.settings.Settings.mcp_require_session_id`.
    Enforcement — the missing-header reject — is the only behaviour
    that env var gates. This split lets G8.2 audit-replay light up
    automatically on any deploy whose MCP clients include the header
    (Claude Code does, by default) without operators having to flip a
    second env var.

    Resolution rules:

    * Present and a parseable UUID that the server gave to this login in
      this tenant (*operator*) → bind that id.
    * Present and a parseable UUID that the server did not give to this
      login in this tenant (B-031) → HTTP 404 with a JSON-RPC ``-32600`` body, before
      dispatch, per MCP 2025-06-18 §"Session Management" rule 3: the
      client starts a new session with ``initialize``. Without this a
      caller could send the session id of another person and its calls
      would show up in that person's audit replay.
    * Present but not a UUID → don't bind. A non-UUID id can't go in
      the ``uuid`` column, and a malformed *client* header must not
      500 the call (the client is in the wrong, not the server). The
      audit row's ``agent_session_id`` lands as NULL — same as a row
      from a client that never sent the header. A warning is logged so
      the malformation is observable in structlog.
    * Absent / empty → don't bind. The row's ``agent_session_id``
      lands as NULL. The G8.2 replay route's session walk treats NULLs
      as "not part of any session", which is correct for a call from a
      stateless client.

    When :attr:`~meho_backplane.settings.Settings.mcp_require_session_id`
    is ``True`` (``MCP_REQUIRE_SESSION_ID`` env), a missing/empty header
    short-circuits to a JSON-RPC ``-32600`` Invalid Request **before**
    dispatch, mirroring the early-return shape of
    :func:`_validate_protocol_version_header`. A present-but-malformed
    header is *not* a rejection in require-mode: the client did send a
    session id (just a malformed one), so the require-a-session
    contract is satisfied at the transport layer; the audit row gets a
    NULL ``agent_session_id`` the same way it does in the default
    capture-only mode, and the structured warning lets the operator
    see which client is misbehaving.

    Returns ``None`` on the OK path (contextvar bound or deliberately
    unbound); a :class:`JSONResponse` (HTTP 200 + JSON-RPC ``-32600``
    envelope) on the require-mode rejection, or HTTP 404 for a session
    id of another login, so the caller can early-return it before any
    audit row is written.
    """
    session_header = request.headers.get("mcp-session-id")
    has_header = session_header is not None and session_header != ""

    if not has_header and get_settings().mcp_require_session_id:
        _log.warning("mcp_session_id_required_but_missing")
        return _error_response(
            _coerce_request_id(payload),
            INVALID_REQUEST,
            "invalid request: Mcp-Session-Id header is required",
        )

    if not has_header:
        return None

    try:
        session_id = uuid.UUID(session_header)
    except ValueError:
        _log.warning("mcp_malformed_session_id", header="malformed")
        return None

    if not session_id_belongs_to(session_id, operator):
        _log.warning("mcp_session_id_not_issued_to_caller")
        return _error_response(
            _coerce_request_id(payload),
            INVALID_REQUEST,
            "unknown session: this Mcp-Session-Id was not given to your login "
            "in this tenant; start a new session with initialize",
            status_code=404,
        )

    structlog.contextvars.bind_contextvars(mcp_session_id=str(session_id))
    return None


def _build_success_response(
    request_id: JsonRpcId,
    result: _McpHandlerResult,
) -> Response:
    """Wrap a successful handler result in the JSON-RPC response envelope.

    Three handler return shapes are accepted: a :class:`BaseModel` (dumped
    with ``exclude_none=True`` so optional MCP fields like
    ``InitializeResponse.instructions`` are omitted), a plain ``dict``
    (used verbatim), and any other shape — which is treated as a handler
    bug and converted to INTERNAL_ERROR. The else-arm is load-bearing
    for the non-notification contract: returning ``None`` from a
    request-shaped handler would otherwise emit a wire-broken envelope
    that fails the spec's exactly-one-of(result, error) invariant.
    """
    if isinstance(result, BaseModel):
        result_body: dict[str, Any] = result.model_dump(mode="json", exclude_none=True)
    elif isinstance(result, dict):
        result_body = result
    else:
        return _error_response(
            request_id,
            INTERNAL_ERROR,
            "handler returned no result for a non-notification request",
        )
    response = JsonRpcResponse(id=request_id, result=result_body)
    return JSONResponse(content=_serialize_response(response))


async def _dispatch_no_store(
    jrpc: JsonRpcRequest,
    is_notification: bool,
    operator: Operator,
) -> Response:
    """Run :func:`_dispatch_to_handler`; a revealed secret value is never cached.

    A tool whose answer carries a revealed secret value marks it inside
    :func:`~meho_backplane.no_store.answer_scope`; that answer then says
    ``Cache-Control: no-store`` (:mod:`meho_backplane.no_store`).
    """
    with answer_scope() as mark:
        response = await _dispatch_to_handler(jrpc, is_notification, operator)
    return set_no_store(response) if mark.holds_secret else response


async def _dispatch_to_handler(
    jrpc: JsonRpcRequest,
    is_notification: bool,
    operator: Operator,
) -> Response:
    """Look up and run the handler; map handler outcomes to wire responses.

    The MCP transport spec at §"Sending Messages to the Server" splits
    the notification response shape: "If the server accepts the input,
    the server MUST return HTTP status code 202" vs. "If the server
    cannot accept the input, it MUST return an HTTP error status code."
    The phrase "cannot accept" is intentionally narrow — it refers to
    *transport-level* rejection (malformed envelope, bad JSON, batch
    arrays, unsupported protocol version), not "the handler's logic
    couldn't process this notification." Spec language treats
    application-level failures of a notification as the server's problem
    to log, not the client's to fix (the client cannot retry a
    notification without violating §4.1.2). Every post-envelope
    notification arm here therefore returns HTTP 202 and logs the
    failure for operator triage — the transport-level rejections in
    :func:`_parse_request_body`,
    :class:`JsonRpcRequest.model_validate`, and
    :func:`_validate_protocol_version_header` already flip the status
    to HTTP 4xx because they run *before* the notification/request
    split.
    """
    handler = _DISPATCH.get(jrpc.method)
    if handler is None:
        if is_notification:
            _log.warning("mcp_unknown_notification", method=jrpc.method)
            return Response(status_code=202)
        return _error_response(
            jrpc.id,
            METHOD_NOT_FOUND,
            f"method not found: {jrpc.method}",
        )

    try:
        result = await handler(operator, jrpc.params)
    except McpInvalidParamsError as exc:
        if is_notification:
            _log.warning(
                "mcp_notification_invalid_params",
                method=jrpc.method,
                error=str(exc),
            )
            return Response(status_code=202)
        return _error_response(jrpc.id, INVALID_PARAMS, str(exc), data=exc.data)
    except McpRateLimitedError as exc:
        # A handler-classified rate-limit refusal: the JSON-RPC analogue
        # of HTTP 429. Surface the ``-32000`` implementation-defined
        # server-error code with the structured ``error.data`` (limit /
        # window / retry-after) so the caller can back off precisely.
        # A rejected announce is a fail-loud refusal, so the notification
        # arm never applies (announce is a request, not a notification).
        _log.warning("mcp_rate_limited", method=jrpc.method, error=str(exc))
        if is_notification:
            return Response(status_code=202)
        return _error_response(jrpc.id, RATE_LIMITED, str(exc), data=exc.data)
    except McpInternalError as exc:
        # A handler-classified server-side fault: keep the -32603 code but
        # surface its structured ``error.data`` + verbatim message (the
        # ask_docs per-leg answer envelope, #1918) instead of the opaque
        # ``internal error: <ClassName>``. The breadcrumb log still fires.
        _log.warning("mcp_handler_internal_error", method=jrpc.method, error=str(exc))
        if is_notification:
            return Response(status_code=202)
        return _error_response(jrpc.id, INTERNAL_ERROR, str(exc), data=exc.data)
    except Exception as exc:
        _log.exception("mcp_handler_error", method=jrpc.method)
        if is_notification:
            return Response(status_code=202)
        return _error_response(
            jrpc.id,
            INTERNAL_ERROR,
            f"internal error: {type(exc).__name__}",
        )

    if is_notification:
        return Response(status_code=202)
    return _build_success_response(jrpc.id, result)


#: Audit projection of each JSON-RPC error code onto an HTTP status. Used
#: for the request usage outcome (#3734) when the error never reached a
#: handler's audit writer; see :func:`_note_request_usage_outcome`.
_JSONRPC_ERROR_STATUS: Final[dict[int, int]] = {
    PARSE_ERROR: 400,
    INVALID_REQUEST: 400,
    METHOD_NOT_FOUND: 404,
    INVALID_PARAMS: 400,
    RATE_LIMITED: 429,
    INTERNAL_ERROR: 500,
}


def _jsonrpc_error_code(response: Response) -> int | None:
    """Return the ``error.code`` of a JSON-RPC error envelope, else ``None``.

    Reads the rendered body like :func:`_response_is_jsonrpc_error`. A bare
    :class:`Response` (the HTTP 202 notification arm) has no envelope.
    """
    body = getattr(response, "body", None)
    if not body:
        return None
    try:
        envelope = json.loads(body)
    except (ValueError, TypeError):
        return None
    error = envelope.get("error") if isinstance(envelope, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, int) else None


def _note_request_usage_outcome(response: Response) -> None:
    """Give the request usage boundary the status a JSON-RPC error stands for.

    MCP answers HTTP 200 for a parse error, an unknown method, invalid
    params, a rate-limited ``initialize`` and an internal error. Only
    ``tools/call`` and ``resources/read`` record a projected status through
    the audit writer, so without this step every other failure would be
    counted as ``ok`` (#3734). A status a handler already recorded wins;
    an HTTP error status is recorded by the middleware's ``send`` wrapper.
    """
    if not (200 <= response.status_code < 300):
        return
    code = _jsonrpc_error_code(response)
    if code is None:
        return
    note_request_fallback_status(_JSONRPC_ERROR_STATUS.get(code, 500))


async def _until_answer_sent() -> AsyncIterator[AsyncExitStack[bool | None]]:
    """Give the route a stack of blocks that stay open until the answer is sent.

    FastAPI ends a ``scope="request"`` dependency after it sent the response.
    """
    async with AsyncExitStack() as stack:
        yield stack


@router.post("")
async def mcp_dispatch(
    request: Request,
    operator: Operator = Depends(verify_mcp_jwt_and_bind),
    until_sent: AsyncExitStack[bool | None] = Depends(_until_answer_sent, scope="request"),
) -> Response:
    """Dispatch a single JSON-RPC 2.0 request or notification.

    The Streamable HTTP body contract (§"Sending Messages to the Server"):

    * Input is a JSON object — batch arrays are unsupported in T1.
    * On a *request* (id present): return 200 + single JSON envelope.
    * On a *notification* (id absent, or method prefix
      ``notifications/``): return 202 with no body, regardless of
      whether the handler errored — JSON-RPC §4.1.2 forbids replying.

    Authentication (G0.5-T2, #247): every request to this route MUST
    carry a Bearer token whose ``aud`` claim equals the canonical MCP
    resource URI per RFC 8707 §2. Validation runs as a FastAPI
    dependency before the body is parsed, so a missing or invalid
    token short-circuits to 401 + ``WWW-Authenticate: Bearer
    resource_metadata=...`` per RFC 9728 §5.1 — the dispatch pipeline
    never sees an unauthenticated request. The :class:`Operator` is
    injected into this handler for downstream use even though T2
    itself doesn't consume the identity beyond the contextvar binding
    side effect; T3 / T4 / T5 will pull tenant / role data off it.

    The function is the orchestrator only; each phase of the dispatch
    pipeline lives in its own helper so the per-phase contract is grep-
    able and the cognitive complexity stays under the project's
    SonarCloud threshold:

    * :func:`_read_body_capped` — bounded body read; over-cap payloads
      are refused with HTTP 413 before any parsing.
    * :func:`_parse_request_body` — body → ``dict`` or transport error.
    * :func:`JsonRpcRequest.model_validate` + :func:`_coerce_request_id`
      — envelope shape validation.
    * :func:`_validate_protocol_version_header` — spec §"Protocol
      Version Header" enforcement.
    * :func:`_dispatch_to_handler` — handler lookup + execution + error
      mapping.
    * :func:`_note_request_usage_outcome` — records the outcome of a
      JSON-RPC error envelope for request usage (#3734), after every
      arm above has produced its response.

    GET requests on this path automatically return HTTP 405 (FastAPI's
    default for an unmatched method) which satisfies the spec's
    fallback when the server does not implement the GET-opens-SSE
    branch of the Streamable HTTP transport.
    """
    response = await _dispatch_mcp_request(request, operator, until_sent)
    _note_request_usage_outcome(response)
    return response


def _apply_url_options(request: Request, operator: Operator) -> Operator | JSONResponse:
    """Return *operator* with the session's choices from the MCP URL, or a 400 error.

    Tool profile (#4172): ``?profile=<name>``. Short tool texts for this
    session only (#6293): ``?texts=short``. Each result once, in
    ``structuredContent`` (#4716): ``?results=structured``. An unknown value is a bad URL,
    refused before the body is read, so a typo is never quietly ignored.
    The usage event of the request names the short texts choice, so it is
    on record also when no audit row is written.

    Profile token (#6099): a token with the ``mcp_profile`` claim works only
    when ``?profile=`` names the same profile. Any other URL gets 403, not
    401, so the client does not start a new login for it.
    """
    try:
        profile = parse_tool_profile(request.query_params.getlist("profile"))
        short_texts = parse_tool_texts(request.query_params.getlist("texts"))
        structured_results = parse_tool_results(request.query_params.getlist("results"))
    except (UnknownToolProfileError, UnknownToolTextsError, UnknownToolResultsError) as exc:
        return _error_response(None, INVALID_REQUEST, str(exc), status_code=400)
    if operator.mcp_profile_claim is not None and profile != operator.mcp_profile_claim:
        _log.warning(
            "mcp_profile_token_url_mismatch",
            operator_sub=operator.sub,
            token_profile=operator.mcp_profile_claim,
            url_profile=profile,
        )
        return _error_response(
            None,
            INVALID_REQUEST,
            f"forbidden: this login is only for the {operator.mcp_profile_claim!r} "
            f"tool profile. Connect to /mcp?profile={operator.mcp_profile_claim}.",
            status_code=403,
        )
    update: dict[str, Any] = {}
    if profile is not None:
        update["mcp_tool_profile"] = profile
    if short_texts:
        update["mcp_short_tool_texts"] = True
        note_request_tool_texts(SHORT_TEXTS_VALUE)
    if structured_results:
        update["mcp_structured_results"] = True
    return operator.model_copy(update=update) if update else operator


async def _dispatch_mcp_request(
    request: Request, operator: Operator, until_sent: AsyncExitStack[bool | None]
) -> Response:
    """Run the dispatch pipeline described on :func:`mcp_dispatch`."""
    # ``operator`` flows through to handlers — T3 registry handlers
    # use it for RBAC filtering on tools/list / resources/templates/list
    # and for the call-time role re-check on tools/call / resources/read.
    # Built-in lifecycle handlers (initialize, ping, notifications/
    # initialized) accept the parameter but don't read it.
    session_operator = _apply_url_options(request, operator)
    if isinstance(session_operator, JSONResponse):
        return session_operator
    operator = session_operator
    raw_body = await _read_body_capped(request)
    if isinstance(raw_body, JSONResponse):
        return raw_body
    parsed = _parse_request_body(raw_body)
    if isinstance(parsed, JSONResponse):
        return parsed
    payload = parsed

    try:
        jrpc = JsonRpcRequest.model_validate(payload)
    except ValidationError as exc:
        return _error_response(
            _coerce_request_id(payload),
            INVALID_REQUEST,
            f"invalid request: {exc.error_count()} validation error(s)",
        )

    protocol_error = _validate_protocol_version_header(request, jrpc.method, payload)
    # Capture the Mcp-Session-Id header (G8.2-T2 #1010 + G0.14-T6 #1147
    # decouple) so the audit writer can correlate every row of this
    # call to one agent session. Capture-if-present is unconditional;
    # MCP_REQUIRE_SESSION_ID only gates the missing-header reject
    # (-32600 before any dispatch). Bound for both requests and
    # notifications — notifications still write audit rows downstream.
    # Bound before the watcher starts: its task copies the log context
    # then, so its log line carries the session id.
    session_error = (
        _bind_mcp_session_id(request, payload, operator) if protocol_error is None else None
    )

    # #3696: the body is fully read here, so the watcher can notice a
    # caller that disconnects. It watches until the answer is sent, also
    # when the answer is one of the refusals.
    await until_sent.enter_async_context(_watch_call(request, jrpc))
    refusal = protocol_error or session_error
    response: Response = (
        refusal if refusal is not None else await _dispatch_parsed(request, jrpc, payload, operator)
    )
    # After the send the server reports a disconnect for every answer, so
    # the watcher must see a disconnect from before the send now.
    await let_watcher_see_disconnect(request)
    return response


async def _dispatch_parsed(
    request: Request, jrpc: JsonRpcRequest, payload: dict[str, Any], operator: Operator
) -> Response:
    """Run the handler of a checked request and return the answer."""
    # Notification detection: JSON-RPC §4.1.2 says a notification is a
    # request without an ``id`` member. Pydantic-side, ``jrpc.id``
    # collapses absent and explicit-null to ``None`` (spec discourages
    # the latter); the raw dict tells us which form arrived. The
    # method-prefix relaxation handles buggy clients that send a
    # ``notifications/*`` method with an id — the method semantics
    # are spec-defined as notification-only, so the server treats it
    # as such regardless of the envelope's id field.
    is_notification = "id" not in payload or jrpc.method.startswith("notifications/")
    # #5239: a session with no current tenant may only start the
    # connection and call meho_status.
    if not allowed_without_tenant(operator, jrpc.method, jrpc.params):
        if is_notification:
            return Response(status_code=202)
        return _error_response(jrpc.id, INVALID_REQUEST, tenant_not_chosen_detail(operator))
    # The MCP client name for the rows of a personal agent.
    await bind_tool_name(jrpc.method, jrpc.params, operator)
    # Request usage (#3734): label this request with its JSON-RPC method.
    # ``tools/call`` / ``resources/read`` narrow it to the tool or the
    # resource template once the handler has matched one. An unregistered
    # method is not in the route catalog, so it is stored as unmatched.
    note_request_route(f"method:{jrpc.method}")
    response = await _dispatch_no_store(jrpc, is_notification, operator)
    issued = _maybe_issue_initialize_session_id(
        request, jrpc.method, is_notification, response, operator
    )
    return await _audit_session_open(request, jrpc, operator, response, issued=issued)


@asynccontextmanager
async def _watch_call(request: Request, jrpc: JsonRpcRequest) -> AsyncIterator[None]:
    """Watch the caller while the block runs; log a call that gets no answer.

    The block covers the handler, the steps after it and the sending of the
    answer. The log line ``mcp_call_ended_without_answer`` is written once
    when the call is cancelled, or when it ends after the caller has already
    gone. A cancel is raised again after the log line.
    """
    async with watch_caller(request.receive):
        cancelled = False
        try:
            yield
        except asyncio.CancelledError:
            cancelled = True
            raise
        finally:
            # No await between the end of the send and this check: the
            # server also reports a disconnect once the answer is complete.
            if caller_gone_at() is not None:
                _log_call_without_answer(request, jrpc, "caller_gone")
            elif cancelled:
                _log_call_without_answer(request, jrpc, "cancelled")


def _log_call_without_answer(request: Request, jrpc: JsonRpcRequest, reason: str) -> None:
    """Write the one log line for an MCP call that ended with no answer sent."""
    params = jrpc.params or {}
    tool = params.get("name") if jrpc.method == "tools/call" else None
    # ``initialize`` carries no id yet; the id it was given is in the log context.
    session_id = request.headers.get(
        _MCP_SESSION_HEADER
    ) or structlog.contextvars.get_contextvars().get("mcp_session_id")
    short_id = session_id[:8] if session_id else None
    # The logger is resolved per call, so a test can capture the line.
    structlog.get_logger().warning(
        "mcp_call_ended_without_answer",
        session=short_id,
        # Wins over the full id that the log context would add to this line.
        mcp_session_id=short_id,
        method=jrpc.method,
        tool=tool if isinstance(tool, str) else None,
        reason=reason,
    )


async def _audit_session_open(
    request: Request,
    jrpc: JsonRpcRequest,
    operator: Operator,
    response: Response,
    *,
    issued: uuid.UUID | None,
) -> Response:
    """Write the ``mcp.session_open`` row of a new session, or fail the ``initialize``.

    The row is written when this ``initialize`` got a new session id
    (*issued*, #6209) and the session has a chosen tenant; otherwise
    *response* is returned as it is. The row keeps the MCP client name
    (:mod:`~meho_backplane.mcp.caller_tool`). The row commits before the
    response returns. If the write fails, the client gets a JSON-RPC
    internal error with no session id, as for every other MCP audit write.

    A login with several tenants can get a session id before it chooses a
    tenant (#5239). Such a session writes no row: its tenant fields hold
    only a placeholder, and no audit row may name it.
    """
    if issued is None or not operator.tenant_chosen:
        return response
    if not (get_settings().audit_client_identity or caller_record_on()):
        return response
    client_info = (jrpc.params or {}).get("clientInfo")
    try:
        await write_mcp_session_open_row(
            operator=operator,
            client_info=client_info if isinstance(client_info, dict) else {},
            user_agent=request.headers.get("user-agent"),
        )
    except Exception as exc:
        _log.exception("mcp_session_open_audit_failed")
        structlog.contextvars.unbind_contextvars("mcp_session_id")
        return _error_response(jrpc.id, INTERNAL_ERROR, f"internal error: {type(exc).__name__}")
    return response


def _maybe_issue_initialize_session_id(
    request: Request,
    method: str,
    is_notification: bool,
    response: Response,
    operator: Operator,
) -> uuid.UUID | None:
    """Stamp an ``Mcp-Session-Id`` response header on a successful initialize.

    G0.15-T4 (#1213): closes the regression on the v0.7.0 release-body's
    G0.14-T6 #1147 promise — the capture chain (header → contextvar →
    ``audit_log.agent_session_id``) already worked; what was missing is
    the **issuance** half, since MCP 2025-06-18 Streamable HTTP
    §"Session Management" rule 2 says clients only emit the header when
    the server first sent one. Gates:

    * Method is ``initialize`` and it's a *request*, not a notification
      — the spec scopes session assignment to the handshake exchange.
    * Response is HTTP 2xx **and** the JSON-RPC envelope has no
      ``error`` member — a failed initialize (transport-level reject or
      JSON-RPC ``error``) must not leak a session id, since the spec
      wants the id pinned to a real session, not a degenerate one.
    * The client did not already send an ``Mcp-Session-Id`` header
      inbound — a resume where the client carries an id it was given
      before is accepted (:func:`_bind_mcp_session_id` already refused an
      id of another login), and we do not overwrite the client's
      correlation key on the response.

    On the success path the issued id is also bound into structlog
    contextvars so any post-issue log line in the same async task
    (e.g. the ``request_completed`` log from
    :class:`~meho_backplane.middleware.RequestContextMiddleware`)
    carries the same correlation key the client will echo on the next
    request. With ``AUDIT_CLIENT_IDENTITY`` on, the caller also writes
    one ``mcp.session_open`` audit row for the issued id
    (:func:`_audit_session_open`, #6209); otherwise ``initialize`` writes
    no audit row. See :func:`_issue_mcp_session_id` for the issuance
    contract.

    Returns the issued id, or ``None`` when no id was issued.
    """
    if method != "initialize" or is_notification:
        return None
    if not (200 <= response.status_code < 300):
        return None
    if _response_is_jsonrpc_error(response):
        return None
    if request.headers.get(_MCP_SESSION_HEADER) not in (None, ""):
        return None
    issued = _issue_mcp_session_id(response, operator)
    structlog.contextvars.bind_contextvars(mcp_session_id=str(issued))
    return issued
