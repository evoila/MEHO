# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# code-quality-allow: file-size — the JSON-RPC envelope dispatcher for the
# whole MCP surface (tools/call, resources/read, audit, event publish). It
# was already well over the 600-line limit on main (two oversized handlers
# inside carry their own per-function allows); #1625 only removed the
# now-dead deprecated-alias breadcrumb. Splitting the dispatcher is a
# behaviour-preserving refactor out of scope for an alias-removal task.

"""JSON-RPC method handlers for the registry-backed MCP surface (G0.5-T3).

This module wires the registry primitives in
:mod:`meho_backplane.mcp.registry` to five JSON-RPC methods on the
``/mcp`` route, registering each via
:func:`~meho_backplane.mcp.server.register_method` at import time:

* ``tools/list`` — :func:`handle_tools_list`. Returns the RBAC-filtered
  tool list per MCP 2025-06-18 §Listing Tools.
* ``tools/call`` — :func:`handle_tools_call`. Validates arguments
  against the tool's ``inputSchema`` (jsonschema), dispatches to the
  registered handler, packs the result into the MCP ``content`` array
  (plus ``structuredContent`` for tools declaring an ``outputSchema``,
  #2774).
* ``resources/list`` — :func:`handle_resources_list`. Returns the
  list of concrete (non-templated) resources. v0.2 ships only templated
  resources, so this always returns an empty list — present for spec
  conformance.
* ``resources/templates/list`` —
  :func:`handle_resources_templates_list`. Returns the RBAC-filtered
  resource-template list per MCP 2025-06-18 §Resource Templates. This
  is where every v0.2 resource surfaces.
* ``resources/read`` — :func:`handle_resources_read`. Matches the
  requested URI against the registered templates, dispatches, packs
  the result into the MCP ``contents`` array. An unmatched URI is
  surfaced today as ``-32602`` "Invalid params" via
  :class:`McpInvalidParamsError`; the spec-correct ``-32002`` "Resource
  not found" mapping is recorded as a follow-up and discussed in
  :func:`handle_resources_read`'s own docstring.

Why ``resources/list`` and ``resources/templates/list`` are separate
====================================================================

The MCP 2025-06-18 spec defines two distinct list methods:

* ``resources/list`` returns ``Resource`` objects — items with a
  concrete ``uri`` field. Clients display them as a flat selectable
  list.
* ``resources/templates/list`` returns ``ResourceTemplate`` objects —
  items with a ``uriTemplate`` field carrying RFC 6570 ``{var}``
  placeholders. Clients render these as parameterised lookups, often
  with an auto-completion UI for the variables.

Issue #248's body conflated the two, asking for ``resources/list`` to
return the registered (templated) resources. Implementing per spec
instead is the right call: spec-conforming clients (MCP Inspector,
Claude Desktop) call ``resources/templates/list`` for templates and
``resources/list`` for concrete URIs; conflating them would break
client UIs that branch on the response shape. The cost is one extra
method handler; the benefit is full spec conformance.

RBAC + input validation
=======================

Tool inputs are validated against the tool's ``inputSchema`` via the
:mod:`jsonschema` library; a schema violation surfaces as JSON-RPC
``-32602`` "Invalid params" through
:class:`~meho_backplane.mcp.server.McpInvalidParamsError`. The RBAC
filter on ``tools/list`` and ``resources/templates/list`` is delegated
to :func:`~meho_backplane.mcp.registry.all_tools_for` /
:func:`~meho_backplane.mcp.registry.all_resource_templates_for`. The
RBAC enforcement on ``tools/call`` / ``resources/read`` is a *second*
check, gating the actual invocation — listing the tool does not by
itself authorise calling it. (A future polish would compute the
filter once and cache it per-request; v0.2 calls the filter twice and
that's fine.)
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Final, Literal

import jsonschema
import structlog

from meho_backplane.audit_cutover import (
    close_classified_record_scope,
    mcp_tool_is_routine,
    open_classified_record_scope,
    wrapper_row_class,
)
from meho_backplane.auth.operator import Operator
from meho_backplane.broadcast import compute_effective_broadcast_detail
from meho_backplane.broadcast.events import resolve_op_class
from meho_backplane.connectors.result_handle_store import (
    result_profile_scope,
    result_profile_var,
)
from meho_backplane.db.models import AuditEventClass
from meho_backplane.input_refusal import refusal_text
from meho_backplane.mcp.audit import write_mcp_audit_row
from meho_backplane.mcp.human_only import human_only_remediation
from meho_backplane.mcp.profiles import (
    profile_admits,
    profile_admits_connector,
    profile_connectors,
)
from meho_backplane.mcp.registry import (
    ResourceTemplateDefinition,
    ToolDefinition,
    addon_family_active,
    all_listed_resources_for,
    all_resource_templates_for,
    all_tools_for,
    capability_satisfied,
    get_resource_for_uri,
    get_tool,
    has_addon_gated_tools,
    plain_role_refusal,
    redacted_audit_uri,
    role_at_least,
    surface_visible,
    tool_for_settings,
    tool_role_gate_met,
    tool_role_refusal,
    tool_surface,
    tool_visible_for_settings,
)
from meho_backplane.mcp.server import (
    McpExecutionFailedError,
    McpInvalidParamsError,
    McpPermissionDeniedError,
    register_method,
)
from meho_backplane.mcp.short_texts import SHORT_TEXTS_VALUE
from meho_backplane.mcp.tenant_gate import STATUS_TOOL
from meho_backplane.operations._errors import status_code_for_result
from meho_backplane.operations._validate import compute_audit_params_hash
from meho_backplane.operations.delivery_budget import tool_result_text
from meho_backplane.operations.op_class_of import (
    SECRET_CLASSES,
    RanOpClass,
    lookup_secret_op_class,
    lookup_secret_op_class_any_version,
    ran_op_class_var,
)
from meho_backplane.request_usage.collector import (
    current_request_id,
    note_request_route,
    note_request_status,
)
from meho_backplane.targets.caller_view import caller_view

__all__ = [
    "handle_resources_list",
    "handle_resources_read",
    "handle_resources_templates_list",
    "handle_tools_call",
    "handle_tools_list",
]

_log = structlog.get_logger(__name__)


#: Tools whose handler returns an ``OperationResult`` envelope. For these
#: the tool boundary reports ``isError`` from the envelope ``status``
#: (MCP 2025-06-18 §Tools/Error Handling: a caught business or API failure
#: is a tool execution error, ``isError: true``). Every other tool keeps
#: ``isError: false``.
_OPERATION_RESULT_TOOLS: Final[frozenset[str]] = frozenset({"call_operation", "preview_operation"})

#: Envelope statuses that are tool execution errors. ``awaiting_approval``
#: is not in the set: a call that waits for approval is a successful,
#: audited hand-off, not a failure, and must not be retried.
_ERROR_STATUSES: Final[frozenset[str]] = frozenset({"error", "denied", "rate_limited"})


def _tool_result_is_error(name: str, result: dict[str, Any]) -> bool:
    """Return the MCP ``isError`` flag for a handler's result."""
    return name in _OPERATION_RESULT_TOOLS and result.get("status") in _ERROR_STATUSES


#: ``error_code`` values that mean the operation or connector was not found.
_NOT_FOUND_ERROR_CODES: Final[frozenset[str]] = frozenset({"unknown_op", "unknown_connector"})


def _operation_result_audit(name: str, result: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Return the audit ``status_code`` and payload fields for a handler's result (#4751).

    A call that fails before any operation runs (unknown op, unknown
    connector, bad params) writes no operation row, so the tool-call row
    is its only record. That row follows the same rule as ``isError``:
    ``error`` is ``404`` when the op or connector was not found and
    ``400`` otherwise, ``denied`` is ``403``, ``rate_limited`` is ``429``.
    An ``error`` that carries an ``audit_id`` comes from a call that did
    run; the dispatcher wrote its own row with ``500``, so the tool-call
    row says ``500`` too. Every other status, and every other tool, keeps
    ``200``. The payload fields carry the result status and the
    ``extras.error_code``, so a query can filter on them.
    """
    if name not in _OPERATION_RESULT_TOOLS:
        return 200, {}
    status = result.get("status")
    extras = result.get("extras")
    error_code = extras.get("error_code") if isinstance(extras, dict) else None
    fields: dict[str, Any] = {"result_status": status}
    if isinstance(error_code, str):
        fields["error_code"] = error_code
    if status == "denied":
        return 403, fields
    if status == "rate_limited":
        return 429, fields
    if status == "error":
        if result.get("audit_id") is not None:
            return status_code_for_result("error"), fields
        return (404 if error_code in _NOT_FOUND_ERROR_CODES else 400), fields
    return 200, fields


def _drop_empty_optional_text(arguments: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    """Return *arguments* without top-level optional values that are empty or blank text.

    A key the schema lists in its top-level ``required`` stays, so an
    empty required field is still refused by the schema check.
    """
    required = set(schema.get("required", ()))
    return {
        key: value
        for key, value in arguments.items()
        if key in required or not (isinstance(value, str) and not value.strip())
    }


#: MCP-defined error code for "Resource not found" per spec
#: §Resources/Error Handling. Distinct from the generic JSON-RPC
#: ``METHOD_NOT_FOUND`` because ``resources/read`` is the method that
#: succeeded — it's the *resource URI* that didn't resolve. Clients use
#: this code to distinguish "I tried to read a resource that doesn't
#: exist" from "I called a method the server doesn't support".
_RESOURCE_NOT_FOUND: int = -32002


def _read_mcp_broadcast_detail(raw_params: dict[str, Any]) -> Literal["full"] | None:
    """Pull ``_meta.broadcast_detail`` out of an MCP method's ``params``.

    G6.3-T3 (#380): MCP spec §Common/Utilities/_meta blesses ``_meta``
    as the per-call metadata envelope. An operator opts into full
    detail on a sensitive-class tool call (e.g. ``vault.kv.read``) by
    sending::

        {
          "method": "tools/call",
          "params": {
            "name": "vault.kv.read",
            "arguments": {"path": "secret/foo"},
            "_meta": {"broadcast_detail": "full"}
          }
        }

    Opt-in only -- per Initiative #376 DoD, only ``"full"`` is honored.
    Any other value (including ``"aggregate"``, which would be a
    "weaken via channel" request) is logged at ``info`` level under
    ``mcp_broadcast_detail_invalid_meta`` and dropped silently -- the
    request still succeeds and the broadcast uses the default detail.

    Defensive accessors: a malformed ``_meta`` (not a dict, missing
    entirely, contains the key with a wrong-type value) returns
    ``None`` without raising, so a benign client mistake never becomes
    an operation failure.

    Returns ``"full"`` when the operator opted in to full detail,
    ``None`` otherwise. MCP path passes this value directly to
    :func:`compute_effective_broadcast_detail` rather than threading
    it through a contextvar -- handlers already pass :class:`Operator`
    explicitly, so a parameter is more idiomatic than the structlog
    contextvar shim the HTTP path uses.
    """
    meta = raw_params.get("_meta")
    if not isinstance(meta, dict):
        return None
    raw = meta.get("broadcast_detail")
    if raw == "full":
        return "full"
    if raw is not None:
        _log.info("mcp_broadcast_detail_invalid_meta", value=raw)
    return None


#: The op id every ``resources/read`` audit row and broadcast event carries.
_RESOURCE_READ_OP_ID: Final[str] = "mcp.resource.read"


# ---------------------------------------------------------------------------
# tools/list + tools/call
# ---------------------------------------------------------------------------


async def _active_addon_families(operator: Operator) -> frozenset[str]:
    """Resolve the meta-tool families a paired, healthy add-on activates.

    The per-request bridge from the add-on capability plane
    (:class:`~meho_backplane.operations.addon_capability.AddonCapabilityService`)
    into the ``required_addon_family`` gate (Initiative #2900, Task #3029). A
    single indexed read scoped to the caller's tenant; empty (fail-closed)
    when nothing is paired. Callers guard on
    :func:`~meho_backplane.mcp.registry.has_addon_gated_tools` (list path) or
    the tool's own ``required_addon_family`` (call path) so the DB round-trip
    only happens when an add-on-gated tool is actually in play.

    The :class:`~meho_backplane.operations.addon_capability.AddonCapabilityService`
    import is function-local: the capability plane transitively pulls in the
    agent / scheduler chain, which re-enters this module at package-import time,
    so a top-level import would be a cycle.
    """
    from meho_backplane.operations.addon_capability import AddonCapabilityService

    return await AddonCapabilityService().active_meta_tool_families(operator.tenant_id)


async def handle_tools_list(
    operator: Operator,
    _params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return tools the operator's role admits, in MCP wire shape.

    No pagination in v0.2 — the registry is small (single-digit tools
    through G0.5-T4, growing into tens through G3+). The MCP spec allows
    a server to return all tools in one response and omit the
    ``nextCursor`` field, which is what this handler does.

    Resolves the tenant's active add-on meta-tool families only when the
    registry actually carries an add-on-gated tool (Task #3029), so the
    common listing stays a pure in-memory registry filter and never pays for
    a DB round-trip it can't use.

    A session with no current tenant (#5239) sees only ``meho_status``.
    """
    if not operator.tenant_chosen:
        status_tool = get_tool(STATUS_TOOL)
        return {"tools": [status_tool[0].to_wire()] if status_tool is not None else []}
    active_families = (
        await _active_addon_families(operator) if has_addon_gated_tools() else frozenset()
    )
    visible = [
        defn.to_wire() for defn in all_tools_for(operator, active_addon_families=active_families)
    ]
    return {"tools": visible}


# code-quality-allow: pre-existing oversized MCP envelope dispatcher (>100
# lines / C901 / PLR0915 on main before #1481); the #1481 audit-status fix
# adds a small except arm, not the size — refactor is out of scope here.
async def handle_tools_call(
    operator: Operator,
    params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Dispatch a ``tools/call`` request to the registered handler.

    Three failure modes:

    * **Unknown tool** → :class:`McpInvalidParamsError` mapping to
      ``-32602``. The MCP spec example for "Unknown tool" uses
      ``-32602`` (see §Tools/Error Handling), distinct from
      ``-32601`` ("Method not found" — used when the JSON-RPC method
      itself doesn't exist). The dispatcher's
      :data:`~meho_backplane.mcp.schemas.METHOD_NOT_FOUND` is correct
      for the latter; this handler raises the former.
    * **Insufficient role** → :class:`McpInvalidParamsError` with a
      ``forbidden`` detail. The RBAC filter on ``tools/list``
      already hides the tool from this operator's listing; reaching
      this branch means the client tried to call a tool it didn't
      see, which is a client bug or an attack. Surface as invalid
      params rather than a 403 — JSON-RPC doesn't have an HTTP-403
      analogue and the spec's audience-binding rule already 401s at
      the transport.
    * **Schema-invalid arguments** → :class:`McpInvalidParamsError`
      via :mod:`jsonschema`. The tool's ``inputSchema`` is the
      contract; a violation is invalid params.

    Handler return value is packed into the MCP ``content`` array as
    a single ``text`` block containing the JSON-serialised dict, per
    spec §Tools/Tool Result. When the tool declares an ``outputSchema``,
    the same dict is additionally emitted as ``structuredContent``
    (#2774): MCP 2025-06-18 §Tools/Output Schema mandates that a tool
    declaring an ``outputSchema`` "MUST return structured results that
    conform to this schema", and Claude's frontend enforces it
    client-side — without the field, every declaring tool hard-fails
    in Claude Desktop with "Tool execution failed" while the server
    logs 200. The text block stays alongside per the spec's
    backwards-compatibility recommendation. Conformance of each
    declaring handler's payload to its schema is machine-checked in
    ``tests/test_mcp_output_schema_conformance.py`` (emission-time in
    tests, not per-request in prod).

    Audit row writing
    -----------------

    Per G0.5-T5 (#250), every ``tools/call`` invocation produces exactly
    one :class:`~meho_backplane.db.models.AuditLog` row via
    :func:`~meho_backplane.mcp.audit.write_mcp_audit_row`. The write
    runs inside the ``finally`` block so the failure paths (unknown
    tool, forbidden, schema-invalid arguments, handler exception) all
    produce an audit row attributing the *attempted* operation —
    matching the chassis :class:`~meho_backplane.audit.AuditMiddleware`
    semantics for HTTP routes. ``status_code`` is the audit-side
    projection of the JSON-RPC outcome (200 / 400 / 403 / 404 / 500)
    so dashboards that group HTTP and MCP traffic on ``status_code``
    see one consistent axis.

    Fail-closed: if the audit write itself raises, the in-flight return
    value (or in-flight exception) is replaced by the audit exception,
    which the dispatcher maps to JSON-RPC ``-32603`` Internal Error.
    The MCP client therefore sees the operation as failed; the audit
    row's absence is the operator's signal to investigate the audit
    layer specifically.
    """
    raw_params = params or {}
    name = raw_params.get("name")
    arguments = raw_params.get("arguments", {})
    request_override = _read_mcp_broadcast_detail(raw_params)
    start = time.monotonic()
    audit_payload: dict[str, Any] = {
        "op_id": name if isinstance(name, str) else "",
        "params_hash": "",
        "op_class": "unknown",
    }
    # #6293: name the session's choice of short tool texts, so a later
    # measurement can tell these sessions apart.
    if operator.mcp_short_tool_texts:
        audit_payload["tool_texts"] = SHORT_TEXTS_VALUE
    status_code = 500
    audit_name = name if isinstance(name, str) and name else "<empty>"
    #: Argument keys the resolved tool keeps off the broadcast feed (#3948).
    broadcast_omit_args: frozenset[str] = frozenset()
    #: The handler itself refused the arguments (the #1481 projection below).
    handler_rejected = False
    record_scope = open_classified_record_scope()
    # The dispatcher notes the class of the row it runs (``call_operation``).
    ran_class = RanOpClass()
    ran_class_token = ran_op_class_var.set(ran_class)
    # The tool says whether its row is the row of an audit query.
    audit_query = False

    try:
        if not isinstance(name, str) or not name:
            status_code = 400
            raise McpInvalidParamsError("tools/call: missing or empty 'name'")
        if not isinstance(arguments, dict):
            status_code = 400
            # A refused call of an audit query tool is still the row of an
            # audit query, so read the tool's flag before refusing.
            audit_query = _visible_tool_audit_query(name, operator)
            raise McpInvalidParamsError("tools/call: 'arguments' must be an object")

        audit_payload["params_hash"] = compute_audit_params_hash(arguments)

        # Human-only surface (#3155): approve / reject / grant-elevate
        # have no MCP path under any claim set — deciding a parked op and
        # elevating an agent grant are human actions (v0.1-spec §7). The
        # check runs *before* the registry lookup so an accidental future
        # re-registration can never make them callable; the remediation
        # string names the operator console / CLI path instead.
        remediation = human_only_remediation(name)
        if remediation is not None:
            status_code = 404
            raise McpInvalidParamsError(remediation)

        entry = get_tool(name)
        if entry is None:
            status_code = 404
            raise McpInvalidParamsError(f"unknown tool: {name!r}")
        defn, handler = entry
        if not tool_visible_for_settings(defn):
            status_code = 404
            raise McpInvalidParamsError(f"unknown tool: {name!r}")
        # The tool as tools/list shows it to this session under the current
        # settings, so the input check below uses the listed schema.
        defn = tool_for_settings(defn, operator)
        audit_query = defn.audit_query
        # Request usage (#3734): label the request with the registered tool.
        note_request_route(f"tool:{name}")
        audit_payload["op_class"] = resolve_op_class(name, defn.op_class)
        broadcast_omit_args = defn.broadcast_omit_args

        # RBAC: the tool's required_role gates *invocation*, not just listing.
        # The list filter already hides tools the operator can't call, but
        # a client that knows the name could try to call anyway.
        if not _operator_meets_required_role(operator, defn):
            _log.warning(
                "mcp_tool_call_forbidden",
                tool=name,
                required=defn.required_role,
                actual=operator.effective_tenant_role,
            )
            status_code = 403
            raise McpInvalidParamsError(
                await _role_refusal_message(name, defn, operator, arguments)
            )

        # Capability gate (G4.5-T1): the tool's required_capability gates
        # invocation too, not just listing. all_tools_for already hides a
        # capability-gated tool the tenant hasn't provisioned, but a
        # client that learned the name out-of-band could still try to
        # call it. Re-check here so knowing the name can't bypass the
        # gate — same 403-projected path as the role re-check above.
        if not capability_satisfied(operator, defn.required_capability):
            _log.warning(
                "mcp_tool_call_capability_forbidden",
                tool=name,
                required_capability=defn.required_capability,
            )
            status_code = 403
            raise McpInvalidParamsError(
                f"forbidden: {name!r} requires an unprovisioned capability",
            )

        # Surface gate (Initiative #3153, #3154): the tool's surface gates
        # invocation too, not just listing. all_tools_for already hides an
        # operator-plane tool from a non-elevated session, but a client
        # that learned the name out-of-band could still try to call it.
        # Re-check here — after the role + capability gates so a
        # role-forbidden call still reports the role reason — so the
        # listing filter is enforced, not cosmetic: knowing the name of an
        # operator-plane tool can't bypass the mcp:admin elevation gate.
        surface = tool_surface(defn)
        if not surface_visible(operator, surface):
            _log.warning(
                "mcp_tool_call_surface_forbidden",
                tool=name,
                surface=surface,
            )
            status_code = 403
            raise McpInvalidParamsError(
                f"forbidden: {name!r} is on the operator surface and requires "
                "an elevated (mcp:admin) MCP session",
            )

        # Tool profile (#4172): a session that named a profile lists only
        # that profile's tools, and a call to another tool is refused, so
        # the smaller list is the real list.
        if not profile_admits(operator.mcp_tool_profile, name):
            _log.warning(
                "mcp_tool_call_profile_forbidden",
                tool=name,
                profile=operator.mcp_tool_profile,
            )
            status_code = 403
            raise McpInvalidParamsError(
                f"forbidden: {name!r} is not in the {operator.mcp_tool_profile!r} "
                "tool profile. Use a tool from your tool list, or connect "
                "without the profile to get the full list.",
                data={"reason": "not_in_profile", "profile": operator.mcp_tool_profile},
            )
        _refuse_connector_outside_profile(operator, name, arguments)

        # Add-on family gate (Initiative #2900, Task #3029): a tool bound to a
        # paired add-on's meta-tool family gates invocation too, not just
        # listing. all_tools_for already hides it while the add-on is
        # unpaired / contract-unhealthy, but a client that learned the name
        # out-of-band could still try to call it. Re-check here — resolving the
        # active family set only for a tool that actually declares the gate, so
        # a non-add-on call never pays the DB round-trip — same 403-projected
        # path as the gates above.
        if defn.required_addon_family is not None:
            active_families = await _active_addon_families(operator)
            if not addon_family_active(active_families, defn.required_addon_family):
                _log.warning(
                    "mcp_tool_call_addon_family_forbidden",
                    tool=name,
                    required_addon_family=defn.required_addon_family,
                )
                status_code = 403
                raise McpInvalidParamsError(
                    f"forbidden: {name!r} requires the {defn.required_addon_family!r} "
                    "add-on to be paired and contract-healthy",
                    data={
                        "reason": "addon_family_inactive",
                        "required_addon_family": defn.required_addon_family,
                    },
                )

        # A read tool that takes no arguments ignores any it is sent
        # (#4137): small models often add junk keys, and a refused call
        # only costs a retry. Tools with arguments and write tools keep
        # the strict check. ``params_hash`` above still covers what was sent.
        if defn.op_class == "read" and not defn.inputSchema.get("properties"):
            arguments = {}

        # Read tools treat an empty optional text argument as "not given"
        # (#4110): small models fill unused filters with "", and a filter
        # on "" silently matches nothing. Required fields keep the check.
        if defn.op_class == "read":
            arguments = _drop_empty_optional_text(arguments, defn.inputSchema)

        # Who-calls check (#5770): a tool that always refuses some callers
        # says so before the input check, so the caller gets the refusal on
        # the first try instead of an input error first.
        if defn.caller_check is not None:
            defn.caller_check(operator)

        # Validate arguments against the tool's inputSchema. ``cls`` is
        # pinned to :class:`jsonschema.Draft202012Validator` to make the
        # "JSON Schema 2020-12" contract called out in :class:`ToolDefinition`
        # load-bearing rather than incidental: jsonschema 4.26 happens to
        # pick the 2020-12 validator as the default when a schema lacks
        # ``$schema``, but the default is the library's "latest known"
        # pointer and would slide forward on a future major bump. Pinning
        # here decouples MEHO's schema dialect from the library's release
        # cadence. ``format_checker`` makes the ``format`` keywords the
        # tool schemas declare (``uuid``, ``date-time``) load-bearing:
        # per JSON Schema 2020-12 ``format`` is annotation-only unless a
        # checker is supplied, so without it a malformed UUID sailed past
        # this gate and blew up inside the handler as a ``-32603``
        # internal error instead of the self-correctable ``-32602``.
        # ``date-time`` assertion requires the ``rfc3339-validator``
        # dependency — jsonschema registers that checker only when the
        # package is importable (a guard test pins the registration).
        # ``jsonschema.validate`` raises ``ValidationError`` on the
        # first failure; we surface it as INVALID_PARAMS, worded by
        # :func:`refusal_text` (the field path and the kind, never the value).
        try:
            jsonschema.validate(
                instance=arguments,
                schema=defn.inputSchema,
                cls=jsonschema.Draft202012Validator,
                format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
            )
        except jsonschema.ValidationError as exc:
            status_code = 400
            raise McpInvalidParamsError(
                f"tools/call {name!r}: arguments failed inputSchema: {refusal_text(exc)}",
            ) from exc

        # #6099: a stored result keeps the session's profile when it has a
        # connector list, so only a session of the same profile reads it.
        profile_token = result_profile_var.set(result_profile_scope(operator.mcp_tool_profile))
        try:
            # The tool reads targets with the view of the caller: the
            # session's profile and nothing outside it.
            with caller_view(operator):
                result = await handler(operator, arguments)
        finally:
            result_profile_var.reset(profile_token)
        status_code, result_fields = _operation_result_audit(name, result)
        audit_payload.update(result_fields)

        # MCP §Tool Result: every successful tools/call response carries a
        # ``content`` array — a single text block with the JSON-serialised
        # result. A tool that declares an ``outputSchema`` MUST also return
        # the dict as ``structuredContent`` (MCP 2025-06-18 §Tools/Output
        # Schema; #2774) — Claude's frontend enforces this client-side, so
        # omitting it hard-fails every declaring tool in Claude Desktop
        # while the server logs 200. The text block is kept alongside per
        # the spec's backwards-compatibility recommendation. A session that
        # asked for ``?results=structured`` (#4716) gets one short line as
        # the text of a successful structured result, so the result is sent
        # once. An error result keeps its text: some clients show the model
        # only the text of an error.
        is_error = _tool_result_is_error(name, result)
        structured = defn.outputSchema is not None
        structured_only = structured and operator.mcp_structured_results and not is_error
        response: dict[str, Any] = {
            "content": [
                {"type": "text", "text": tool_result_text(result, structured_only=structured_only)}
            ],
            "isError": is_error,
        }
        if structured:
            response["structuredContent"] = result
        return response
    except McpInvalidParamsError as exc:
        # Class-wide audit-status correction (#1481). A tool handler can
        # raise ``McpInvalidParamsError`` *after* all the explicit
        # pre-dispatch gates (name/arguments/unknown-tool/RBAC/schema)
        # — e.g. ``_get_handler`` raising ``approval_request_not_found``,
        # or a grant handler mapping a ``GrantValidationError``.
        # Those raises bypass every branch that set ``status_code``, so
        # it is still the init 500 — a server-fault projection of what is
        # actually a JSON-RPC ``-32602`` parameter/policy rejection on
        # the wire. Project the whole class onto a 403 "denied" status so
        # the audit row classifies the rejection
        # consistently with the wire outcome instead of mis-reporting a
        # crash. Explicit pre-dispatch branches already set 400/403/404,
        # so they flow through here unchanged; only the residual init 500
        # is corrected. A handler that reports a failed MEHO change
        # (:class:`McpExecutionFailedError`, #3757) is projected to 502,
        # the REST status for the same failure, so the row records a
        # failed attempt, not a refusal.
        if status_code == 500:
            if isinstance(exc, McpExecutionFailedError):
                status_code = 502
            else:
                status_code = 403
                handler_rejected = not isinstance(exc, McpPermissionDeniedError)
        raise
    finally:
        try:
            # #3757: after the cutover, routine and dispatcher-owned calls
            # get no wrapper row; the request usage event records them.
            # #5239: a session with no current tenant (only ``meho_status``
            # reaches here) gets no row either: the row and its broadcast
            # detail are per tenant, and the operator holds a placeholder.
            row_class = (
                wrapper_row_class(
                    status_code=_decision_status(status_code, handler_rejected=handler_rejected),
                    routine=mcp_tool_is_routine(audit_payload["op_class"]),
                    operator_sub=operator.sub,
                )
                if operator.tenant_chosen
                else None
            )
            if row_class is None:
                note_request_status(status_code)
            else:
                await _write_tool_call_row(
                    event_class=row_class,
                    operator=operator,
                    audit_name=audit_name,
                    arguments=arguments,
                    audit_payload=audit_payload,
                    broadcast_omit_args=broadcast_omit_args,
                    request_override=request_override,
                    status_code=status_code,
                    duration_ms=(time.monotonic() - start) * 1000,
                    ran_op_class=ran_class.op_class,
                    audit_query=audit_query,
                )
        finally:
            close_classified_record_scope(record_scope)
            ran_op_class_var.reset(ran_class_token)


def _refuse_connector_outside_profile(
    operator: Operator, name: str, arguments: dict[str, Any]
) -> None:
    """Refuse a ``connector_id`` argument outside the session's profile (#6099).

    Every tool that takes a ``connector_id`` is checked here, before the
    input check, so a wrong type is refused too. A session without a
    profile, or with a profile without a connector list, passes.
    """
    if "connector_id" not in arguments:
        return
    connector_id = arguments["connector_id"]
    if profile_admits_connector(operator.mcp_tool_profile, connector_id):
        return
    profile = operator.mcp_tool_profile
    families = ", ".join(profile_connectors(profile) or ())
    _log.warning(
        "mcp_tool_call_connector_not_in_profile",
        tool=name,
        profile=profile,
        connector_id=str(connector_id)[:128],
    )
    raise McpPermissionDeniedError(
        f"forbidden: connector {str(connector_id)[:128]!r} is not in your {profile!r} "
        f"profile. Use a connector of: {families or 'none'}.",
        data={"reason": "connector_not_in_profile", "profile": profile},
    )


# code-quality-allow: the ``tools/call`` audit tail moved here
# unchanged from :func:`handle_tools_call`'s ``finally`` (#3757); its length
# is the existing comments on the broadcast and payload rules.
async def _write_tool_call_row(
    *,
    event_class: AuditEventClass,
    operator: Operator,
    audit_name: str,
    arguments: Any,
    audit_payload: dict[str, Any],
    broadcast_omit_args: frozenset[str],
    request_override: Literal["full"] | None,
    status_code: int,
    duration_ms: float,
    audit_query: bool,
    ran_op_class: str | None = None,
) -> None:
    """Write the ``tools/call`` wrapper row.

    *ran_op_class* is the class of the row the dispatcher ran for a
    ``call_operation`` (it can be another version than the one named).
    *audit_query* is what the tool's registration says
    (``ToolDefinition.audit_query``).

    No Broadcast event is published: the feed carries deliberate agent
    announcements only (#3758). The audit row is the record.

    Raises when the audit write fails, so the caller's ``finally`` turns
    the call into a JSON-RPC ``-32603`` (fail closed).
    """
    audit_id = uuid.uuid4()
    # G6.3-T2 (#379): resolve broadcast detail BEFORE the audit
    # row commits so ``broadcast_detail_origin`` lands on the
    # row's payload. The broadcast / ``classify_op`` op_id is
    # ``audit_name`` (the tool name verbatim) so :func:`classify_op`
    # matches credential / audit / read / write suffixes correctly
    # (e.g. ``vault.kv.read`` → ``credential_read`` → aggregate-only
    # redacted payload by default). A handler may bind ``audit_op_id``
    # to rename the call (see the strip-and-merge override below); the
    # row and the broadcast event both carry that name, but override
    # rules and ``classify_op`` still match the tool name used here.
    #
    # ``resolver_params`` merges the raw tool ``arguments`` on top
    # of ``audit_payload`` so scope-matched override rules
    # (``scope_field="namespace"`` keys into ``raw_params["namespace"]``,
    # ``scope_field="target_name"`` keys into ``raw_params["target"]``)
    # can match against the actual MCP call. The hashed
    # ``audit_payload`` (``params_hash``) stays the persistence
    # shape; the resolver-visible view also carries the unhashed
    # arguments. Arguments win on key collision -- if a tool
    # happens to define an ``op_class`` argument, the operator
    # value would take precedence, but that overlap is a tool-
    # naming bug T4's API layer can warn on later. The keys the tool
    # lists in ``broadcast_omit_args`` (#3948, e.g. ``read_docs``'s
    # ``read_handle``) are left out, so they never reach the feed.
    resolver_params: dict[str, Any] = dict(audit_payload)
    if isinstance(arguments, dict):
        resolver_params.update(
            {key: value for key, value in arguments.items() if key not in broadcast_omit_args}
        )
    # #93: ``call_operation`` is a wrapper tool — its name does not
    # carry any sensitivity signal, so ``classify_op("call_operation")``
    # falls through to ``"other"`` → ``"full"`` detail and ships raw
    # ``params`` (including secret-bearing ``params.data`` /
    # ``params.password``) onto the per-tenant feed. The inner
    # ``arguments["op_id"]`` is the real operation the agent dispatched
    # and must be used for the redaction classification instead.
    # This mirrors the inner DISPATCH row's precedent at
    # ``operations/_audit.py:443`` where ``classify_op(descriptor.op_id)``
    # is called on the real op id so credential_write/credential_mint/
    # credential_read ops collapse to aggregate-only. The outer envelope's
    # ``op_id`` broadcast field and the audit row's ``path`` column are
    # intentionally left as ``audit_name`` (the wrapper tool name) so
    # ``meho audit query`` cardinality and path-based correlations are
    # unchanged (AC #5).
    _broadcast_op_id = audit_name
    if (
        audit_name == "call_operation"
        and isinstance(arguments, dict)
        and isinstance(arguments.get("op_id"), str)
        and arguments["op_id"]
    ):
        _broadcast_op_id = arguments["op_id"]
    # One class for the row and the event (resolve_op_class): a plain
    # tool passes its own class to the resolver and stores what comes
    # back. ``call_operation`` keeps its ``tool_call`` label on both;
    # only the redaction detail comes from the inner op above.
    _wraps_inner_op = _broadcast_op_id != audit_name
    # The inner operation's own row can say it holds a secret (a class that a
    # connector's safety floor stored): then the broadcast shows only the
    # aggregate, as for an op id in a secret class. The row the dispatcher
    # ran counts first; the row the caller named counts too. When this
    # request saw no row picked (a call started in the background, a check
    # of such a call, or a call that stopped early), every version the
    # dispatcher could pick counts.
    _inner_secret_class: str | None = None
    if _wraps_inner_op and ran_op_class in SECRET_CLASSES:
        _inner_secret_class = ran_op_class
    elif (
        _wraps_inner_op and ran_op_class is None and isinstance(arguments.get("connector_id"), str)
    ):
        _inner_secret_class = await lookup_secret_op_class_any_version(
            operator.tenant_id, arguments["connector_id"], _broadcast_op_id
        )
    elif _wraps_inner_op and isinstance(arguments.get("connector_id"), str):
        _inner_secret_class = await lookup_secret_op_class(
            operator.tenant_id, arguments["connector_id"], _broadcast_op_id
        )
    (
        broadcast_op_class,
        broadcast_detail,
        broadcast_origin,
    ) = await compute_effective_broadcast_detail(
        op_id=_broadcast_op_id,
        tenant_id=operator.tenant_id,
        raw_params=resolver_params,
        request_override=request_override,
        op_class_override=(_inner_secret_class if _wraps_inner_op else audit_payload["op_class"]),
    )
    if not _wraps_inner_op:
        audit_payload["op_class"] = broadcast_op_class
    audit_payload["broadcast_detail_origin"] = broadcast_origin
    # G6.3-T3 (#380): effective detail joins origin as an audit-
    # only forensic field. Subscribers see ``detail`` through the
    # rendered ``redact_payload`` shape; the audit row needs the
    # raw enum for ``meho audit query`` filtering.
    audit_payload["broadcast_detail_effective"] = broadcast_detail
    # #704 strip-and-merge, applied to MCP path. Per-tool handlers
    # bind ``audit_*`` contextvars (e.g. ``audit_override_op`` from
    # G6.3-T5's broadcast-overrides verbs); the chassis HTTP route
    # path merges them via :func:`audit._resolve_audit_payload` and
    # the typed-op dispatcher path via
    # :func:`operations._audit._build_audit_payload`. MCP was the
    # third audit-write path missing the merge — the test
    # ``test_set_via_mcp_writes_audit_row_with_override_diff``
    # expects ``override_op``/``override_id``/``override_pattern``/
    # ``override_detail`` to land on the row's payload.
    _audit_prefix = "audit_"
    for _k, _v in structlog.contextvars.get_contextvars().items():
        if not _k.startswith(_audit_prefix) or _v is None:
            continue
        _stripped = _k[len(_audit_prefix) :]
        if _stripped:
            audit_payload.setdefault(_stripped, _v)
    # G4.5-T8 (#1549): a handler may bind ``audit_op_id`` to declare a
    # canonical, dotted op_id for the persisted row (e.g.
    # ``meho.docs.search`` on ``search_docs``) so a who-touched /
    # ``query_audit`` filter is transport-independent across REST / CLI
    # / MCP. ``audit_payload["op_id"]`` is seeded to the bare tool name
    # at dispatch entry, so the ``setdefault`` merge above can never
    # apply it — an explicit override is required. This is the *only*
    # ``audit_*`` key allowed to overwrite a seeded value. The row and
    # the broadcast event both carry it; ``audit_name`` still drives
    # ``classify_op`` sensitivity and the row's path, so the
    # read/write/credential taxonomy is unchanged.
    _op_id_override = structlog.contextvars.get_contextvars().get("audit_op_id")
    if isinstance(_op_id_override, str) and _op_id_override:
        audit_payload["op_id"] = _op_id_override
    try:
        await write_mcp_audit_row(
            audit_id=audit_id,
            event_class=event_class,
            operator=operator,
            method="MCP",
            path=f"/mcp/tools/call/{audit_name}",
            status_code=status_code,
            duration_ms=duration_ms,
            payload=audit_payload,
            audit_query=audit_query,
            # #4672: the tool row and the operation rows the tool wrote
            # share one request id, like the REST wrapper row does.
            request_id=current_request_id(),
        )
    except Exception:
        # Fail-closed: an audit-write failure invalidates the call.
        # The finally's bare raise replaces any in-flight return or
        # exception with the audit-write exception; the dispatcher
        # then maps it to JSON-RPC -32603 Internal Error. Detail
        # strings stay scrubbed (only the exception class lands in
        # the structlog payload below).
        _log.exception(
            "mcp_audit_write_failed",
            method="MCP",
            path=f"/mcp/tools/call/{audit_name}",
            status_code=status_code,
        )
        raise


def _decision_status(status_code: int, *, handler_rejected: bool) -> int:
    """Return the status the wrapper-row decision sees (#3757).

    A handler that rejects its arguments is projected to ``403`` on the
    row and the broadcast (#1481), but it is a validation failure, not a
    policy refusal, so the decision sees it as ``400``. Refusals are the
    explicit role / capability / surface / add-on gates and a handler that
    raises :class:`McpPermissionDeniedError`; those keep their ``403``. A
    failed MEHO change (:class:`McpExecutionFailedError`) is already
    ``502`` and keeps it, so the attempt gets an ``operation_execution``
    row.
    """
    return 400 if handler_rejected else status_code


async def _role_refusal_message(
    name: str, defn: ToolDefinition, operator: Operator, arguments: dict[str, Any]
) -> str:
    """The error text when *operator*'s role is below the tool's role.

    A Reader who calls a write tool gets the code and the plain sentence
    (:func:`~meho_backplane.mcp.registry.tool_role_refusal`). For
    ``call_operation`` the answer depends on the operation, so it is looked
    up first (:func:`~meho_backplane.operations.reader_call.reader_call_refusal`):
    a change gets the sentence; a plain read or an operation that cannot be
    found gets ``forbidden: 'call_operation' requires a higher role``.
    """
    if name != "call_operation":
        return tool_role_refusal(name, defn, operator)
    from meho_backplane.operations.reader_call import reader_call_refusal
    from meho_backplane.operations.role_floors import READER_CHANGE_CODE

    sentence = await reader_call_refusal(operator, arguments)
    if sentence is not None:
        return f"{READER_CHANGE_CODE}: {sentence}"
    return plain_role_refusal(name)


def _visible_tool_audit_query(name: str, operator: Operator) -> bool:
    """Return the ``audit_query`` flag of the tool *name* as this session sees it.

    The same lookup as the ``tools/call`` path: a human-only, unknown or
    hidden tool says ``False``.
    """
    if human_only_remediation(name) is not None:
        return False
    entry = get_tool(name)
    if entry is None or not tool_visible_for_settings(entry[0]):
        return False
    return tool_for_settings(entry[0], operator).audit_query


def _operator_meets_required_role(
    operator: Operator,
    defn: ToolDefinition | ResourceTemplateDefinition,
) -> bool:
    """Re-check the role ranking from :mod:`~meho_backplane.mcp.registry`.

    Mirrors the inline check in
    :func:`~meho_backplane.mcp.registry.all_tools_for` but is needed
    here because ``tools/call`` reaches the registry by direct
    :func:`~meho_backplane.mcp.registry.get_tool` lookup, bypassing
    the list-time RBAC filter. The shared rule lives in the registry
    module; this helper is a thin re-application at the call site.
    """
    if isinstance(defn, ToolDefinition):
        return tool_role_gate_met(operator, defn)
    return role_at_least(operator.effective_tenant_role, defn.required_role)


# ---------------------------------------------------------------------------
# resources/list + resources/templates/list + resources/read
# ---------------------------------------------------------------------------


async def handle_resources_list(
    operator: Operator,
    _params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return concrete (non-templated) resources for the operator.

    Concrete resources are the operator-specific URIs registered templates
    opt into publishing via their ``list_uris`` provider (#2746) — RBAC +
    capability filtered on the owning template by
    :func:`~meho_backplane.mcp.registry.all_listed_resources_for`. In v0.2
    the sole contributor is the tenant-info resource, which lists the
    caller's own ``meho://tenant/<tenant_id>/info`` so a discovery-driven
    client (Claude Desktop's attachment picker) can offer the documented
    verify-step resource without the operator knowing their tenant UUID.
    Templated resources still surface via
    :func:`handle_resources_templates_list`; the two lists are disjoint per
    the MCP 2025-06-18 concrete-vs-templated split.
    """
    return {"resources": all_listed_resources_for(operator)}


async def handle_resources_templates_list(
    operator: Operator,
    _params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return resource templates the operator's role admits.

    Same RBAC-filter + no-pagination shape as :func:`handle_tools_list`.
    """
    visible = [defn.to_wire() for defn in all_resource_templates_for(operator)]
    return {"resourceTemplates": visible}


# code-quality-allow: pre-existing oversized resources/read handler (>100
# lines on main before #1481); the #1481 audit-status fix adds a small
# except arm, not the size — refactor is out of scope here.
async def handle_resources_read(
    operator: Operator,
    params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Dispatch a ``resources/read`` request to the matching template handler.

    Per MCP spec §Resources/Error Handling, a URI that doesn't match any
    registered resource returns code ``-32002`` "Resource not found"
    (not the generic ``-32601``). We map this through
    :class:`McpInvalidParamsError` because the dispatcher's framework
    catches that distinct exception; the dispatcher then assigns the
    correct numeric code at the JSON-RPC envelope layer.

    Actually — the dispatcher only knows about INVALID_PARAMS (-32602)
    and INTERNAL_ERROR (-32603) at the moment, not -32002. To surface
    the spec-correct code we'd need either:
    (a) a new exception sentinel in
    :mod:`~meho_backplane.mcp.server` (e.g.
    ``McpResourceNotFoundError``) that the dispatcher catches and
    maps to ``-32002``;
    (b) build the wire-shape error envelope directly here, bypassing
    the McpInvalidParamsError path.

    v0.2 takes path (a) is cleaner but requires a server.py change.
    For now this handler uses the dispatcher's existing generic-error
    path via :class:`McpInvalidParamsError` (mapping to ``-32602``).
    The spec-correct ``-32002`` is recorded as an adjacent finding —
    landing it cleanly needs a small dispatcher extension that's
    outside T3's surface.

    Audit row writing
    -----------------

    Per G0.5-T5 (#250), every ``resources/read`` invocation produces
    exactly one :class:`~meho_backplane.db.models.AuditLog` row.
    ``op_class`` is hardcoded ``"read"`` — resources are passive in v0.2
    (the registry currently exposes no write-shape resources; future
    write-shape patterns would surface as tools, not resources).
    Fail-closed semantics match :func:`handle_tools_call`.
    """
    raw_params = params or {}
    uri = raw_params.get("uri")
    request_override = _read_mcp_broadcast_detail(raw_params)
    start = time.monotonic()
    audit_uri = uri if isinstance(uri, str) and uri else "<empty>"
    audit_payload: dict[str, Any] = {
        "op_id": _RESOURCE_READ_OP_ID,
        "uri": audit_uri,
        "op_class": "read",
    }
    status_code = 500
    handler_rejected = False

    try:
        if not isinstance(uri, str) or not uri:
            status_code = 400
            raise McpInvalidParamsError("resources/read: missing or empty 'uri'")

        match = get_resource_for_uri(uri)
        if match is None:
            # Per spec this should be -32002. See docstring for the deferral.
            status_code = 404
            raise McpInvalidParamsError(f"resource not found: {uri!r}")
        defn, handler, bound_params = match
        # Request usage (#3734): label the request with the matched
        # template, never the concrete URI (it can carry free text).
        note_request_route(f"resource:{defn.uriTemplate}")

        # G0.5-T9: query-bearing resources (``meho://retrieve/{query}``)
        # opt out of persisting the concrete URI — its variable portion is
        # a free-form query that leaks operator intent. Replace the audit
        # path + payload URI with a query-stripped sentinel; the resource
        # handler binds a privacy-preserving ``audit_query_hash``
        # contextvar so the row stays correlatable without the raw query.
        # Only applied once the template matched, so a 404 (unmatched URI)
        # still records the attempted URI for forensic visibility.
        if defn.audit_redact_uri:
            audit_uri = redacted_audit_uri(defn.uriTemplate)
            audit_payload["uri"] = audit_uri

        # RBAC: same call-time re-check as tools.
        if not _operator_meets_required_role(operator, defn):
            _log.warning(
                "mcp_resource_read_forbidden",
                uri=uri,
                required=defn.required_role,
                actual=operator.effective_tenant_role,
            )
            status_code = 403
            raise McpInvalidParamsError(
                f"forbidden: resource {uri!r} requires a higher role",
            )

        # Capability gate (G4.5-T1): same call-time re-check as tools.
        # all_resource_templates_for hides a capability-gated template the
        # tenant hasn't provisioned; re-check here so a known URI can't
        # bypass the gate.
        if not capability_satisfied(operator, defn.required_capability):
            _log.warning(
                "mcp_resource_read_capability_forbidden",
                uri=uri,
                required_capability=defn.required_capability,
            )
            status_code = 403
            raise McpInvalidParamsError(
                f"forbidden: resource {uri!r} requires an unprovisioned capability",
            )

        body = await handler(operator, bound_params)
        status_code = 200

        # MCP §Resources/Reading Resources: response.contents is an array;
        # each entry carries `uri`, `mimeType`, and one of `text` or `blob`.
        # v0.2 serialises the handler's dict as a JSON text block, mirroring
        # the tool-result shape — handlers that need binary (`blob`) return
        # value can override by emitting their own contents-array structure
        # in a later task.
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": defn.mimeType,
                    "text": json.dumps(body),
                },
            ],
        }
    except McpInvalidParamsError as exc:
        # Class-wide audit-status correction (#1481), mirroring
        # :func:`handle_tools_call`. A resource handler that raises
        # ``McpInvalidParamsError`` after the explicit gates leaves
        # ``status_code`` at the init 500; the wire outcome is a
        # ``-32602`` rejection, so project it onto a 403 "denied" status
        # for the audit row and the broadcast event. Pre-dispatch
        # branches (400/404/403) already set ``status_code`` and pass
        # through untouched.
        if status_code == 500:
            status_code = 403
            handler_rejected = not isinstance(exc, McpPermissionDeniedError)
        raise
    finally:
        # #3757: resources are reads. After the cutover only a refused
        # read gets a row; the request usage event records the rest.
        row_class = wrapper_row_class(
            status_code=_decision_status(status_code, handler_rejected=handler_rejected),
            routine=True,
            operator_sub=operator.sub,
        )
        if row_class is None:
            note_request_status(status_code)
        else:
            await _write_resource_read_row(
                event_class=row_class,
                operator=operator,
                audit_uri=audit_uri,
                audit_payload=audit_payload,
                request_override=request_override,
                status_code=status_code,
                duration_ms=(time.monotonic() - start) * 1000,
            )


async def _write_resource_read_row(
    *,
    event_class: AuditEventClass,
    operator: Operator,
    audit_uri: str,
    audit_payload: dict[str, Any],
    request_override: Literal["full"] | None,
    status_code: int,
    duration_ms: float,
) -> None:
    """Write the ``resources/read`` wrapper row (no Broadcast event, #3758).

    Moved unchanged from :func:`handle_resources_read`'s ``finally``
    (#3757). Raises when the audit write fails (fail closed).
    """
    audit_id = uuid.uuid4()
    # G6.3-T2 (#379): resolve broadcast detail BEFORE the audit
    # row commits. The broadcast op_id is the generic
    # ``mcp.resource.read`` (resource URIs are per-request unique
    # and would explode the metric cardinality). The row's ``read``
    # class goes to the resolver so the row and the event agree;
    # tenant rules can still match via ``op_id_pattern="mcp.resource.*"``.
    (
        broadcast_op_class,
        broadcast_detail,
        broadcast_origin,
    ) = await compute_effective_broadcast_detail(
        op_id=_RESOURCE_READ_OP_ID,
        tenant_id=operator.tenant_id,
        raw_params=audit_payload,
        request_override=request_override,
        op_class_override=audit_payload["op_class"],
    )
    audit_payload["op_class"] = broadcast_op_class
    audit_payload["broadcast_detail_origin"] = broadcast_origin
    audit_payload["broadcast_detail_effective"] = broadcast_detail
    try:
        await write_mcp_audit_row(
            audit_id=audit_id,
            event_class=event_class,
            operator=operator,
            method="MCP",
            path=f"/mcp/resources/read/{audit_uri}",
            status_code=status_code,
            duration_ms=duration_ms,
            payload=audit_payload,
            audit_query=False,
        )
    except Exception:
        _log.exception(
            "mcp_audit_write_failed",
            method="MCP",
            path=f"/mcp/resources/read/{audit_uri}",
            status_code=status_code,
        )
        raise


# ---------------------------------------------------------------------------
# Register on import (side effect)
# ---------------------------------------------------------------------------


register_method("tools/list", handle_tools_list)
register_method("tools/call", handle_tools_call)
register_method("resources/list", handle_resources_list)
register_method("resources/templates/list", handle_resources_templates_list)
register_method("resources/read", handle_resources_read)
