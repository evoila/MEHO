# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MCP tools for the agent invocation surface (G11.1-T4 / #811).

Two ``meho_agents_*`` tools that mirror the REST invocation routes
(:mod:`meho_backplane.api.v1.agent_runs`) onto the MCP transport:

* ``meho_agents_run`` — run a named agent. Sync (default) blocks up to the
  server-side timeout and returns the final output; ``async=true`` (or a
  sync run that exceeds the timeout) returns a run handle. Role:
  ``operator``.
* ``meho_agents_run_status`` — poll a run's durable status by ``run_id``
  (the deprecated ``handle`` alias is still accepted). Role: ``operator``.

SSE streaming is REST-only: the MCP request/response shape has no
streaming-events transport here, so an MCP caller that wants progress polls
``meho_agents_run_status`` after an async ``meho_agents_run``. Both tools
drive the same :class:`~meho_backplane.agent.invocation.AgentInvoker`
singleton the REST routes use, so a run started over MCP is poll-able over
REST and vice versa — the durable ``agent_run`` row is the shared state.

Error mapping
-------------

The invoker's typed errors map onto the MCP wire shape:
:class:`~meho_backplane.agent.invocation.AgentNotFoundError`,
:class:`~meho_backplane.agent.invocation.AgentDisabledError`, and
:class:`~meho_backplane.agent.invocation.AgentRunNotFoundError` all surface
as :class:`~meho_backplane.mcp.server.McpInvalidParamsError` (JSON-RPC
``-32602``) — the closest spec-blessed shape for "not found" / "conflict",
matching :mod:`meho_backplane.mcp.tools.agents`.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

import structlog

from meho_backplane.agent.invocation import (
    RUN_INPUT_MAX_CHARS,
    AgentDisabledError,
    AgentNotFoundError,
    AgentNotOwnedError,
    AgentRunNotFoundError,
    BudgetExceededError,
    get_agent_invoker,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.models import AgentRunStatus
from meho_backplane.mcp.registry import ToolDefinition, ToolSurface, register_mcp_tool
from meho_backplane.mcp.server import McpInvalidParamsError, McpPermissionDeniedError
from meho_backplane.mcp.tools._work_ref_argument import work_ref_argument
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.work_ref import WorkRefError, normalize_work_ref

_log = structlog.get_logger(__name__)

#: Canonical op ids bound into ``audit_op_id`` per tool — the same ids the
#: REST routes use, so a row's op_id is transport-independent.
_RUN_OP_IDS: Final[dict[str, str]] = {
    "run": "agent.run",
    "status": "agent.run_status",
    "list": "agent.list_runs",
}

#: Canonical ``run_id`` schema fragment for ``meho_agents_run_status``.
#: The row key ``meho_agents_run`` / ``meho_agents_list_runs`` return —
#: so a value read off a run response round-trips into ``run_status``
#: verbatim (§14.3 ``<noun>_id`` grammar; approvals precedent #1358).
_RUN_ID_PROPERTY: Final[dict[str, Any]] = {
    "type": "string",
    "format": "uuid",
    "minLength": 1,
    "description": (
        "Run UUID. Canonical name — the `run_id` key "
        "`meho_agents_run` and `meho_agents_list_runs` return, matching "
        "the `<noun>_id` convention used by every other MCP tool that "
        "names a resource UUID."
    ),
}

#: Deprecated ``handle`` alias kept for backward compat with the pre-#2471
#: wire shape.
_RUN_STATUS_LEGACY_HANDLE_PROPERTY: Final[dict[str, Any]] = {
    "type": "string",
    "minLength": 1,
    "description": (
        "DEPRECATED alias for `run_id` (older wire shape). Accepted "
        "for backward compatibility; new callers SHOULD use `run_id`. "
        "Mutually exclusive with `run_id`; passing both rejects with "
        "-32602."
    ),
    "deprecated": True,
}

#: Either alias satisfies the "run id required" constraint; the handler
#: enforces the XOR.
_RUN_STATUS_ID_ANYOF: Final[list[dict[str, Any]]] = [
    {"required": ["run_id"]},
    {"required": ["handle"]},
]


def _require_run_id(arguments: dict[str, Any]) -> uuid.UUID:
    """Resolve the run UUID from the wire arguments.

    Accepts the canonical ``run_id`` (G0.32 #2471) and the deprecated
    ``handle`` (pre-#2471 wire shape) as aliases — exactly one must be
    supplied. Passing both rejects with -32602. The ``<noun>_id`` rename
    aligns ``meho_agents_run_status`` with the ``run_id`` key its sibling
    ``meho_agents_run`` / ``meho_agents_list_runs`` already return, so a
    value read off a run response round-trips verbatim; ``handle`` is
    retained for one cycle so pre-#2471 callers continue to work.
    """
    canonical = arguments.get("run_id")
    legacy = arguments.get("handle")
    if canonical is not None and legacy is not None:
        raise McpInvalidParamsError(
            "pass either `run_id` (canonical) or `handle` (deprecated alias), not both",
        )
    raw = canonical if canonical is not None else legacy
    if not isinstance(raw, str) or not raw:
        raise McpInvalidParamsError("run_id is required and must be a non-empty UUID string")
    try:
        return uuid.UUID(raw)
    except ValueError as exc:
        raise McpInvalidParamsError("run_id must be a valid run id (UUID)") from exc


def _require_name(arguments: dict[str, Any]) -> str:
    """Extract a required non-empty string ``name`` or raise invalid-params."""
    name = arguments.get("name")
    if not isinstance(name, str) or not name:
        raise McpInvalidParamsError("name is required and must be a non-empty string")
    return name


def _require_input(arguments: dict[str, Any]) -> str:
    """Extract a required non-empty string ``input`` or raise invalid-params."""
    value = arguments.get("input")
    if not isinstance(value, str) or not value:
        raise McpInvalidParamsError("input is required and must be a non-empty string")
    return value


# ---------------------------------------------------------------------------
# meho_agents_run
# ---------------------------------------------------------------------------


async def _run_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    name = _require_name(arguments)
    user_input = _require_input(arguments)
    async_mode = bool(arguments.get("async", False))
    work_ref = arguments.get("work_ref")
    if work_ref is not None:
        if not isinstance(work_ref, str):
            raise McpInvalidParamsError("work_ref must be a string when supplied")
        try:
            work_ref = normalize_work_ref(work_ref)
        except WorkRefError as exc:
            raise McpInvalidParamsError(str(exc)) from exc
    structlog.contextvars.bind_contextvars(
        audit_op_id=_RUN_OP_IDS["run"],
        audit_op_class="write",
        audit_agent_name=name,
    )
    invoker = get_agent_invoker()
    # work_ref I3-T2 (#1662): bind the change-ticket ref onto work_ref_var
    # for the run-create boundary so the durable run row inherits it.
    cleaned_work_ref = work_ref
    work_ref_token = work_ref_var.set(cleaned_work_ref) if cleaned_work_ref else None
    try:
        outcome = await invoker.run(operator, name, user_input, async_mode=async_mode)
    except AgentNotFoundError as exc:
        raise McpInvalidParamsError("agent_not_found") from exc
    except AgentDisabledError as exc:
        raise McpInvalidParamsError("agent_disabled") from exc
    except AgentNotOwnedError as exc:
        raise McpPermissionDeniedError("agent_not_owned") from exc
    except BudgetExceededError as exc:
        # G11.5-T6 #1080 — the pre-execution budget gate refused this
        # run. JSON-RPC has no spec-blessed "too many requests" code,
        # so the closest signal is invalid-params with the reason in
        # the message — same shape AgentNotFoundError / AgentDisabledError
        # use here. The reason string carries which gate fired (cap /
        # kill switch / per-identity zero limit).
        raise McpInvalidParamsError(f"budget_exceeded: {exc.reason}") from exc
    finally:
        if work_ref_token is not None:
            work_ref_var.reset(work_ref_token)
    return {
        "run_id": str(outcome.run_id),
        "status": outcome.status.value,
        "output": outcome.output,
        "error": outcome.error,
        "converted_to_async": outcome.converted_to_async,
    }


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_run",
        surface=ToolSurface.OPERATOR,
        description=(
            "Run a named agent for the operator's tenant. "
            "Operator-level. Sync (default) blocks up to the server-side "
            "timeout and returns {run_id, status, output, error}; set "
            "async=true (or let a long sync run convert) to get a handle "
            "back immediately ({run_id, status='running', "
            "converted_to_async}). Poll progress with meho_agents_run_status. "
            "A missing / cross-tenant name returns 'agent_not_found'; a "
            "disabled definition returns 'agent_disabled'."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Agent definition name to run.",
                },
                "input": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": RUN_INPUT_MAX_CHARS,
                    "description": (
                        "The user prompt to run the agent on. "
                        f"At most {RUN_INPUT_MAX_CHARS} characters."
                    ),
                },
                "async": {
                    "type": "boolean",
                    "description": "Return a run handle immediately instead of blocking.",
                },
                "work_ref": {
                    "type": "string",
                    "description": (
                        "Optional external change-ticket reference to bind the run "
                        "to, e.g. 'gh:evoila/meho#11'. "
                        "Stamped on the run row and filterable via "
                        "meho_agents_list_runs."
                    ),
                },
            },
            "required": ["name", "input"],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        op_class="write",
    ),
    handler=_run_handler,
)


# ---------------------------------------------------------------------------
# meho_agents_run_status
# ---------------------------------------------------------------------------


async def _run_status_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    run_id = _require_run_id(arguments)
    structlog.contextvars.bind_contextvars(
        audit_op_id=_RUN_OP_IDS["status"],
        audit_op_class="read",
    )
    invoker = get_agent_invoker()
    try:
        view = await invoker.poll(operator, run_id)
    except AgentRunNotFoundError as exc:
        raise McpInvalidParamsError("agent_run_not_found") from exc
    return {
        "run_id": str(view.run_id),
        "status": view.status.value,
        "turns": view.turns,
        "provider": view.provider,
        "model": view.model,
        "output": view.output,
        "error": view.error,
        "agent_definition_id": (
            str(view.agent_definition_id) if view.agent_definition_id is not None else None
        ),
        "agent_name": view.agent_name,
        "identity_sub": view.identity_sub,
        "identity_act": view.identity_act,
    }


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_run_status",
        surface=ToolSurface.OPERATOR,
        description=(
            "Poll an agent run's durable status by run_id. "
            "Operator-level. Returns {run_id, status, turns, "
            "provider, model, output, error, agent_definition_id, "
            "agent_name, identity_sub, identity_act}; identity_sub is who "
            "the run acts for and identity_act is the agent acting for "
            "them on a direct run (null when the agent is the subject). "
            "output/error are set once the run reaches a "
            "terminal state. On a direct run only the person who started "
            "it gets output/error; a scheduled or event run, and each "
            "child run under it, shows them to the people in the tenant "
            "and the agent login that ran it, not to other agent or "
            "service logins. `turns` is the "
            "number of model-request turns "
            "the loop made; it is recorded only on success, so a succeeded "
            "run always reports `turns >= 1` while any non-succeeded run "
            "reports `0` regardless of how many requests it made (a "
            "model-init failure, which never reaches the model, is "
            "one such case). "
            "agent_definition_id / agent_name are null for "
            "an ad-hoc run or a definition deleted after the run. "
            "Reads the durable run record, so it works after the call that "
            "started the run returned. Pass the `run_id` a `meho_agents_run` "
            "/ `meho_agents_list_runs` row returned (canonical name) "
            "or the deprecated `handle` alias. An unknown / "
            "cross-tenant run_id returns 'agent_run_not_found'."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "run_id": _RUN_ID_PROPERTY,
                "handle": _RUN_STATUS_LEGACY_HANDLE_PROPERTY,
            },
            "anyOf": _RUN_STATUS_ID_ANYOF,
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        op_class="read",
    ),
    handler=_run_status_handler,
)


# ---------------------------------------------------------------------------
# meho_agents_list_runs
# ---------------------------------------------------------------------------


async def _list_runs_handler(
    operator: Operator,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    work_ref = work_ref_argument(arguments.get("work_ref"))
    agent_name = arguments.get("agent_name")
    if agent_name is not None and not isinstance(agent_name, str):
        raise McpInvalidParamsError("agent_name must be a string when supplied")
    status_arg = arguments.get("status")
    status: AgentRunStatus | None = None
    if status_arg is not None:
        if not isinstance(status_arg, str):
            raise McpInvalidParamsError("status must be a string when supplied")
        try:
            status = AgentRunStatus(status_arg)
        except ValueError as exc:
            raise McpInvalidParamsError(f"unknown status {status_arg!r}") from exc
    limit = arguments.get("limit", 100)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
        raise McpInvalidParamsError("limit must be an integer in 1..500")
    offset = arguments.get("offset", 0)
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise McpInvalidParamsError("offset must be a non-negative integer")
    structlog.contextvars.bind_contextvars(
        audit_op_id=_RUN_OP_IDS["list"],
        audit_op_class="read",
    )
    invoker = get_agent_invoker()
    summaries = await invoker.list_runs(
        operator,
        work_ref=work_ref,
        status=status,
        agent_name=agent_name,
        limit=limit,
        offset=offset,
    )
    return {
        "runs": [
            {
                "run_id": str(s.run_id),
                "status": s.status.value,
                "trigger": s.trigger,
                "model_tier": s.model_tier,
                "provider": s.provider,
                "model": s.model,
                "turns": s.turns,
                "work_ref": s.work_ref,
                "agent_definition_id": (
                    str(s.agent_definition_id) if s.agent_definition_id is not None else None
                ),
                "agent_name": s.agent_name,
                "identity_sub": s.identity_sub,
                "identity_act": s.identity_act,
                "created_at": s.created_at.isoformat(),
                "started_at": s.started_at.isoformat() if s.started_at is not None else None,
                "ended_at": s.ended_at.isoformat() if s.ended_at is not None else None,
            }
            for s in summaries
        ],
    }


register_mcp_tool(
    definition=ToolDefinition(
        feature="agent_runtime",
        name="meho_agents_list_runs",
        surface=ToolSurface.OPERATOR,
        description=(
            "List the operator's tenant's agent runs, newest first. "
            "Operator-level. "
            "Returns {runs: [{run_id, status, trigger, model_tier, "
            "provider, model, turns, work_ref, agent_definition_id, "
            "agent_name, identity_sub, identity_act, created_at, "
            "started_at, ended_at}]}; "
            "agent_definition_id / agent_name are null for an ad-hoc run "
            "or a definition deleted after the run. Filter by "
            "work_ref (the whole ticket id, e.g. 'gh:evoila/meho#11'; white "
            "space at both ends is ignored), status, and/or agent_name (exact-match "
            "agent definition name — an unknown name returns an empty "
            "list, not an error); page with limit (1..500, default 100) + "
            "offset. Tenant-isolated server-side — only your tenant's runs "
            "are visible."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "work_ref": {
                    "type": "string",
                    "description": (
                        "Filter by the whole ticket id (for example "
                        "'gh:evoila/meho#11'). White space at both ends is "
                        "ignored. A value with control or invisible "
                        "characters, or longer than 256 characters, is "
                        "refused."
                    ),
                },
                "agent_name": {
                    "type": "string",
                    "description": (
                        "Exact-match agent definition name filter. An unknown "
                        "name returns an empty list rather than an error."
                    ),
                },
                "status": {
                    "type": "string",
                    "enum": [s.value for s in AgentRunStatus],
                    "description": "Filter by lifecycle status.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Max runs per page (default 100).",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Rows to skip for paging.",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
        required_role=TenantRole.OPERATOR,
        op_class="read",
    ),
    handler=_list_runs_handler,
)
