# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Audit row writing for the G0.6 dispatcher.

The dispatcher (T5, #396) writes one ``audit_log`` row per dispatch
synchronously. It publishes no Broadcast event (#3758): the feed carries
deliberate agent announcements only. This module owns:

* :func:`write_audit_row` -- the row insert. Composes the payload from
  the descriptor + parent audit linkage (composite recursion contextvar)
  + result_status.
* :func:`audit_safe` -- the dispatcher's "write, swallow internal
  failures" wrapper. The :class:`OperationResult` has already been
  decided by the time this runs; audit failures log loudly but don't
  flip the outcome (unless ``require_audit`` is set).

The audit-row contract uses ``method='DISPATCH'`` and
``path=descriptor.op_id`` so the chassis :class:`AuditLog` table shape
(HTTP-shaped columns) doesn't need a migration. The richer dispatcher-
specific fields land in ``payload``.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import uuid
from collections.abc import Coroutine
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Final

import structlog
from sqlalchemy import ColumnElement
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.caller_record import apply_caller_block, caller_columns
from meho_backplane.auth.client_identity import apply_client_block
from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.display_name import principal_display_name
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.secret_read_as import current_secret_read_as
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog, EndpointDescriptor
from meho_backplane.operations._errors import status_code_for_result
from meho_backplane.operations.audit_changed_target import changed_target_id
from meho_backplane.operations.audit_row_safe import (
    AUDIT_FULL_ROW_LOST_TOTAL,
    AUDIT_TEXT_CHANGED_TOTAL,
    FULL_ROW_LOST,
    TEXT_CHANGED,
    clamp_duration_ms,
    is_database_unreachable,
    short_row_payload,
    storable_and_changed,
)
from meho_backplane.operations.caller_gone import caller_gone_at
from meho_backplane.operations.op_class_of import descriptor_op_class, is_audit_query_op
from meho_backplane.policy.stamp import RuleStamp, refused_rule
from meho_backplane.request_usage.collector import current_request_id
from meho_backplane.work_ref import normalize_work_ref

__all__ = [
    "CLI_COMMAND_KEY",
    "SESSION_FROM_CLIENT_KEY",
    "AgentRunAuditMeta",
    "agent_run_audit_meta_var",
    "agent_session_id_var",
    "agent_session_rows",
    "audit_rejection_safe",
    "audit_safe",
    "client_command_var",
    "client_session_id_var",
    "decode_work_ref_header",
    "descriptor_op_class",
    "parent_audit_id_var",
    "parse_command_header",
    "payload_session_from_client",
    "policy_decision_var",
    "policy_rule_columns",
    "policy_rule_payload",
    "policy_rule_var",
    "resolve_agent_session_id",
    "resolve_audit_session_id",
    "restore_audit_extras",
    "reveal_secret_var",
    "run_id_var",
    "session_is_from_client",
    "snapshot_audit_extras",
    "step_id_var",
    "with_audit_receipt",
    "work_ref_var",
    "write_audit_row",
]

_log = structlog.get_logger(__name__)


#: ContextVar carrying the parent audit row id when a composite handler
#: dispatches a sub-op. T7 (#398) builds the ``dispatch_child`` callable
#: that binds + resets this contextvar around every recursive dispatch
#: from inside a composite handler; the AuditMiddleware (this module's
#: :func:`write_audit_row`) reads it and writes it into the real
#: ``audit_log.parent_audit_id`` column added by migration ``0006``.
#: Defaulting to ``None`` is correct -- a top-level dispatch has no
#: parent.
parent_audit_id_var: ContextVar[uuid.UUID | None] = ContextVar(
    "parent_audit_id",
    default=None,
)


#: ContextVar carrying the active agent run's id while a tool call is
#: dispatched from inside an agent loop (G11.4-T5 #1074). The
#: :class:`~meho_backplane.agent.invocation.AgentInvoker` binds this
#: contextvar around every ``run`` / ``stream_events`` call before the
#: bounded loop starts; the loop's meta-tools dispatch through
#: :func:`meho_backplane.operations.dispatch`, and the dispatcher's
#: :func:`write_audit_row` reads it into the real
#: ``audit_log.agent_session_id`` column (already on the schema via
#: migration ``0014`` / G8.2-T1 #1009). Defaulting to ``None`` is
#: correct -- a top-level HTTP / MCP dispatch outside an agent run has
#: no session.
#:
#: The mechanism mirrors the existing MCP-session wiring
#: (``meho_backplane.mcp.server._bind_mcp_session_id`` /
#: ``meho_backplane.mcp.audit``): one source-of-truth contextvar bound
#: at the run-start boundary, read at every audit-write call site that
#: lives inside the same async task. ``asyncio.create_task`` snapshots
#: the contextvars, so the agent's background task inherits the
#: binding for its whole life; every per-tool-call audit row the loop
#: produces shares the same ``agent_session_id``, which drives the
#: G8.2-T3 #1011 recursive-CTE reconstruct-sense replay over the
#: agent's full session graph.
agent_session_id_var: ContextVar[uuid.UUID | None] = ContextVar(
    "agent_session_id",
    default=None,
)


#: ContextVar carrying the session id the ``meho`` CLI sends in the
#: ``Meho-Session-Id`` header. The audit middleware binds it for the whole
#: request. :func:`resolve_audit_session_id` uses it last, after an agent run
#: and an MCP session, so the audit rows and parked approval requests of a CLI
#: dispatch carry the id of its ``meho login`` session. It is a label the
#: client sends. Nothing that decides or advises reads it.
client_session_id_var: ContextVar[uuid.UUID | None] = ContextVar(
    "client_session_id",
    default=None,
)


#: ContextVar carrying the command path the ``meho`` CLI sends in the
#: ``Meho-Command`` header (for example ``"vmware vm list"``). The audit
#: middleware binds it for the whole request. With ``AUDIT_SESSION_LINKS``
#: on, the rows of a CLI login session store it as :data:`CLI_COMMAND_KEY`,
#: so an uploaded agent session can find the rows of a command that resolves
#: its operation itself (:mod:`meho_backplane.session_store.audit_links`). It
#: is a label the client sends. Nothing that decides or advises reads it.
client_command_var: ContextVar[str | None] = ContextVar(
    "client_command",
    default=None,
)

#: A command path: lower-case command names split by single spaces.
_COMMAND_PATH: Final[re.Pattern[str]] = re.compile(
    r"[a-z0-9][a-z0-9_.-]*(?: [a-z0-9][a-z0-9_.-]*){0,7}"
)

#: The longest command path MEHO keeps.
_COMMAND_MAX_CHARS: Final[int] = 200


def parse_command_header(raw: bytes) -> str | None:
    """Return the command path of a ``Meho-Command`` header value, or ``None``.

    A value that is not a command path (other signs, too long) gives
    ``None``: the request then runs and is audited without it.
    """
    try:
        value = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if len(value) > _COMMAND_MAX_CHARS or not _COMMAND_PATH.fullmatch(value):
        return None
    return value


#: ContextVar carrying the active runbook run's id while a step's
#: ``operation_call`` (step body OR verify dispatch) fires from the
#: G12.3 step-execution engine. The engine binds this contextvar
#: around every ``call_operation(...)`` invocation produced by step
#: execution; :func:`write_audit_row` reads it into the real
#: ``audit_log.run_id`` column added by migration ``0034`` (#1292 /
#: G12.1-T1). Defaulting to ``None`` is correct -- a non-runbook
#: dispatch (chassis HTTP, MCP tool, agent loop outside a runbook)
#: has no run.
#:
#: Same mechanism as :data:`parent_audit_id_var` and
#: :data:`agent_session_id_var`: one source-of-truth contextvar
#: bound at a boundary, read at every audit-write call site that
#: lives inside the same async task. ``asyncio.create_task``
#: snapshots the contextvars, so the engine can spawn helpers that
#: inherit the binding for their whole life.
run_id_var: ContextVar[uuid.UUID | None] = ContextVar(
    "run_id",
    default=None,
)


#: ContextVar carrying the active runbook step's id (the ``id`` field
#: inside ``runbook_templates.steps[]``) while a step's
#: ``operation_call`` fires. Bound by the G12.3 engine alongside
#: :data:`run_id_var`; read by :func:`write_audit_row` into
#: ``audit_log.step_id``. ``str`` (not UUID) because step ids are
#: template-author-defined slugs (``revoke-old-cert``,
#: ``rotate-credentials``), not generated UUIDs. ``None`` outside a
#: runbook step execution.
step_id_var: ContextVar[str | None] = ContextVar(
    "step_id",
    default=None,
)


#: ContextVar carrying the external change-ticket reference for the
#: operation in flight (work_ref I1-T1 #1655). An opaque string -- a
#: GitHub issue (``"gh:evoila/meho#1"``), a Jira key, a CR id -- that
#: correlates the governed MEHO operation to the out-of-band change
#: record that authorised it. Read by the three primary audit writers
#: (the chassis HTTP middleware's
#: :func:`meho_backplane.audit._write_audit_row`, this module's
#: :func:`write_audit_row` dispatcher path, and the MCP
#: :func:`meho_backplane.mcp.audit.write_mcp_audit_row`) into the real
#: ``audit_log.work_ref`` column added by migration ``0039``.
#:
#: Same source-of-truth-contextvar mechanism as
#: :data:`parent_audit_id_var` / :data:`agent_session_id_var` /
#: :data:`run_id_var`: one var bound at a boundary, read at every
#: audit-write call site that lives inside the same async task
#: (``asyncio.create_task`` snapshots the contextvars, so spawned
#: helpers inherit the binding for their whole life). ``None`` is the
#: correct default -- where the work_ref is bound FROM (the request
#: transport / agent loop) is a separate task (I1-T2); until then the
#: column stays NULL except where a caller binds the var directly.
work_ref_var: ContextVar[str | None] = ContextVar(
    "work_ref",
    default=None,
)


def decode_work_ref_header(raw: bytes) -> str:
    """Return the text of a ``Meho-Work-Ref`` header value.

    Clients send the header as UTF-8 (the CLI sends a ticket id such as
    ``Änderung-7`` as its UTF-8 bytes). ASGI hands the raw bytes over, so
    decode them as UTF-8 to keep the text the client sent. Bytes that are
    not valid UTF-8 fall back to latin-1, which maps every byte, so an
    older client's value still lands. The value follows the one rule for a
    ticket id (:func:`meho_backplane.work_ref.normalize_work_ref`). A value
    that breaks the rule, also an empty or blank value, raises
    :class:`~meho_backplane.work_ref.WorkRefError`. A call without a ticket
    sends no header at all.
    """
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        decoded = raw.decode("latin-1")
    return normalize_work_ref(decoded)


#: The policy-gate verdict for the in-flight dispatch (#130). The
#: dispatcher binds it (a :class:`PermissionVerdict` value string) right
#: after :func:`~meho_backplane.operations._validate.policy_gate` decides,
#: with a token/finally reset scoping it to the dispatch — the same
#: bound-at-a-boundary / read-at-every-write-call-site discipline as
#: :data:`run_id_var`. Both audit writers read it: the dispatch-row writer
#: (:func:`write_audit_row`) and the approval-queue writer
#: (:func:`meho_backplane.operations.approval_queue._write_audit_row`, so the
#: parked "request" row carries ``needs-approval``). ``None`` where no gate
#: ran (pre-gate usage errors, system-internal writers) — the correct value
#: for the nullable ``audit_log.policy_decision`` column.
policy_decision_var: ContextVar[str | None] = ContextVar(
    "policy_decision",
    default=None,
)

#: The policy rule that matched the in-flight dispatch (#6044). Cleared at
#: the start of each ``dispatch`` and reset when it returns, so a step
#: refused before its own gate names no rule. Set right after the policy
#: gate (and by the step gate of a multi-step operation). The same two
#: writers as :data:`policy_decision_var` read it, for
#: ``audit_log.policy_rule`` and ``policy_version``; the approval queue
#: writes it only on its "request" row and on the new ``approval_request``
#: row. ``None`` where no gate ran.
policy_rule_var: ContextVar[RuleStamp | None] = ContextVar(
    "policy_rule",
    default=None,
)


#: ContextVar carrying the ``reveal_secret`` opt-in of a dispatch (#2467).
#: Bound in :func:`~meho_backplane.operations.dispatcher.dispatch` with a
#: token/finally reset scoping it to the dispatch -- the same
#: bound-at-a-boundary / read-at-the-write-call-site discipline as
#: :data:`policy_decision_var`. Read by :func:`_build_audit_payload`, which
#: stamps ``payload["reveal_secret"]`` so "which calls returned the hidden
#: values vs. the default view" is queryable on the audit row. ``True`` =
#: the caller asked for the values (any operation); ``False`` = a secret
#: read returned its default view, names without values; ``None`` (every
#: other dispatch, and pre-gate usage errors) leaves the key absent.
reveal_secret_var: ContextVar[bool | None] = ContextVar(
    "reveal_secret",
    default=None,
)


def _row_stamp(result_status: str | None) -> RuleStamp | None:
    """The rule of :data:`policy_rule_var` for a row with *result_status*.

    A ``denied`` row of a call whose gate said ``run`` names ``gate:deny``
    (:func:`~meho_backplane.policy.stamp.refused_rule`).
    """
    stamp = policy_rule_var.get()
    return refused_rule(stamp) if result_status == "denied" else stamp


def policy_rule_columns(result_status: str | None = None) -> dict[str, Any]:
    """``policy_rule`` and ``policy_version`` of an audit row, from :data:`policy_rule_var`."""
    stamp = _row_stamp(result_status)
    if stamp is None:
        return {"policy_rule": None, "policy_version": None}
    return {"policy_rule": stamp.label(), "policy_version": stamp.policy_version}


def policy_rule_payload(result_status: str | None = None) -> dict[str, str]:
    """``{"policy_rule_shadow": ...}`` when the gate decided against the evaluator.

    The row's ``policy_rule`` is then
    ``gate:<verdict>``, and this key keeps the evaluator's rule with the
    ``(shadow)`` mark. Empty for every other row; the old evaluator never
    runs, so no new row has the key.
    """
    stamp = _row_stamp(result_status)
    if stamp is None or stamp.shadow is None:
        return {}
    return {"policy_rule_shadow": stamp.shadow.label()}


def resolve_audit_session_id() -> uuid.UUID | None:
    """Session id to store on an audit row or a parked approval request.

    It is :func:`resolve_agent_session_id`, and when that is ``None`` the id
    the CLI sent in ``Meho-Session-Id`` (:data:`client_session_id_var`).
    Only writers of audit rows and approval requests use it. Code that
    treats a session as an agent session (the reflex advisory, lessons
    retrievals) keeps using :func:`resolve_agent_session_id`.
    """
    session_id = resolve_agent_session_id()
    if session_id is not None:
        return session_id
    return client_session_id_var.get()


#: Payload key of an audit row whose ``agent_session_id`` is the CLI login
#: session (``Meho-Session-Id``), not an agent run or an MCP session. The
#: value is ``True``; the key is absent on every other row. Readers that
#: count agent sessions skip such rows (:func:`agent_session_rows`).
SESSION_FROM_CLIENT_KEY: Final[str] = "session_from_client"

#: Payload key of the CLI command path (:data:`client_command_var`) on a row
#: of a CLI login session. Written only with ``AUDIT_SESSION_LINKS`` on.
CLI_COMMAND_KEY: Final[str] = "cli_command"


def session_is_from_client() -> bool:
    """Return True when the current session id is the CLI login session.

    That is the case when no agent run or MCP session is bound and the
    ``meho`` CLI sent ``Meho-Session-Id``.
    """
    return resolve_agent_session_id() is None and client_session_id_var.get() is not None


def payload_session_from_client(payload: object) -> bool:
    """Return True when an audit row *payload* says its session id came from the CLI."""
    return isinstance(payload, dict) and payload.get(SESSION_FROM_CLIENT_KEY) is True


def agent_session_rows() -> ColumnElement[bool]:
    """SQL condition: the row's session id is not a CLI login session.

    True for a row without :data:`SESSION_FROM_CLIENT_KEY`, so rows of
    agent runs, MCP sessions and rows with no session id all pass.
    """
    condition: ColumnElement[bool] = (
        AuditLog.payload[SESSION_FROM_CLIENT_KEY].as_boolean().is_not(True)
    )
    return condition


def resolve_agent_session_id() -> uuid.UUID | None:
    """Resolve the effective session id for audit lineage on the current task.

    One read shared by every audit writer that must anchor a row in the
    G8.2 session-replay graph (``audit_log.agent_session_id``). Two bind
    sources exist for "the session this dispatch belongs to", each set at
    its own boundary:

    * :data:`agent_session_id_var` — bound by the
      :class:`~meho_backplane.agent.invocation.AgentInvoker` around an
      agent run's bounded loop (the run id doubles as the session id).
      Checked first: inside an agent loop the run is the session, even
      when the loop itself was started over MCP.
    * The ``mcp_session_id`` **structlog** contextvar — bound by
      :func:`~meho_backplane.mcp.server._bind_mcp_session_id` from the
      inbound ``Mcp-Session-Id`` header (stored as the canonical UUID
      string). This is how a *direct* operator dispatch over MCP carries
      the same session anchor its envelope rows get from
      :func:`~meho_backplane.mcp.audit.write_mcp_audit_row`. Since #4672
      :func:`write_audit_row` reads it too, so the operation row of a
      direct MCP ``call_operation`` (ok, error or denied) and every
      operation an MCP tool runs inside carry the MCP session id.

    A client-credential service principal that dispatches over the REST
    chassis with a ``work_ref`` reaches the first source too:
    ``call_operation`` binds :data:`agent_session_id_var` to the session id
    of the principal's orchestration run for that work_ref
    (:mod:`meho_backplane.operations.addon_orchestration`, #3446).

    Returns ``None`` outside these contexts (chassis HTTP without such a
    binding, system sweeps) — the correct value for the nullable column. A bound-but-malformed
    ``mcp_session_id`` is a programming error (the binder only binds
    canonical UUID strings); it is logged and treated as unbound, the
    same fail-soft posture :func:`meho_backplane.mcp.audit._resolve_uuid_contextvar`
    takes (#2086 approval-lineage fix).
    """
    session_id = agent_session_id_var.get()
    if session_id is not None:
        return session_id
    raw = structlog.contextvars.get_contextvars().get("mcp_session_id")
    if raw is None:
        return None
    if not isinstance(raw, str):
        _log.warning("audit_lineage_malformed_mcp_session_id", value=raw)
        return None
    try:
        return uuid.UUID(raw)
    except ValueError:
        _log.warning("audit_lineage_malformed_mcp_session_id", value=raw)
        return None


@dataclass(frozen=True, slots=True)
class AgentRunAuditMeta:
    """Per-tool-call audit metadata sourced from the active agent run.

    Carried alongside :data:`agent_session_id_var` so the dispatcher's
    per-tool-call audit row records *which model the agent ran against*
    and *which provider served it* at the moment the tool fired, even
    though those facts live durably on the ``agent_run`` parent row
    (:class:`~meho_backplane.db.models.AgentRun.provider` /
    :attr:`AgentRun.model`). Stamping them onto each per-tool-call row
    is what makes a row-by-row audit forensically self-contained -- a
    consumer reading one ``audit_log`` row in isolation can attribute
    cost + model regression without joining against ``agent_run``.

    Fields are frozen by ``frozen=True`` so the meta handed to a tool
    cannot mutate mid-run; ``slots=True`` keeps the per-row overhead
    minimal (the meta is read once per dispatch).

    ``cost`` is intentionally typed ``object``: the substrate carries
    cost as a :class:`~decimal.Decimal` on the ``agent_run`` row but
    the audit payload is JSON-shaped and Decimal does not survive the
    encoder unaided. The dispatcher's audit payload composer
    (:func:`_build_audit_payload`) string-coerces a Decimal to keep
    arithmetic precision intact on the wire. ``None`` indicates "cost
    not yet attributed" (the G11.5 multi-provider routing slice will
    wire per-call cost; v0.2's agent runs leave the column NULL and
    this field carries ``None`` in lockstep).
    """

    model: str | None
    provider: str | None
    cost: object | None = None


#: ContextVar carrying the active agent run's :class:`AgentRunAuditMeta`
#: snapshot. Bound by the same boundary that binds
#: :data:`agent_session_id_var` (the
#: :class:`~meho_backplane.agent.invocation.AgentInvoker`) so the two
#: contextvars travel together. ``None`` outside an agent run.
agent_run_audit_meta_var: ContextVar[AgentRunAuditMeta | None] = ContextVar(
    "agent_run_audit_meta",
    default=None,
)


#: Prefix matching the FastAPI audit middleware's ``audit_*`` contextvar
#: convention (:data:`meho_backplane.audit._AUDIT_PAYLOAD_PREFIX`).
#: Connector handlers that need to enrich the dispatcher's audit row
#: bind e.g. ``structlog.contextvars.bind_contextvars(
#: audit_state_before=..., audit_state_after=...)`` before returning;
#: :func:`_build_audit_payload` strips the prefix and merges the
#: result into the payload, mirroring the chassis HTTP behaviour so
#: the typed-op dispatch path and the FastAPI route path produce the
#: same shape of audit row.
#:
#: A handler's binds last for one dispatch (#5211): the dispatcher takes
#: :func:`snapshot_audit_extras` on entry and :func:`restore_audit_extras`
#: on exit, so the next call in the same context, a composite parent row
#: written after its child, and the MCP / REST row around the call do not
#: carry them. Keys the caller bound before the dispatch (the approved
#: run's ``audit_approval_request_id``, a route's own labels) still reach
#: the row and are kept afterwards.
_AUDIT_PAYLOAD_PREFIX: str = "audit_"


def snapshot_audit_extras() -> dict[str, Any]:
    """Return the ``audit_*`` keys bound in the current context, ``None`` values too."""
    return {
        key: value
        for key, value in structlog.contextvars.get_contextvars().items()
        if key.startswith(_AUDIT_PAYLOAD_PREFIX)
    }


def restore_audit_extras(snapshot: dict[str, Any]) -> None:
    """Put the ``audit_*`` keys back as they were in *snapshot*.

    A key bound since the snapshot is unbound; a key whose value changed,
    or that was unbound, gets its old value back.
    """
    current = snapshot_audit_extras()
    added = [key for key in current if key not in snapshot]
    if added:
        structlog.contextvars.unbind_contextvars(*added)
    changed = {
        key: value
        for key, value in snapshot.items()
        if key not in current or current[key] is not value
    }
    if changed:
        structlog.contextvars.bind_contextvars(**changed)


def _resolve_audit_extras_from_contextvars() -> dict[str, Any]:
    """Build the ``audit_*``-contextvar extras dict for the audit payload.

    Reads every key in the current structlog contextvar context whose
    name starts with :data:`_AUDIT_PAYLOAD_PREFIX`, strips the prefix,
    and returns the result as a fresh dict. ``None`` values are
    dropped so a handler can ``bind_contextvars(audit_kind=None)`` to
    intentionally omit a key without writing ``"kind": null``.

    Mirrors :func:`meho_backplane.audit._resolve_audit_payload` (the
    FastAPI middleware's collector). Duplicated rather than imported
    because the dispatcher path and the chassis HTTP middleware path
    must remain decoupled in their imports — but the on-the-wire
    payload shape stays identical so audit consumers (G8.1 audit
    query, G8.2 audit replay) can treat both the same.
    """
    out: dict[str, Any] = {}
    for key, value in structlog.contextvars.get_contextvars().items():
        if not key.startswith(_AUDIT_PAYLOAD_PREFIX):
            continue
        if value is None:
            continue
        stripped = key[len(_AUDIT_PAYLOAD_PREFIX) :]
        if stripped:
            out[stripped] = value
    return out


def _build_audit_payload(
    descriptor: EndpointDescriptor,
    params_hash: str,
    result_status: str,
    *,
    redaction_policy_id: str | None = None,
    handle_metadata: dict[str, Any] | None = None,
    error_extras: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compose the ``audit_log.payload`` dict for the dispatcher row.

    Default fields (descriptor, params_hash, result_status,
    parent_audit_id-mirror, agent-run mirror) are merged with any
    ``audit_*`` contextvars bound by the connector handler — see
    :func:`_resolve_audit_extras_from_contextvars`. The
    parent_audit_id mirror in the payload remains for the v0.2
    broadcast-event surface (the broadcast schema is JSON-shaped and
    consumers parse the payload, not the audit row); the canonical
    linkage lives in the real ``audit_log.parent_audit_id`` column
    added by migration ``0006`` and written by
    :func:`write_audit_row`.

    Agent-run attribution (G11.4-T5 #1074): when the dispatch fires
    from inside an agent loop -- :data:`agent_session_id_var` is set
    by the :class:`~meho_backplane.agent.invocation.AgentInvoker`
    around the loop -- the ``model`` / ``provider`` / ``cost`` from
    the active :class:`AgentRunAuditMeta` snapshot land in the
    payload alongside the session id. This makes a per-tool-call
    audit row forensically self-contained: a consumer reading one
    row can attribute "which model said this" / "what did it cost"
    without joining against the ``agent_run`` table.

    *redaction_policy_id* is the connector-boundary redaction
    middleware's resolved policy id (G11.4-T2 #1071); the manifest
    itself lands in the dedicated ``redaction_manifest`` column
    (migration ``0030``), but mirroring the policy id into the
    JSON payload keeps the broadcast-event surface (which serialises
    ``payload``, not the dedicated columns) attribution-complete.

    *handle_metadata* is the JsonFlux reducer's per-dispatch handle
    summary (G0.15-T8 #1219) -- ``handle_id`` + ``total_rows`` +
    ``sample_rows_returned``. Present on the success path of any
    reducing dispatch; ``None`` on pass-through reduces (small
    payloads) and on every error-path audit write. The keys land
    verbatim under the audit payload so a consumer reading one row
    attributes *"the agent saw N of M rows materialized as handle
    <uuid>"* without joining the reducer's in-memory state.

    *error_extras* (#2680) is the structured error envelope the dispatcher
    built for an error-path row -- the same ``OperationResult.extras`` the
    caller receives (``error_code``, plus ``http_status`` +
    ``upstream_message`` when the failure was an upstream HTTP error, and
    the per-builder diagnostic fields). It lands verbatim under a nested
    ``payload["error"]`` so a failed dispatch's durable audit row records
    *why* it failed rather than only ``result_status='error'``, closing
    the forensics gap where the approver's ephemeral surface saw the real
    error but the ledger did not. ``None`` (and ``{}``) on a success write;
    the row of a run that stopped because a step waits or was denied (#4275)
    carries that result's extras here too. The envelope
    is already Tier-1-redacted + capped by the ``operations/_errors.py``
    builders, so persisting it to the durable ledger adds no leak surface;
    it is threaded to the audit row only.
    """
    payload = _build_core_payload(
        descriptor,
        params_hash,
        result_status,
        redaction_policy_id=redaction_policy_id,
        handle_metadata=handle_metadata,
    )
    return _add_handler_extras_and_error(payload, descriptor, error_extras)


def _build_core_payload(
    descriptor: EndpointDescriptor,
    params_hash: str,
    result_status: str,
    *,
    redaction_policy_id: str | None = None,
    handle_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The part of the payload that MEHO's own code builds (#6452).

    Everything of :func:`_build_audit_payload` except the handler's
    ``audit_*`` extras and the ``error`` envelope. A short row keeps keys of
    this part only (:func:`~meho_backplane.operations.audit_row_safe.short_row_payload`).
    """
    payload: dict[str, Any] = {
        "op_id": descriptor.op_id,
        "params_hash": params_hash,
        "source_kind": descriptor.source_kind,
        "connector_product": descriptor.product,
        "connector_version": descriptor.version,
        "connector_impl_id": descriptor.impl_id,
        "result_status": result_status,
    }
    parent_audit_id = parent_audit_id_var.get()
    if parent_audit_id is not None:
        payload["parent_audit_id"] = str(parent_audit_id)
    if redaction_policy_id is not None:
        payload["redaction_policy_id"] = redaction_policy_id
    if handle_metadata is not None:
        # The reducer ships pre-coerced primitives (``handle_id`` already
        # a UUID-as-str, ``total_rows`` an int, ``sample_rows_returned``
        # an int) so the dict merges into the JSON payload verbatim.
        payload.update(handle_metadata)
    # Contextvar-bound lineage mirrors (agent-run attribution, runbook
    # correlation, credential_read reveal choice) for the broadcast-event
    # surface; the canonical values live in dedicated ``audit_log`` columns.
    _apply_contextvar_lineage_mirrors(payload)
    payload.update(policy_rule_payload(result_status))
    payload.update(op_id=descriptor.op_id, op_class=descriptor_op_class(descriptor))
    return payload


def _add_handler_extras_and_error(
    payload: dict[str, Any],
    descriptor: EndpointDescriptor,
    error_extras: dict[str, Any] | None,
) -> dict[str, Any]:
    """Add the handler's ``audit_*`` extras and the error envelope to *payload*."""
    # Handler-bound extras last so a handler can intentionally override
    # a default (e.g. a future per-op result_status override); the
    # default keys are documented + load-bearing for audit consumers,
    # so this layering is the explicit knob, not an accidental coupling.
    payload.update(_resolve_audit_extras_from_contextvars())
    # The op that ran, not a route's own label (e.g. agent.run) still bound.
    payload.update(op_id=descriptor.op_id, op_class=descriptor_op_class(descriptor))
    # #2680: the structured error envelope is authoritative for an error
    # row, so it lands last -- after the handler-extras merge -- under a
    # dedicated ``error`` key that cannot collide with the structural /
    # lineage keys above. Absent (or empty) for every non-error write.
    if error_extras:
        payload["error"] = dict(error_extras)
    return payload


def _apply_contextvar_lineage_mirrors(payload: dict[str, Any]) -> None:
    """Mirror the dispatch's contextvar-bound lineage keys into *payload*.

    The canonical values live in dedicated ``audit_log`` columns (written
    by :func:`write_audit_row`); these JSON-payload mirrors exist for the
    broadcast-event surface, whose consumers parse ``payload`` rather than
    the columns. Each key is present only when its contextvar is bound:

    * session attribution -- ``agent_session_id``, the same value the
      row's column gets from :func:`resolve_audit_session_id` (the agent
      run id inside MEHO's own agent loop, G11.4-T5 #1074, else the MCP
      session id of a direct MCP call, #4672), plus the ``model`` /
      ``provider`` / ``cost`` from the active :class:`AgentRunAuditMeta`
      snapshot (the ``agent_run`` row holds the durable copy; this is the
      per-row attribution slice);
    * runbook correlation (G12.1-T2 #1294) -- ``run_id`` / ``step_id``,
      ``None`` outside a runbook step execution;
    * reveal choice (#2467) -- ``reveal_secret`` (bool): ``True`` when the
      caller asked for the hidden values of the answer (any operation),
      ``False`` when a secret read returned its default view; the key stays
      absent for every other dispatch;
    * caller gone (#3696) -- ``caller_gone_at`` (ISO-8601), present only when
      the caller of a synchronous request disconnected before this row was
      written (:mod:`meho_backplane.operations.caller_gone`). The operation
      still ran to the end.
    """
    agent_session_id = resolve_audit_session_id()
    if agent_session_id is not None:
        payload["agent_session_id"] = str(agent_session_id)
    meta = agent_run_audit_meta_var.get()
    if meta is not None:
        if meta.model is not None:
            payload["agent_model"] = meta.model
        if meta.provider is not None:
            payload["agent_provider"] = meta.provider
        if meta.cost is not None:
            # ``Decimal`` survives the encoder as a string so cost
            # arithmetic stays precise on the wire; pass other shapes
            # (a numeric provider that wires a ``float`` cost, for
            # example) through verbatim. JSON-incompatible shapes are
            # the meta producer's responsibility, not this layer's.
            payload["agent_cost"] = str(meta.cost) if isinstance(meta.cost, Decimal) else meta.cost
    run_id = run_id_var.get()
    if run_id is not None:
        payload["run_id"] = str(run_id)
    step_id = step_id_var.get()
    if step_id is not None:
        payload["step_id"] = step_id
    reveal_secret = reveal_secret_var.get()
    if reveal_secret is not None:
        payload["reveal_secret"] = reveal_secret
    gone_at = caller_gone_at()
    if gone_at is not None:
        payload["caller_gone_at"] = gone_at.isoformat()


def _resolve_target_id(target: Any) -> uuid.UUID | None:
    """Extract ``target.id`` when it's a real :class:`UUID`; else ``None``.

    The audit row column is nullable -- tenant-wide ops (no target)
    leave it NULL, and a duck-typed test target without a UUID-shaped
    id also lands as NULL rather than failing the insert.
    """
    raw = getattr(target, "id", None) if target is not None else None
    return raw if isinstance(raw, uuid.UUID) else None


async def _apply_principal_name(
    session: AsyncSession, operator: Operator, *payloads: dict[str, Any]
) -> None:
    """Store the caller's display name in ``payload["principal_name"]`` (#4029).

    Audit readers (``meho audit show`` / ``query``, the console) read the
    name from this key, the same key the MCP wrapper rows and the approval
    rows use. The name always belongs to the row's ``operator_sub``. On an
    approved run that is the approver when a person approves through the
    console, CLI or REST, and the agent when MEHO's own agent waits for
    the approval and resumes the run itself. The name comes from
    :func:`~meho_backplane.auth.display_name.principal_display_name`, so an
    agent token without a ``name`` claim gets the registered agent name or
    its client id (#3885). Left out when there is no name at all.
    """
    name = await principal_display_name(session, operator)
    if name:
        for payload in payloads:
            payload["principal_name"] = name


class AuditCommitError(RuntimeError):
    """The DISPATCH audit row could not be committed.

    Raised by :func:`audit_safe` when ``require_audit`` is
    set (every completed-handler success path) and
    :func:`write_audit_row` fails. Per CLAUDE.md postulate 7 / v0.1-spec
    §6 the durable audit row is a hard precondition of a successful
    return, so the dispatcher converts this into an ``audit_commit_failed``
    result (``execution_outcome='uncertain'``, ``retry=False``) rather than
    reporting ``status='ok'`` for a call that left no governance-grade
    record.
    """


# code-quality-allow: was 99 lines on main before #3733; the required
# event_class argument adds a few lines. Splitting it is out of scope here.
async def write_audit_row(
    *,
    audit_id: uuid.UUID,
    event_class: AuditEventClass,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params_hash: str,
    result_status: str,
    duration_ms: float,
    raw_payload: Any | None = None,
    redaction_manifest: list[dict[str, Any]] | None = None,
    redaction_policy_id: str | None = None,
    handle_metadata: dict[str, Any] | None = None,
    error_extras: dict[str, Any] | None = None,
) -> None:
    """Insert one ``audit_log`` row for this dispatch.

    Helper-owned session: opens, inserts, commits. Per the parent issue
    body, audit writes are synchronous from the dispatcher's perspective
    -- the :class:`OperationResult` returned by :func:`dispatch` is
    consistent with the row that landed. Audit failures bubble up to
    the caller (the dispatcher's surrounding ``try`` converts them into
    structured ``connector_error`` rather than crashing the request).

    The payload shape is documented in :func:`_build_audit_payload`.
    *raw_payload* / *redaction_manifest* / *redaction_policy_id* are
    the connector-boundary redaction middleware's three artefacts
    (G11.4-T2 #1071): the raw connector response, the engine's
    manifest, and the resolved policy id. Error-path rows (handler
    raised before producing a response) leave them ``None``; the
    columns are nullable per migration ``0030``.

    *error_extras* (#2680) is the error row's structured envelope,
    forwarded to :func:`_build_audit_payload` where it lands under
    ``payload["error"]``. ``None`` on a success write.

    *event_class* (#3733) is declared by the caller, which knows what
    happened: ``operation_execution`` when the operation ran (``ok``,
    ``error``, or stopped part-way because a step waits for approval or was
    denied, #4275), ``policy_decision`` when a gate refused it before it ran.

    Before the row is stored, every text and number in ``payload``,
    ``raw_payload`` and ``redaction_manifest`` is made storable
    (:func:`~meho_backplane.operations.audit_row_safe.make_storable`, #6452).
    When a character or a number was replaced, ``payload`` gets
    ``text_changed: true``. When the insert of the full row still fails, for
    a reason other than "the database cannot be reached", one short row is
    stored instead (see :func:`_write_short_row`). Only when that insert
    fails too does this function raise. A cancel of the task during the
    write is raised after the write ends (:func:`_run_to_end`), and
    ``duration_ms`` is cut to the largest value the column holds.
    """
    core = _build_core_payload(
        descriptor,
        params_hash,
        result_status,
        redaction_policy_id=redaction_policy_id,
        handle_metadata=handle_metadata,
    )
    payload = _add_handler_extras_and_error(dict(core), descriptor, error_extras)
    # A handler can name the target it changed: that row comes before the
    # target of the call.
    target_id = changed_target_id() or _resolve_target_id(target)
    parent_audit_id = parent_audit_id_var.get()
    # The session this row belongs to (#4672): the agent run's id inside
    # MEHO's own agent loop (G11.4-T5 #1074), else the ``Mcp-Session-Id``
    # of a direct MCP call, so the operation row carries the same session
    # as its MCP tool row and the session replay finds it. ``None`` only
    # for a call with neither (REST / CLI, system sweeps).
    agent_session_id = resolve_audit_session_id()
    # G12.1-T2 #1294 -- read the runbook correlation contextvars. The
    # columns (``run_id`` / ``step_id``) are added by migration ``0034``
    # (G12.1-T1 #1292). We pass them only when the model carries the
    # columns so this module stays forward-compatible while #1292 is
    # not yet merged into the base branch.
    run_id = run_id_var.get()
    step_id = step_id_var.get()
    runbook_kwargs: dict[str, Any] = {}
    if hasattr(AuditLog, "run_id"):
        runbook_kwargs["run_id"] = run_id
    if hasattr(AuditLog, "step_id"):
        runbook_kwargs["step_id"] = step_id
    # work_ref I1-T1 #1655 -- read the external change-ticket reference
    # off the contextvar. Same hasattr forward-compat guard as the
    # runbook columns: the ``work_ref`` column is added by migration
    # ``0039`` and the bind source is a separate task (I1-T2), so this
    # is ``None`` until a caller binds the var.
    if hasattr(AuditLog, "work_ref"):
        runbook_kwargs["work_ref"] = work_ref_var.get()
    # policy-gate verdict (#130) -- read the dispatch-scoped var the
    # dispatcher bound after the gate decided. Same hasattr forward-compat
    # guard as the runbook / work_ref columns: the ``policy_decision`` column
    # is added by migration ``0051``. ``None`` when no gate ran for this row.
    if hasattr(AuditLog, "policy_decision"):
        runbook_kwargs["policy_decision"] = policy_decision_var.get()
    runbook_kwargs.update(policy_rule_columns(result_status))
    # The kind of caller: of the login that runs the call, the
    # same login as ``operator_sub``. On an approved run that is who runs it.
    runbook_kwargs.update(caller_columns(operator))
    row_fields: dict[str, Any] = {
        "id": audit_id,
        "occurred_at": datetime.now(UTC),
        "operator_sub": operator.sub,
        "actor_sub": resolve_actor_sub(),
        "secret_read_as": current_secret_read_as(),
        "tenant_id": operator.tenant_id,
        "target_id": target_id,
        "parent_audit_id": parent_audit_id,
        "agent_session_id": agent_session_id,
        "method": "DISPATCH",
        "path": descriptor.op_id,
        "status_code": status_code_for_result(result_status),
        # #3695: the request's correlation id. A standing-grant
        # auto-approval row written for this call carries the same
        # value, so the approval links forward to this row.
        "request_id": current_request_id(),
        "duration_ms": clamp_duration_ms(duration_ms),
        **runbook_kwargs,
    }
    await _run_to_end(
        _store_row(
            row_fields=row_fields,
            event_class=event_class,
            operator=operator,
            core=core,
            payload=payload,
            raw_payload=raw_payload,
            redaction_manifest=redaction_manifest,
            error_extras=error_extras,
            audit_query=is_audit_query_op(descriptor.op_id),
        ),
        audit_id=audit_id,
    )


async def _run_to_end(write: Coroutine[Any, Any, None], *, audit_id: uuid.UUID) -> None:
    """Run the audit *write* to its end, also when this task is cancelled (#6452).

    The call already ran, so its row must not be lost half-way. On a cancel
    the write goes on in its own task; when it is done, the cancel is raised.
    """
    task = asyncio.ensure_future(write)
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        if task.cancelled():
            raise
        while not task.done():
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait({task})
        failure = None if task.cancelled() else task.exception()
        if failure is not None:
            _log.warning(
                "audit_write_failed_after_cancel",
                audit_id=str(audit_id),
                error_class=type(failure).__name__,
            )
        raise


async def _store_row(
    *,
    row_fields: dict[str, Any],
    event_class: AuditEventClass,
    operator: Operator,
    core: dict[str, Any],
    payload: dict[str, Any],
    raw_payload: Any | None,
    redaction_manifest: list[dict[str, Any]] | None,
    error_extras: dict[str, Any] | None,
    audit_query: bool,
) -> None:
    """Store the full row; store the short row when the database refuses it (#6452).

    *audit_query* says whether the row is the row of an audit query: then it
    gets no ``caller`` block (:mod:`meho_backplane.auth.caller_record`).
    """
    try:
        async with get_sessionmaker()() as session:
            await _apply_principal_name(session, operator, core, payload)
            apply_client_block(core, operator)
            apply_client_block(payload, operator)
            apply_caller_block(core, operator, audit_query=audit_query)
            apply_caller_block(payload, operator, audit_query=audit_query)
            columns, changed = _storable_columns(payload, raw_payload, redaction_manifest)
            session.add(
                AuditLog(**row_fields, event_class=event_class, audit_query=audit_query, **columns)
            )
            await session.commit()
    except Exception as exc:
        if is_database_unreachable(exc):
            raise
        short = short_row_payload(exc, core, error_extras=error_extras, payload=payload)
        await _write_short_row(row_fields, event_class, short, exc, audit_query=audit_query)
        return
    if changed:
        AUDIT_TEXT_CHANGED_TOTAL.inc()


def _storable_columns(
    payload: dict[str, Any],
    raw_payload: Any | None,
    redaction_manifest: list[dict[str, Any]] | None,
) -> tuple[dict[str, Any], bool]:
    """The three JSON columns made storable, and whether a text or number was replaced.

    When one was, ``payload`` gets ``text_changed: true``. Only this function
    sets that key, and only :func:`_write_short_row` sets ``full_row_lost``:
    a key of either name from anywhere else (a handler's extra) is dropped.
    """
    stored_payload, payload_changed = storable_and_changed(payload)
    stored_raw, raw_changed = storable_and_changed(raw_payload)
    stored_manifest, manifest_changed = storable_and_changed(redaction_manifest)
    stored_payload.pop(TEXT_CHANGED, None)
    stored_payload.pop(FULL_ROW_LOST, None)
    changed = payload_changed or raw_changed or manifest_changed
    if changed:
        stored_payload[TEXT_CHANGED] = True
    columns = {
        "payload": stored_payload,
        "raw_payload": stored_raw,
        "redaction_manifest": stored_manifest,
    }
    return columns, changed


async def _write_short_row(
    row_fields: dict[str, Any],
    event_class: AuditEventClass,
    short_payload: dict[str, Any],
    cause: BaseException,
    *,
    audit_query: bool,
) -> None:
    """Store the short row when the full row of a call could not be stored (#6452).

    The short row keeps the fixed columns (who, when, tenant, target,
    operation, status, ticket id, request id) and the *short_payload* from
    :func:`~meho_backplane.operations.audit_row_safe.short_row_payload`: the
    payload keys that MEHO's own code builds, a small ``error`` with the error
    code and the approval request id, and a ``full_row_lost`` mark with the
    error class. It holds none of the text of the target or of a handler.
    When this insert fails too, the error is raised: the caller then answers
    ``audit_commit_failed``.
    """
    error_class = type(cause).__name__
    _log.warning(
        "audit_full_row_lost",
        audit_id=str(row_fields["id"]),
        op_id=row_fields["path"],
        request_id=row_fields["request_id"],
        error_class=error_class,
    )
    AUDIT_FULL_ROW_LOST_TOTAL.labels(error_class=error_class).inc()
    columns, changed = _storable_columns(short_payload, None, None)
    columns["payload"][FULL_ROW_LOST] = {"error_class": error_class}
    async with get_sessionmaker()() as session:
        session.add(
            AuditLog(
                **row_fields,
                event_class=event_class,
                audit_query=audit_query,
                payload=columns["payload"],
            )
        )
        await session.commit()
    if changed:
        AUDIT_TEXT_CHANGED_TOTAL.inc()


async def audit_safe(
    *,
    audit_id: uuid.UUID,
    event_class: AuditEventClass,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params_hash: str,
    result_status: str,
    duration_ms: float,
    raw_payload: Any | None = None,
    redaction_manifest: list[dict[str, Any]] | None = None,
    redaction_policy_id: str | None = None,
    handle_metadata: dict[str, Any] | None = None,
    error_extras: dict[str, Any] | None = None,
    require_audit: bool = False,
) -> uuid.UUID | None:
    """Write the dispatch audit row; return a committed receipt.

    A dispatch publishes no Broadcast event (#3758): the feed carries
    deliberate agent announcements only, and this row is the record.

    Audit-row failures are gated by *require_audit* (S07, #295):

    * ``require_audit=False`` (the default; the deny / error / announce
      callers) -- an audit-insert failure is
      recorded via ``dispatch_audit_failed`` and swallowed. The caller
      keeps the outcome it already decided.
    * ``require_audit=True`` (the success path of every completed
      handler, read or write, and the row of a multi-step operation that
      stopped because a step waits or was denied, #4275) -- the durable DISPATCH row is a hard
      precondition of a successful return (CLAUDE.md postulate 7 /
      v0.1-spec §6). An audit-insert failure is still logged, and then
      :exc:`AuditCommitError` is raised so the caller fails the
      operation instead of reporting ``status='ok'`` for a call with no
      governance-grade record.

    *raw_payload* / *redaction_manifest* / *redaction_policy_id* are
    the connector-boundary redaction artefacts (G11.4-T2 #1071);
    forwarded to :func:`write_audit_row`.

    *error_extras* (#2680) is the built error result's structured
    envelope. It is forwarded to :func:`write_audit_row` and lands under
    ``payload["error"]`` on the durable row. ``None`` on every non-error
    write.

    *event_class* (#3733) is forwarded to :func:`write_audit_row`; see
    there for which class each caller declares.
    """
    try:
        await write_audit_row(
            audit_id=audit_id,
            event_class=event_class,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
            result_status=result_status,
            duration_ms=duration_ms,
            raw_payload=raw_payload,
            redaction_manifest=redaction_manifest,
            redaction_policy_id=redaction_policy_id,
            handle_metadata=handle_metadata,
            error_extras=error_extras,
        )
    except Exception as audit_exc:
        _log.exception(
            "dispatch_audit_failed",
            op_id=descriptor.op_id,
            result_status=result_status,
            operator_sub=operator.sub,
            request_id=current_request_id(),
            target=getattr(target, "name", None),
            target_id=str(_resolve_target_id(target) or ""),
        )
        if require_audit:
            # Completed-handler success path: the DISPATCH row is a hard
            # precondition of a successful return. Fail the operation so
            # the caller never sees status=ok for a call that left no
            # durable audit record.
            raise AuditCommitError(
                f"DISPATCH audit row could not be committed for {descriptor.op_id}"
            ) from audit_exc
        return None
    return audit_id


async def audit_rejection_safe(
    *,
    audit_id: uuid.UUID,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params_hash: str,
    result_status: str,
    duration_ms: float,
) -> uuid.UUID | None:
    """Write one audit row for a pre-execution rejection; no broadcast (#3500).

    Returns the row id when the row committed, ``None`` when the write
    failed, like :func:`audit_safe`. The caller puts it on the result with
    :func:`with_audit_receipt` so the refused call can be linked to its row
    (#4669).

    Used for the abuse-control rejections (rate limit / concurrent-op cap):
    the over-limit event must be audited (spec §6), but -- unlike a policy
    denial, which is a rare governance event worth broadcasting -- it must
    NOT publish a broadcast. Under a flood every rejection would otherwise
    emit one ``XADD`` into the tenant's coordination feed, amplifying the
    very load the limiter exists to shed and spamming the feed.

    The row is written **fail-open**: an audit-insert failure is logged, not
    raised, so a Valkey/DB wobble cannot turn a cheap rejection into a 500.
    The request changed nothing, so a missing audit row for a rejected call
    is a monitoring gap, not a correctness one -- the opposite of the
    write-class success path's fail-closed ``require_audit`` contract.

    The row is always ``event_class='policy_decision'`` (#3733): a gate
    refused the call and nothing ran.
    """
    try:
        await write_audit_row(
            audit_id=audit_id,
            event_class=AuditEventClass.POLICY_DECISION,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
            result_status=result_status,
            duration_ms=duration_ms,
        )
    except Exception:
        _log.exception(
            "dispatch_rejection_audit_failed",
            op_id=descriptor.op_id,
            result_status=result_status,
            operator_sub=operator.sub,
        )
        return None
    return audit_id


def with_audit_receipt(result: OperationResult, receipt: uuid.UUID | None) -> OperationResult:
    """Return *result* with *receipt* as its ``audit_id``; unchanged when there is none.

    Every path that writes an audit row for a result it already built uses
    this: the error row (#3864) and every refusal row (#4669). The result
    stays as it is when the row did not commit (``receipt is None``) or when
    it already carries an ``audit_id``, so ``audit_id: null`` keeps meaning
    "no audit row was written".
    """
    if receipt is None or result.audit_id is not None:
        return result
    return result.model_copy(update={"audit_id": receipt})
