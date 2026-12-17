# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MCP-specific audit-row writer (G0.5-T5).

The chassis :class:`~meho_backplane.audit.AuditMiddleware` writes one
row per authenticated HTTP request. The MCP transport is JSON-RPC over
``POST /mcp``, so the chassis middleware would attribute every MCP call
to a single envelope-level row regardless of how many ``tools/call`` or
``resources/read`` invocations live inside it. That's the wrong
granularity: compliance queries (G8) want one row per operation, not
per JSON-RPC POST.

T5 splits the responsibilities:

* :class:`~meho_backplane.audit.AuditMiddleware` skips ``/mcp`` paths
  (path-prefix exclusion added in this Task).
* MCP handlers wrap each operation in a try/finally that calls
  :func:`write_mcp_audit_row` before propagating the result or
  exception.

With ``AUDIT_WRAPPER_ROWS_RETIRED=true`` (#3757) the handlers call this
writer only when :func:`~meho_backplane.audit_cutover.wrapper_row_class`
asks for a row: a refused call, or a write tool with no record of its
own. Reads, ``call_operation`` and validation failures are recorded only
as request usage events.

Field semantics (matched against
:class:`~meho_backplane.db.models.AuditLog`):

* ``method`` — literal ``"MCP"``. Distinguishes MCP rows from HTTP
  rows at query time so G8's audit-trail filters can target either
  surface without joining on ``path``.
* ``path`` — ``"/mcp/tools/call/{tool_name}"`` or
  ``"/mcp/resources/read/{uri}"`` — synthetic, mirrors the
  HTTP-side ``path`` shape so dashboards that group by path see
  MCP and HTTP traffic in the same axis.
* ``status_code`` — derived from the handler outcome. The MCP
  transport itself returns 200 with JSON-RPC error envelopes; the
  status_code here is the *audit* projection, mapping the JSON-RPC
  outcome onto familiar HTTP semantics (400 / 403 / 404 / 500 / 200).
* ``payload`` — for ``tools/call``: ``{op_id, params_hash, op_class}``.
  For ``resources/read``: ``{uri, op_class: "read"}``. ``params_hash``
  is :func:`~meho_backplane.operations._validate.compute_audit_params_hash`
  of the arguments (a keyed hash with secret-named values left out), so
  G8 can answer "find all calls with these arguments" without persisting
  the arguments themselves.

Fail-closed contract: the helper raises on commit failure. The
caller's ``finally`` block surfaces the audit failure as a JSON-RPC
``-32603`` Internal Error and the operation is considered
unsuccessful — the same fail-closed posture the chassis
:class:`AuditMiddleware` enforces for HTTP routes.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import structlog

from meho_backplane.audit import _resolve_audit_payload
from meho_backplane.auth.caller_record import (
    MCP_SESSION_OPEN_PATH,
    apply_caller_block,
    caller_columns,
)
from meho_backplane.auth.client_identity import apply_client_block, clean_client_text
from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.display_name import principal_display_name
from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.policy.stamp import preview_rule_columns
from meho_backplane.request_usage.collector import current_request_id, note_request_status
from meho_backplane.settings import get_settings

__all__ = ["SESSION_OPEN_OP_ID", "write_mcp_audit_row", "write_mcp_session_open_row"]

#: ``payload["op_id"]`` of the one row written when an MCP session starts
#: (#6209). ``meho audit query --op-id mcp.session_open`` finds these rows.
SESSION_OPEN_OP_ID = "mcp.session_open"


def _resolve_uuid_contextvar(name: str) -> uuid.UUID | None:
    """Read structlog contextvar *name* and parse it as :class:`uuid.UUID`.

    Mirrors :func:`~meho_backplane.audit._resolve_target_id`: the binder
    stores the value as ``str(some_uuid)`` and this reader parses it
    back. Used for the graph columns on the MCP audit row:

    * ``mcp_session_id`` — bound by
      :func:`~meho_backplane.mcp.server._bind_mcp_session_id` from the
      inbound ``Mcp-Session-Id`` header (G8.2-T2 #1010); lands on
      ``AuditLog.agent_session_id``.
    * ``parent_audit_id`` — forward-compat hook (G8.2-T2 #1010): in v0.2
      no MCP caller binds it, but reading it now means a future
      tool-calls-tool flow only has to ``bind_contextvars`` the parent
      op's audit id for the closure walk (G8.2 recursive-CTE replay) to
      see the edge.
    * ``target_id`` — bound by
      :func:`~meho_backplane.targets.resolver.resolve_target` at its
      single exit point; lands on ``AuditLog.target_id`` for MCP outer-
      wrapper rows whose handler resolved a target (G0.15-T3 #1212).

    Unbound → ``None`` (the chassis-era default for HTTP rows, and the
    v0.2 default for ``parent_audit_id``). A bound value that fails the
    type / UUID-parse check is a programming error (the binders only
    bind canonical UUID strings); the row is still committed with the
    column ``None`` and the malformed value is logged so the invariant
    violation is visible rather than silently fatal.
    """
    raw = structlog.contextvars.get_contextvars().get(name)
    if raw is None:
        return None
    log = structlog.get_logger(__name__)
    if not isinstance(raw, str):
        log.error("mcp_audit_malformed_uuid_contextvar", name=name, value=raw)
        return None
    try:
        return uuid.UUID(raw)
    except ValueError:
        log.error("mcp_audit_malformed_uuid_contextvar", name=name, value=raw)
        return None


def _resolve_str_contextvar(name: str) -> str | None:
    """Read structlog contextvar *name* and return it when it's a non-empty string.

    Companion to :func:`_resolve_uuid_contextvar` for payload-only string
    fields. Used for ``target_name`` (G0.15-T3 #1212): the targets
    resolver binds the canonical name alongside ``target_id`` at its
    single exit point so the MCP outer-wrapper row carries both the
    typed id (for joins with ``audit_log_target_id_idx``) and the
    human-readable name in payload (so ``query_audit target=<name>``
    on the MCP envelope row finds the same value the inner DISPATCH
    row records).

    Unbound or non-string → ``None``. The reader is intentionally
    permissive (no error-level log) because the contextvar is optional
    by design — most MCP tool calls don't resolve a target, and the
    absence of a binding for those calls is the correct quiet path.
    """
    raw = structlog.contextvars.get_contextvars().get(name)
    if not isinstance(raw, str) or not raw:
        return None
    return raw


# code-quality-allow: linear fail-closed audit write; the length is a
# compliance-critical docstring documenting the merge + fail-closed contract,
# not branching logic — extracting helpers would fragment one DB transaction.
async def write_mcp_audit_row(
    *,
    event_class: AuditEventClass,
    operator: Operator,
    method: str,
    path: str,
    status_code: int,
    duration_ms: float,
    payload: dict[str, Any],
    audit_query: bool,
    request_id: uuid.UUID | None = None,
    audit_id: uuid.UUID | None = None,
    with_email: bool = True,
) -> uuid.UUID:
    """Commit one ``AuditLog`` row for an MCP tool call or resource read.

    Mirrors :func:`~meho_backplane.audit._write_audit_row` (the chassis
    HTTP audit-write helper) but takes its operator + tenant data from
    the validated :class:`Operator` rather than from contextvars. The
    MCP dispatcher already resolved the :class:`Operator` via
    :func:`~meho_backplane.mcp.auth.verify_mcp_jwt_and_bind`; passing it
    explicitly keeps the audit row's tenant attribution auditable at
    the call site rather than buried in a contextvar resolver.

    The final ``payload`` written to the row is the caller's explicit
    payload **merged on top of** any ``audit_*`` contextvars routed
    through :func:`~meho_backplane.audit._resolve_audit_payload`. This
    matches the REST middleware's behaviour
    (:func:`~meho_backplane.audit.AuditMiddleware.dispatch` reads the
    same helper at audit-write time) and lets MCP-side handlers enrich
    the row by binding ``audit_*`` contextvars without the envelope
    having to know about every per-handler field. Caller-supplied
    keys win on collision (``op_id`` / ``op_class`` / ``params_hash``
    / ``broadcast_detail_*`` are load-bearing identity and must not
    be overwritten by stale contextvars from an earlier call on the
    same task). #710's ``meho_broadcast_overrides_set`` (REST + MCP
    parity) is the v0.2 caller; future MCP meta-tools that bind
    ``audit_*`` contextvars inherit the same surfacing automatically.

    The ``agent_session_id`` / ``parent_audit_id`` graph columns are
    read from contextvars via :func:`_resolve_uuid_contextvar`
    (G8.2-T2 #1010), not the ``audit_*`` payload merge.

    Raises any DB-side exception verbatim — the caller's ``finally``
    block converts it into a JSON-RPC ``-32603`` so the client sees
    the operation as failed and the audit-write failure is the
    operator's signal to investigate. Detail strings deliberately
    don't leak DSN substrings or exception messages into the audit
    row itself.

    ``audit_id`` is optional. The G6.1-T3 publish-on-write hook
    (#309) pre-generates the id at the dispatch call site so it can
    reference the same id on the
    :class:`~meho_backplane.broadcast.events.BroadcastEvent` after
    the audit commit succeeds. Callers that don't need the id (e.g.
    the helper-level test that exercises the writer directly) can
    omit the kwarg and get a fresh uuid4 generated here. Returns the
    audit id used for the row.

    *event_class* has no default. The handlers take it from
    :func:`~meho_backplane.audit_cutover.wrapper_row_class`:
    ``legacy_request`` before the cutover, a decision or execution class
    after it (#3757). After the cutover routine calls never reach this
    writer.
    """
    # Merge ``audit_*`` contextvars into the row payload — same
    # surfacing the REST middleware does. Caller's payload wins on
    # collision so the MCP envelope's load-bearing identity keys
    # (``op_id`` / ``op_class`` / ``params_hash``) are never
    # overwritten by stale contextvars.
    contextvar_payload = _resolve_audit_payload()
    if contextvar_payload:
        payload = {**contextvar_payload, **payload}

    # G0.15-T3 #1212 — finding 3: hoist ``principal_name`` /
    # ``principal_email`` off the validated :class:`Operator` into the
    # row's payload. The JWT-derived ``name`` / ``email`` claims live on
    # the Operator (parsed by :func:`~meho_backplane.auth.jwt.verify_jwt`
    # at request entry); the audit row was previously discarding them.
    # Without the name a forensic operator looking at one session's rows
    # can attribute every call to ``operator_sub`` (the OIDC sub UUID)
    # but cannot tell "who is ``6e776fc1-…``" without a Keycloak lookup.
    # The schema has no typed column for the name / email in v0.2; the
    # canonical sink is ``audit_log.payload`` (the JSON column), which
    # :mod:`meho_backplane.audit_query` already surfaces verbatim on the
    # ``AuditEntry`` row. Use ``setdefault`` so a caller that explicitly
    # bound a different ``principal_name`` via the ``audit_*`` contextvar
    # convention (e.g. a future delegation-aware path) wins on collision.
    # The name itself is set inside the session below: an agent token has
    # no ``name`` claim, so it is looked up there (#3885).
    if with_email and operator.email is not None:
        payload.setdefault("principal_email", operator.email)
    # The login client, channel and sign-in of the caller, when
    # AUDIT_CLIENT_IDENTITY is on (:mod:`meho_backplane.auth.client_identity`).
    apply_client_block(payload, operator)
    # The login client and MCP client name of a personal agent, unless the
    # caller says the row is the row of an audit query (*audit_query*).
    apply_caller_block(payload, operator, audit_query=audit_query)

    # G0.15-T3 #1212 — finding 5: hoist ``target_name`` from the
    # contextvar the targets resolver binds at its single exit point.
    # The typed ``target_id`` column gets the same value via the
    # ``_resolve_uuid_contextvar`` read below — both halves land
    # together so ``query_audit target=<name>`` finds the MCP outer-
    # wrapper row alongside the inner DISPATCH row. Unset when the
    # tool didn't resolve a target (the resolver never ran for this
    # request), which is the correct quiet path.
    target_name = _resolve_str_contextvar("target_name")
    if target_name is not None:
        payload.setdefault("target_name", target_name)

    # Graph columns off contextvars (G8.2-T2 #1010) — real columns, not
    # payload keys; see :func:`_resolve_uuid_contextvar` for bind sources.
    # G0.15-T3 #1212 — finding 5: ``target_id`` joins the read; the
    # ``targets`` resolver already binds it (G0.3-T4) and the DISPATCH
    # layer already lands the same value on its row, so reading it here
    # restores symmetry between the MCP envelope row and the inner
    # DISPATCH row.
    agent_session_id = _resolve_uuid_contextvar("mcp_session_id")
    parent_audit_id = _resolve_uuid_contextvar("parent_audit_id")
    target_id = _resolve_uuid_contextvar("target_id")
    # work_ref I1-T1 #1655 -- external change-ticket reference. Read from
    # the shared :data:`work_ref_var` ContextVar (not the structlog
    # ``audit_*`` payload-merge convention the graph columns above use),
    # so all three primary writers source it from one place. The
    # ``work_ref`` column is added by migration ``0039``; guard on the
    # attribute for forward-compat. ``None`` until the bind source
    # (I1-T2) lands.
    soft_fk_kwargs: dict[str, Any] = {}
    if hasattr(AuditLog, "work_ref"):
        soft_fk_kwargs["work_ref"] = work_ref_var.get()

    log = structlog.get_logger(__name__)
    if audit_id is None:
        audit_id = uuid.uuid4()
    # #3734: hand the projected status to the open request usage
    # boundary (MCP answers HTTP 200 even when the call failed). If this
    # audit commit fails, the caller turns the call into an internal error,
    # so the usage outcome becomes a server error too.
    note_request_status(status_code)
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        principal_name = await principal_display_name(session, operator)
        if principal_name is not None:
            payload.setdefault("principal_name", principal_name)
        row = AuditLog(
            id=audit_id,
            audit_query=audit_query,
            event_class=event_class,
            occurred_at=datetime.now(UTC),
            operator_sub=operator.sub,
            actor_sub=resolve_actor_sub(),
            tenant_id=operator.tenant_id,
            target_id=target_id,
            agent_session_id=agent_session_id,
            parent_audit_id=parent_audit_id,
            method=method,
            path=path,
            status_code=status_code,
            request_id=request_id,
            # Convert ``duration_ms`` via ``Decimal(str(...))`` for shape
            # consistency with the chassis ``_write_audit_row`` (in
            # ``meho_backplane.audit``). SQLAlchemy's ``Numeric`` type
            # accepts both ``float`` and ``Decimal``, but the
            # ``Decimal(str(value))`` path round-trips through the JSON
            # string representation and avoids the float→Decimal binary
            # conversion artifacts ``Decimal(float)`` would introduce.
            duration_ms=Decimal(str(duration_ms)),
            payload=payload,
            **soft_fk_kwargs,
            **caller_columns(operator),
            **preview_rule_columns(),
        )
        session.add(row)
        try:
            await session.commit()
        except Exception:
            note_request_status(500)
            raise
    log.info(
        "mcp_audit_row_written",
        method=method,
        path=path,
        status_code=status_code,
        duration_ms=duration_ms,
    )
    return audit_id


async def write_mcp_session_open_row(
    *,
    operator: Operator,
    client_info: Mapping[str, Any],
    user_agent: str | None,
) -> uuid.UUID:
    """Commit the one ``mcp.session_open`` row of a new MCP session (#6209).

    The dispatcher calls this right after it issued the session id and
    bound it as the ``mcp_session_id`` contextvar, so the row's
    ``agent_session_id`` is the new session id. Every later row of the
    session carries the same id.

    ``client_name`` and ``client_version`` come from ``clientInfo`` of
    the ``initialize`` request; ``user_agent`` from the HTTP header. The
    tool says these things about itself and MEHO cannot check them, so
    the payload marks them ``"self_declared": true``.

    With ``AUDIT_CLIENT_IDENTITY`` off (the row is then written for
    the kind of caller), the row keeps only ``client_name``: no client
    version, no user agent and no e-mail.

    Raises when the commit fails, like :func:`write_mcp_audit_row`; the
    caller then fails the ``initialize``.
    """
    identity = get_settings().audit_client_identity
    payload: dict[str, Any] = {
        "op_id": SESSION_OPEN_OP_ID,
        "client_name": clean_client_text(client_info.get("name")),
        "self_declared": True,
    }
    if identity:
        payload["client_version"] = clean_client_text(client_info.get("version"))
        payload["user_agent"] = clean_client_text(user_agent)
    return await write_mcp_audit_row(
        event_class=AuditEventClass.SECURITY_EVENT,
        operator=operator,
        method="MCP",
        path=MCP_SESSION_OPEN_PATH,
        status_code=200,
        duration_ms=0.0,
        payload=payload,
        audit_query=False,
        request_id=current_request_id(),
        with_email=identity,
    )
