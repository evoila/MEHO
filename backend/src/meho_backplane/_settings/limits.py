# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Limit settings: rate limits, concurrency caps, and the size limits of
results.

Part of :class:`meho_backplane.settings.Settings`.
"""

import os
from typing import Any, Final

from pydantic import BaseModel, Field, field_validator

from meho_backplane._settings._env import (
    AGENT_FACING,
    env_kwargs,
    parse_bool_env,
)

#: Floor for ``RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES`` (#3641). A completed
#: operation must always deliver its receipt (``status``, ``op_id``,
#: ``audit_id``, ``delivery`` and the remediation text), so the ceiling can
#: never be set below the size that receipt takes on the wire. 2 KiB holds
#: the receipt for an ASCII ``op_id`` of 256 characters with room to spare;
#: a test in ``tests/test_operations_delivery_budget.py`` pins that. An
#: ``op_id`` whose receipt would not fit (longer, or escaped non-ASCII
#: text) is refused before the operation runs
#: (``operations/delivery_budget.py``, ``refuse_undeliverable_receipt``).
RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES: Final[int] = 2048


class LimitSettings(BaseModel):
    """Limit settings.

    Attributes
    ----------
    broadcast_announce_rate_per_minute:
        Per-``(tenant, principal)`` fixed-window cap on
        ``meho_broadcast_announce`` writes, enforced before the publish
        (G6.5-T6 #2546). Protects the count-trimmed tenant stream
        (``BROADCAST_MAXLEN`` = 10000) from a single looping principal
        evicting the whole tenant's coordination window. Default 10 per
        60 s window; ``0`` disables the limit entirely (no Valkey
        round-trip on the announce hot path). Over-limit announces are
        rejected with a typed JSON-RPC error naming the window — the
        fail-loud announce contract is preserved (no silent drop).
    result_handle_max_spill_rows:
        Upper bound on how many rows the reducer spills into the
        :class:`~meho_backplane.connectors.result_handle_store.ResultHandleStore`
        when materializing a large set-shaped response (G0.20-T7 #1507).
        The full set is what the ``result_query`` MCP read-back tool
        serves, but a pathological op could return millions of rows and
        blow the per-key Valkey value size — so the spill is capped here
        and the handle records both the stored count and the true total
        so a reader can tell the tail was truncated. Bounds the store's
        footprint on the row axis; the handle's ``ttl_seconds`` bounds it
        on the time axis (Valkey enforces the TTL server-side, so the
        store cannot grow without bound). Default 10000 covers every
        realistic connector list response with headroom; operators with
        genuinely larger sets raise it via
        ``RESULT_HANDLE_MAX_SPILL_ROWS``. Read once per reduce through
        :func:`get_settings`'s cache.
    result_query_max_output_rows:
        Output-row ceiling on the ``result_query`` structured query surface
        (#3366): a compiled ``SELECT`` over a handle returns at most this many
        rows (grouped results capped identically), and the result flags
        ``truncated`` when the underlying result had more. Default 500 — the
        same page ceiling as the paging read-back and the sibling list tools.
        Env ``RESULT_QUERY_MAX_OUTPUT_ROWS``. Distinct from
        ``result_handle_max_spill_rows`` (how many rows are *stored*): this
        bounds how many a single query *returns*.
    result_query_max_output_bytes:
        Query-domain shaping budget: a ceiling, in JSON bytes, on the
        ``rows`` of a ``result_query`` read (query and paging), checked
        **before** the response is encoded for the wire and **after** the
        row cap. A wide or deeply-nested projection can be too large even
        under 500 rows, so an over-budget result fails closed with an
        actionable error (narrow ``select``, add a ``filter``, or lower
        ``limit``) rather than returning a giant envelope. Distinct from,
        and lower than, the terminal ``result_query_response_wire_max_bytes``
        ceiling, which measures the whole encoded response. Default 262144
        (256 KB). Env ``RESULT_QUERY_MAX_OUTPUT_BYTES``.
    result_complete_response_wire_max_bytes:
        Terminal wire ceiling, in bytes, for a completed ``call_operation``
        response (#3641). Measured after encoding, on the real MCP
        ``tools/call`` wire: the text block plus the ``structuredContent``
        copy, escaping included. An ``ok`` response over the ceiling keeps
        ``status="ok"`` and is returned with ``delivery="partial"`` (receipt
        plus result handle) or ``delivery="unavailable"`` (receipt only),
        never as an error. The default is generous on purpose; a load
        benchmark may tune it. Must be at least
        :data:`RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES` (2048) so the
        receipt always fits; a smaller value fails at startup. A call whose
        receipt could not fit the ceiling (an unusually long ``op_id``) is
        refused before it runs with ``error_code="receipt_too_large"``.
        Default 262144 (256 KiB). Env ``RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES``.
    result_query_response_wire_max_bytes:
        Terminal wire ceiling, in bytes, for a ``result_query`` response
        (query, paging and path reads), measured the same way (#3641). A
        response over it fails with the recoverable ``output_too_large``
        error. Higher than ``result_query_max_output_bytes`` because it
        counts the whole encoded response, not just the rows. The default is generous on
        purpose; a load benchmark may tune it. Default 2097152 (2 MiB). Env
        ``RESULT_QUERY_RESPONSE_WIRE_MAX_BYTES``.
    result_query_timeout_seconds:
        Wall-time budget for a whole ``result_query`` read (#3640): the
        store fetch plus the catalog, compile, ``SELECT``, and encode steps
        on the worker thread. DuckDB exposes no native Python query timeout,
        so the core calls ``conn.interrupt()`` on expiry and returns a
        recoverable "narrow and retry" error at once; a worker that is still
        busy keeps its slot until it finishes. Default 10 seconds. Env
        ``RESULT_QUERY_TIMEOUT_SECONDS``.
    result_query_executor_workers:
        Size of the dedicated worker pool that runs ``result_query`` work,
        and of the process-wide gate both result reads (paging and query)
        must pass before the store is read (#3640). The gate does not queue:
        when every slot is busy a read is refused with a recoverable
        "capacity" error. Default 4. Env ``RESULT_QUERY_EXECUTOR_WORKERS``.
    result_query_tenant_concurrency:
        Most result reads one tenant may run at the same time in this
        process (#3640). Only binds when it is lower than
        ``result_query_executor_workers``. Default 4. Env
        ``RESULT_QUERY_TENANT_CONCURRENCY``.
    result_query_rate_per_minute:
        Per-``(tenant, principal)`` fixed-window cap on result reads, shared
        by paging and query and checked before the store is read (#3640).
        ``0`` (the default) turns the check off, with no Valkey round-trip.
        Env ``RESULT_QUERY_RATE_PER_MINUTE``.
    jsonflux_sample_byte_budget:
        Upper bound, in serialized JSON bytes, on the inline sample the
        JSONFlux reducer carries on a reduced ``ResultHandle`` (#134).
        ``sample_size`` alone bounds the sample by *row count*, which lets
        an object-heavy list op (rows of tens of KB each) overflow the MCP
        result token ceiling even though the ``result_query`` handle works.
        The reducer sizes the inline sample to fit this budget: it drops
        rows (never below one) and, if a single row still exceeds the
        budget, truncates that row's oversized field values — full fidelity
        stays reachable via the spill + ``result_query``. Default 4096
        mirrors ``byte_threshold`` (the bytes above which a payload
        materializes at all): the inline preview stays roughly the size of
        the smallest payload that would trigger reduction. Operators tune it
        via ``JSONFLUX_SAMPLE_BYTE_BUDGET``. Read once per reduce through
        :func:`get_settings`'s cache.
    jsonflux_answer_ready:
        Off by default. When on, a reduced reply also carries ``items``
        (every row in 1 to 3 short columns, when that fits in about 3 KB)
        and ``counts`` (how many rows have each value, for columns with 10
        or fewer values), and the handle gets one short line on how to read
        more instead of two long texts
        (:mod:`meho_backplane.operations.answer_ready`). It stays off until
        model tests show it helps. Env ``JSONFLUX_ANSWER_READY``.
    result_query_small_form:
        Off by default. When on, the MCP ``result_query`` tool gets its
        small form (#4174): an error in ``query`` names the wrong place as a
        path (``query.filter[0].field: ...``), a filter that matches no row
        adds ``no_match`` with a few values each filter field really has,
        and ``query.filter`` takes the ``contains`` operator (a text match
        that ignores case). The REST route does not change. It stays off
        until a benchmark run shows it helps. Env
        ``RESULT_QUERY_SMALL_FORM``.
    composite_max_depth:
        Hard cap on the recursion depth a composite operation
        (``source_kind='composite'``) may reach via successive
        ``dispatch_child(...)`` calls. Composite handlers orchestrate
        multi-step flows (e.g. vSphere VM provisioning ~5 atomic
        calls) and may legitimately nest a composite inside another
        composite, but unbounded recursion is a foot-gun: a handler
        that accidentally re-dispatches itself would spin forever
        and exhaust the audit-log + DB-pool capacity before failing.
        Default 8 -- four levels above any realistic v0.2 composite
        depth (sequential vSphere VM creation is depth-1, an
        operator-authored composite of composites is depth-2; 8
        gives 4x headroom for legitimate use while catching the
        runaway pattern in seconds rather than minutes). Operators
        whose connectors need deeper composition override via the
        ``COMPOSITE_MAX_DEPTH`` env var. Read once per
        ``dispatch_child`` call -- no caching beyond
        :func:`get_settings`'s :func:`lru_cache`.
    agent_invoke_max_depth:
        Hard cap on how deep an agent-invokes-agent cascade
        (G11.1-T5 #812) may nest. The ``invoke_agent`` tool a running
        agent's loop carries lets one agent run another agent
        definition in the same tenant; without a cap, a definition that
        (directly or transitively) invokes itself would spawn an
        unbounded chain of LLM runs, burning the provider budget before
        anything stops it. The cap mirrors :attr:`composite_max_depth`:
        a per-task contextvar tracks the current invocation depth, the
        ``invoke_agent`` tool pre-increments + checks it against this
        ceiling before starting the child run, and an over-depth
        invocation raises a structured error the model receives as a
        :class:`pydantic_ai.ModelRetry` (it can pick a different action
        or stop) rather than spending. Default 4 -- a cheap-tier agent
        escalating to a deep-tier agent is depth-1; a two-hop
        escalation chain is depth-2; 4 gives headroom for legitimate
        composition while catching a runaway self-invocation in
        seconds. Distinct from the *budget* cap (the shared turn count
        threaded via ``usage=ctx.usage``, enforced by the loop's
        ``UsageLimits``): depth bounds the *tree height*, budget bounds
        the *total turns* across the whole cascade -- a cascade
        terminates on whichever it hits first. Operators whose agents
        compose more deeply override via ``AGENT_INVOKE_MAX_DEPTH``.
        Read once per ``invoke_agent`` call through
        :func:`get_settings`'s cache.
    """

    broadcast_announce_rate_per_minute: int = Field(default=10, ge=0)
    #: Default per-source fixed-window cap for the inbound event-ingest
    #: endpoint (#2881), keyed ``meho:ratelimit:ingest:{tenant}:{source}``
    #: on the same Valkey the broadcast limiter uses. A well-behaved
    #: webhook sender retries on the ``429`` this produces. ``0`` disables
    #: the limit entirely (no Valkey round-trip on the ingest hot path);
    #: a source may override the cap per-source via
    #: ``event_source.extras["rate_per_minute"]``.
    events_ingest_rate_per_minute: int = Field(default=60, ge=0)
    #: Requests per minute that one source address may send to the open
    #: runner enrollment route (``POST /api/v1/runner-principals/enroll``).
    #: The counter is on the same Valkey as the limits above. Over the limit
    #: the route answers 429. ``0`` disables the limit.
    runner_enroll_rate_per_minute: int = Field(default=60, ge=0)
    #: #3500 -- per-principal dispatch rate limit (requests per minute).
    #: Applied on the shared dispatch path (``call_operation`` /
    #: ``search_operations`` / ``preview_operation`` / ``result_query``,
    #: on CLI, MCP and the REST dispatch route alike), keyed
    #: ``meho:ratelimit:dispatch:{tenant}:{principal}`` on the broadcast
    #: Valkey. ``0`` (the default) disables the limit entirely -- no
    #: Valkey round-trip -- so existing tenants are unaffected until an
    #: operator opts in. Set via ``DISPATCH_RATE_LIMIT_PER_MINUTE``.
    dispatch_rate_limit_per_minute: int = Field(default=0, ge=0)
    #: #3500 -- per-tenant overrides for ``dispatch_rate_limit_per_minute``.
    #: CSV of ``<tenant-uuid>=<int>`` pairs (case-insensitive UUID,
    #: whitespace ignored); a tenant absent from the map uses the global
    #: default. Lets a shared instance hold an untrusted-visitor tenant to
    #: a tight cap while production tenants keep headroom. Set via
    #: ``DISPATCH_RATE_LIMIT_PER_MINUTE_OVERRIDES``.
    dispatch_rate_limit_per_minute_overrides: str = ""
    #: #3500 -- per-principal cap on concurrent in-flight top-level
    #: dispatches, keyed ``meho:concurrency:dispatch:{tenant}:{principal}``.
    #: ``0`` (the default) disables the cap. Set via
    #: ``DISPATCH_MAX_CONCURRENT_OPS``.
    dispatch_max_concurrent_ops: int = Field(default=0, ge=0)
    #: #3500 -- per-tenant overrides for ``dispatch_max_concurrent_ops``
    #: (same ``<tenant-uuid>=<int>`` CSV shape). Set via
    #: ``DISPATCH_MAX_CONCURRENT_OPS_OVERRIDES``.
    dispatch_max_concurrent_ops_overrides: str = ""
    #: #3500 -- safety TTL (seconds) armed on a concurrency slot so a slot
    #: leaked by a crashed worker self-heals rather than wedging a
    #: principal forever. The normal path releases the slot when the op
    #: finishes; this only bounds the crash case, so it is set generously
    #: (an hour) to avoid expiring a genuinely long-running op's slot
    #: early. Set via ``DISPATCH_CONCURRENCY_SLOT_TTL_SECONDS``.
    dispatch_concurrency_slot_ttl_seconds: int = Field(default=3600, gt=0)
    #: #3500 -- per-tenant cap on new MCP sessions per minute. MEHO holds
    #: no session store, so this bounds ``initialize`` handshakes per
    #: window (each is one new session) -- the cheap, deterministic proxy
    #: for a "concurrent sessions" cap. ``0`` (the default) disables it.
    #: Set via ``MCP_SESSION_START_LIMIT_PER_MINUTE``.
    mcp_session_start_limit_per_minute: int = Field(default=0, ge=0)
    #: #3500 -- per-tenant overrides for
    #: ``mcp_session_start_limit_per_minute`` (same ``<tenant-uuid>=<int>``
    #: CSV shape). Set via ``MCP_SESSION_START_LIMIT_PER_MINUTE_OVERRIDES``.
    mcp_session_start_limit_per_minute_overrides: str = ""
    #: Byte cap on every HTTP request body, enforced by
    #: :class:`meho_backplane.request_body_limit.RequestBodyLimitMiddleware`
    #: with a ``413`` answer. Sits above the largest body MEHO accepts on
    #: purpose (the 20 MiB inline spec of the connector ingest route);
    #: routes with a tighter cap of their own keep it. Set via
    #: ``HTTP_MAX_REQUEST_BODY_BYTES``.
    http_max_request_body_bytes: int = Field(default=32 * 1024 * 1024, ge=1024)
    #: Look-back window (minutes) for the dispatch-time target-activity
    #: advisory (#2550, #3762). A write-class dispatch on a target where
    #: another agent holds an active claim, whose newest step is inside
    #: this window, carries a compact ``extras["target_activity_advisory"]``
    #: on its response. ``0`` disables the feature entirely (no archive
    #: read on any dispatch).
    dispatch_activity_advisory_window_minutes: int = Field(default=30, ge=0)
    #: Dedupe window (minutes) for the dispatch-time checks-alert
    #: advisory (#2718). A successful dispatch by a caller whose tenant
    #: has a Dashboard with a ``degraded``/``critical``
    #: ``last_rollup_state`` memo carries a compact
    #: ``extras["checks_alert_advisory"]`` once per (caller, dashboard,
    #: state) window. ``0`` disables the feature entirely (no DB read on
    #: any dispatch).
    checks_alert_advisory_window_minutes: int = Field(default=30, ge=0)
    #: Dedupe window (minutes) for the dispatch-time reflex advisory
    #: (#3133). A successful MCP-session dispatch that trips a coordination
    #: heuristic (no prior ``meho_broadcast_recent`` this session, or a
    #: write-class op with no active announce claim) carries a compact
    #: ``extras["reflex_advisory"]`` one-liner, once per (session,
    #: heuristic) window via a Valkey ``SET NX EX``. ``0`` disables the
    #: feature entirely (no session resolution or I/O on any dispatch).
    reflex_advisory_window_minutes: int = Field(default=30, ge=0)
    #: Flap-suppression window (minutes) for Dashboard transition email
    #: (#2732). The first crossing into a non-green state mails; repeat
    #: crossings into the *same* state inside the window are suppressed
    #: (Valkey ``SET NX EX`` per (tenant, dashboard, state)). A different
    #: state mails immediately, and a recovery both mails and resets the
    #: Dashboard's windows. ``0`` disables suppression entirely (one mail
    #: per claimed edge, the pre-#2732 behaviour) and short-circuits
    #: before any Valkey call.
    checks_notify_suppression_window_minutes: int = Field(default=30, ge=0)
    result_handle_max_spill_rows: int = Field(default=10000, gt=0)
    result_handle_max_record_bytes: int = Field(default=16777216, gt=0)
    # Bounds captured-JSON catalog work before the reducer serializes or
    # profiles a detected collection. These are deliberately separate from
    # transport/decompression and lazy result-query output limits.
    result_reduction_max_decoded_bytes: int = Field(default=67108864, gt=0)
    result_reduction_max_depth: int = Field(default=64, gt=0)
    result_reduction_max_nodes: int = Field(default=2000000, gt=0)
    # #3366 -- bounds on the ``result_query`` structured query surface. These
    # are the query interface's own resource ceilings; it inherits neither the
    # spill row cap above nor the reducer's hardcoded TTL.
    result_query_max_output_rows: int = Field(default=500, gt=0)
    # Query-domain shaping budget (rows only, checked before encoding).
    result_query_max_output_bytes: int = Field(default=262144, gt=0)
    result_query_timeout_seconds: int = Field(default=10, gt=0)
    # #3640 -- admission for the two result-read paths.
    result_query_executor_workers: int = Field(default=4, gt=0)
    result_query_tenant_concurrency: int = Field(default=4, gt=0)
    result_query_rate_per_minute: int = Field(default=0, ge=0)
    # #3641 -- terminal wire ceilings, measured after encoding on the MCP
    # wire (text block + structuredContent). Generous defaults; a benchmark
    # may tune them.
    result_complete_response_wire_max_bytes: int = Field(default=262144, gt=0)
    result_query_response_wire_max_bytes: int = Field(default=2097152, gt=0)
    jsonflux_sample_byte_budget: int = Field(default=4096, gt=0)
    jsonflux_answer_ready: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    result_query_small_form: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    composite_max_depth: int = Field(default=8, gt=0)
    agent_invoke_max_depth: int = Field(default=4, gt=0)

    @field_validator("result_complete_response_wire_max_bytes")
    @classmethod
    def _complete_response_ceiling_must_hold_the_receipt(cls, value: int) -> int:
        """Reject a ``call_operation`` wire ceiling the receipt cannot fit (#3641).

        A completed operation always delivers its receipt, so a ceiling
        below :data:`RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES` could never
        be honoured. Failing at startup keeps the ceiling a real bound
        instead of one the receipt silently bypasses.
        """
        if value < RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES:
            raise ValueError(
                "RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES must be at least "
                f"{RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES} bytes so the receipt of a "
                f"completed operation always fits. Got: {value}"
            )
        return value


def limit_env() -> dict[str, Any]:
    """Read the fields of :class:`LimitSettings` from the environment."""
    return env_kwargs(
        broadcast_announce_rate_per_minute=int(
            os.environ.get("BROADCAST_ANNOUNCE_RATE_PER_MINUTE", "10"),
        ),
        events_ingest_rate_per_minute=int(
            os.environ.get("EVENTS_INGEST_RATE_PER_MINUTE", "60"),
        ),
        runner_enroll_rate_per_minute=int(
            os.environ.get("RUNNER_ENROLL_RATE_PER_MINUTE", "60"),
        ),
        dispatch_rate_limit_per_minute=int(
            os.environ.get("DISPATCH_RATE_LIMIT_PER_MINUTE", "0"),
        ),
        dispatch_rate_limit_per_minute_overrides=os.environ.get(
            "DISPATCH_RATE_LIMIT_PER_MINUTE_OVERRIDES",
            "",
        ).strip(),
        dispatch_max_concurrent_ops=int(
            os.environ.get("DISPATCH_MAX_CONCURRENT_OPS", "0"),
        ),
        dispatch_max_concurrent_ops_overrides=os.environ.get(
            "DISPATCH_MAX_CONCURRENT_OPS_OVERRIDES",
            "",
        ).strip(),
        dispatch_concurrency_slot_ttl_seconds=int(
            os.environ.get("DISPATCH_CONCURRENCY_SLOT_TTL_SECONDS", "3600"),
        ),
        mcp_session_start_limit_per_minute=int(
            os.environ.get("MCP_SESSION_START_LIMIT_PER_MINUTE", "0"),
        ),
        mcp_session_start_limit_per_minute_overrides=os.environ.get(
            "MCP_SESSION_START_LIMIT_PER_MINUTE_OVERRIDES",
            "",
        ).strip(),
        http_max_request_body_bytes=int(
            os.environ.get("HTTP_MAX_REQUEST_BODY_BYTES", str(32 * 1024 * 1024)),
        ),
        dispatch_activity_advisory_window_minutes=int(
            os.environ.get("DISPATCH_ACTIVITY_ADVISORY_WINDOW_MINUTES", "30"),
        ),
        checks_alert_advisory_window_minutes=int(
            os.environ.get("CHECKS_ALERT_ADVISORY_WINDOW_MINUTES", "30"),
        ),
        reflex_advisory_window_minutes=int(
            os.environ.get("REFLEX_ADVISORY_WINDOW_MINUTES", "30"),
        ),
        checks_notify_suppression_window_minutes=int(
            os.environ.get("CHECKS_NOTIFY_SUPPRESSION_WINDOW_MINUTES", "30"),
        ),
        result_handle_max_spill_rows=int(
            os.environ.get("RESULT_HANDLE_MAX_SPILL_ROWS", "10000"),
        ),
        result_handle_max_record_bytes=int(
            os.environ.get("RESULT_HANDLE_MAX_RECORD_BYTES", "16777216"),
        ),
        result_reduction_max_decoded_bytes=int(
            os.environ.get("RESULT_REDUCTION_MAX_DECODED_BYTES", "67108864"),
        ),
        result_reduction_max_depth=int(
            os.environ.get("RESULT_REDUCTION_MAX_DEPTH", "64"),
        ),
        result_reduction_max_nodes=int(
            os.environ.get("RESULT_REDUCTION_MAX_NODES", "2000000"),
        ),
        result_query_max_output_rows=int(
            os.environ.get("RESULT_QUERY_MAX_OUTPUT_ROWS", "500"),
        ),
        result_query_max_output_bytes=int(
            os.environ.get("RESULT_QUERY_MAX_OUTPUT_BYTES", "262144"),
        ),
        result_complete_response_wire_max_bytes=int(
            os.environ.get("RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", "262144"),
        ),
        result_query_response_wire_max_bytes=int(
            os.environ.get("RESULT_QUERY_RESPONSE_WIRE_MAX_BYTES", "2097152"),
        ),
        result_query_timeout_seconds=int(
            os.environ.get("RESULT_QUERY_TIMEOUT_SECONDS", "10"),
        ),
        result_query_executor_workers=int(
            os.environ.get("RESULT_QUERY_EXECUTOR_WORKERS", "4"),
        ),
        result_query_tenant_concurrency=int(
            os.environ.get("RESULT_QUERY_TENANT_CONCURRENCY", "4"),
        ),
        result_query_rate_per_minute=int(
            os.environ.get("RESULT_QUERY_RATE_PER_MINUTE", "0"),
        ),
        jsonflux_sample_byte_budget=int(
            os.environ.get("JSONFLUX_SAMPLE_BYTE_BUDGET", "4096"),
        ),
        jsonflux_answer_ready=parse_bool_env(
            os.environ.get("JSONFLUX_ANSWER_READY", "false"),
        ),
        result_query_small_form=parse_bool_env(
            os.environ.get("RESULT_QUERY_SMALL_FORM", "false"),
        ),
        composite_max_depth=int(
            os.environ.get("COMPOSITE_MAX_DEPTH", "8"),
        ),
        agent_invoke_max_depth=int(
            os.environ.get("AGENT_INVOKE_MAX_DEPTH", "4"),
        ),
    )
