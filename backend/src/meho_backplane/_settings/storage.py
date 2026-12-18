# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Storage settings: the database, the Redis stores, the search model, and
how long stored rows are kept.

Part of :class:`meho_backplane.settings.Settings`.
"""

import os
from typing import Any, Final

from pydantic import BaseModel, Field, ValidationInfo, field_validator

from meho_backplane._settings._env import (
    AGENT_FACING,
    env_kwargs,
    parse_bool_env,
)
from meho_backplane.retrieval.embedding import (
    BAKED_MODEL_CACHE_DIR,
    DEFAULT_EMBEDDING_MODEL,
)

#: Driver schemes accepted on ``DATABASE_URL``. Both are async — the
#: backplane refuses to construct a sync engine because every database
#: I/O path off the request hot loop must be ``await``-able (ADR 0004).
#: ``postgresql+asyncpg://`` is the production driver; ``sqlite+aiosqlite://``
#: is the v0.1 dev/test driver. Adding a third scheme requires both an
#: ADR amendment and a confirmed async driver shipping with that prefix.
_SUPPORTED_DATABASE_URL_SCHEMES: Final[tuple[str, ...]] = (
    "postgresql+asyncpg://",
    "sqlite+aiosqlite://",
)


#: URL schemes accepted on ``BROADCAST_REDIS_URL``. Mirrors redis-py's
#: own :func:`redis.asyncio.from_url` accept-list (``redis://`` for TCP,
#: ``rediss://`` for TLS, ``unix://`` for local-socket dev). ``valkey://``
#: is **not** included even though the backend is Valkey: redis-py
#: rejects the scheme at URL-parse time, and Valkey itself is
#: wire-compatible under ``redis://``. Validating up front turns a
#: misconfigured env var into a fail-fast startup error rather than a
#: silent first-``/ready`` failure.
_SUPPORTED_BROADCAST_URL_SCHEMES: Final[tuple[str, ...]] = (
    "redis://",
    "rediss://",
    "unix://",
)


class StorageSettings(BaseModel):
    """Storage settings.

    Attributes
    ----------
    database_url:
        SQLAlchemy URL for the PostgreSQL database, e.g.
        ``postgresql+asyncpg://meho:<password>@<host>:5432/meho``.
        Required — the backplane refuses to start without it. The
        ``+asyncpg`` driver is mandatory (per ADR 0004); a sync URL
        would silently work for the engine factory but the per-request
        session dependency would block the FastAPI event loop on every
        I/O call. Required also for Alembic — ``env.py`` reads this
        value rather than the static ``[alembic]`` ini setting so the
        migration runner's URL stays in lock-step with the running
        backplane.
    database_pool_size:
        Maximum number of connections SQLAlchemy keeps idle in the
        pool. Default 10 follows SQLAlchemy 2.x's published guidance
        for a single-replica web service; raise it when sustained
        request concurrency exceeds the default.
    database_pool_timeout:
        Seconds to wait for an available pool connection before
        raising :class:`sqlalchemy.exc.TimeoutError`. Default 30s
        gives a real PG outage time to recover before requests start
        failing fast; tune downward for traffic shapes where
        backpressure is preferred to long latency.
    retrieval_embedding_model:
        fastembed-supported model identifier the
        :class:`~meho_backplane.retrieval.embedding.EmbeddingService`
        binds to (G0.4-T2 #259). Default ``BAAI/bge-small-en-v1.5`` —
        384-dim, Apache-2.0, English-optimised, matches v0.1-spec
        L391's chosen model. Operators on non-English tenancies can
        swap via ``RETRIEVAL_EMBEDDING_MODEL`` to another fastembed-
        supported identifier. The ``documents.embedding`` column is
        hard-pinned to ``vector(384)`` by migration ``0003``, so only a
        model with 384 dimensions fits. **A model change also needs
        ``python -m meho_backplane.retrieval.reembed``**: stored vectors
        stay from the old model until it has run, and until then
        searches compare new question vectors with old vectors. MEHO
        logs ``embedding_model_mismatch`` at start while they differ.
    retrieval_model_cache_dir:
        Filesystem path fastembed reads ONNX weights from. Default
        :data:`~meho_backplane.retrieval.embedding.BAKED_MODEL_CACHE_DIR`
        (``/opt/meho/model-cache``) is an **image layer** the
        ``backend/Dockerfile`` runtime stage bakes the default model
        into at build time (``python -m meho_backplane.retrieval.warm``),
        so the shipped default loads offline + version-locked with no
        runtime HuggingFace egress and no dependency on a persistent
        PVC. This deliberately replaced the old
        ``/var/cache/fastembed`` PVC-mount default: a populated-but-
        partial PVC (dangling HF symlink / truncated ``*.onnx`` blob)
        is never self-healed by fastembed and deterministically
        CrashLoops every fresh pod (evoila/meho#574). The optional
        ``retrieval.modelCache`` PVC remains available for operators who
        override ``RETRIEVAL_EMBEDDING_MODEL`` to a *non-default* model
        that is fetched at runtime. Dev/test overrides via
        ``RETRIEVAL_MODEL_CACHE_DIR`` typically point at
        ``$HOME/.cache/fastembed`` so a developer's existing cache is
        reused across runs.
    kb_ingest_root:
        Filesystem root the server-side kb bulk-ingest
        (``POST /api/v1/kb/ingest`` / ``meho kb ingest``) is confined
        to. The ingest ``directory`` argument is resolved (symlinks
        followed) and rejected unless it lands **within** this root —
        a ``tenant_admin`` cannot point the ingest at an arbitrary
        ``.md`` file elsewhere on the backplane host (path-traversal /
        local-file-inclusion). Default ``/opt/meho/kb-ingest`` sits
        under the same ``/opt/meho`` parent the image already uses for
        :attr:`retrieval_model_cache_dir`; the deploy mounts the
        operator's kb content (a checked-out consumer repo, a CI
        artefact, etc.) under that path, or the operator overrides the
        root via ``KB_INGEST_ROOT`` to wherever the content actually
        lives. The chart does **not** pre-create or mount this path —
        an ingest against a default deploy with no kb content mounted
        fails closed with ``directory_not_found`` rather than reading
        anything. The configured root itself need not exist at startup
        (it is validated per-request against the resolved argument), so
        a chassis-only deploy that never ingests carries the default
        harmlessly.
    broadcast_redis_url:
        Connection URL for the Valkey (Redis-protocol-compatible)
        broadcast substrate the G6 activity-broadcast Initiative
        (#228) is built on. Default ``redis://localhost:6379`` keeps
        local development working without env-var wiring; production
        deploys point this at the in-cluster broadcast service
        rendered by the Helm chart (``redis://<release>-broadcast:6379``).
        Only ``redis://``, ``rediss://``, and ``unix://`` schemes are
        accepted — ``valkey://`` is rejected because redis-py itself
        rejects it at URL-parse time and Valkey serves the Redis wire
        protocol under ``redis://``. Validation runs at
        :class:`Settings` construction so a typo fails startup rather
        than the first ``/ready`` poll.
    broadcast_retention_hours:
        Server-side replay window for broadcast events, in hours.
        Default 24 matches the locked v0.2 decision-3 contract. T3
        (#309) will use this to set ``XADD MAXLEN`` / ``MINID`` trim
        on every publish; T1 only carries the knob.
    broadcast_announcement_retention_days:
        Maximum age (in days) of ``agent_announcement`` rows the
        Broadcast v2 T2 (#2547) retention prune task preserves. Rows
        whose ``created_at`` is older than
        ``now() - broadcast_announcement_retention_days`` are deleted in
        one bounded batch per run. Default 90 gives a quarterly
        cross-shift coordination window (the durable archive that
        outlives the ~24h Valkey stream). ``0`` is the opt-out sentinel:
        the prune becomes a no-op and the archive grows forever
        (disk-growth tradeoff flagged in the Helm values comment). Range
        ``[0, 3650]`` (10-year ceiling). Distinct from
        ``broadcast_retention_hours`` (the *stream* read-window
        heuristic) -- different substrate, independent window. Read once
        per prune-tick through :func:`get_settings`'s cache.
    broadcast_announcement_prune_interval_seconds:
        Cadence of the #2547 retention prune background loop, in seconds.
        The task (registered in the FastAPI lifespan) sleeps this long
        between scans of ``agent_announcement``. Default 604800 (7 d /
        weekly), mirroring the topology-history prune cadence. Range
        ``[60, 604800]``: below one minute the prune competes with the
        announce write load; the ceiling is the weekly cadence. Tests
        override to sub-second values via env-var monkeypatch +
        :func:`get_settings` cache-clear.
    broadcast_announcement_prune_enabled:
        Whether to start the #2547 retention prune background task in the
        FastAPI lifespan. Default ``True``: the in-process ``asyncio``
        loop is the shipped retention mechanism. Operators running an
        external retention mechanism (k8s CronJob, archive-then-delete)
        flip ``BROADCAST_ANNOUNCEMENT_PRUNE_ENABLED=false`` so the chassis
        does not race the external job. Distinct from
        ``broadcast_announcement_retention_days=0``: ``0`` keeps the loop
        running as a cheap heartbeat; ``enabled=False`` skips starting the
        loop entirely (no audit-row noise, no log line). Read once at
        lifespan startup; toggling post-start requires a pod restart.
    feed_stream_max_seconds:
        Longest time, in seconds, one ``GET /api/v1/feed`` stream stays
        open. The stream ends when its token expires (``exp`` plus
        ``keycloak_jwt_leeway_seconds``), and after this time at the
        latest, also for a token that lasts longer. The client then opens
        a new stream with a fresh token and ``Last-Event-Id``, so it
        misses no announcement. Default 3600 (one hour).
    request_usage_retention_days:
        How many days request usage events are kept (#3734). These are the
        privacy-bounded ``request_usage_event`` rows written at the REST and
        MCP boundary. **Unset (the default) turns collection off**: no
        events are written and requests are never slowed or blocked by it.
        When set, one event is written per request and a daily job deletes
        events older than this many days. Range ``[1, 3650]``. Env var
        ``REQUEST_USAGE_RETENTION_DAYS``; an empty value counts as unset.
    audit_wrapper_rows_retired:
        Stop writing the routine REST and MCP request rows into
        ``audit_log`` (#3757). Default ``False``: every authenticated
        request still writes one ``legacy_request`` row. When ``True``,
        reads, searches, lists, resource reads and ordinary validation
        failures write only a request usage event; a refused request
        (401 / 403) writes a ``policy_decision`` row; a MEHO change with no
        record of its own writes an ``operation_execution`` row. See
        :mod:`meho_backplane.audit_cutover`. Needs
        ``REQUEST_USAGE_RETENTION_DAYS``: without usage collection, routine
        activity would leave no record at all, so the pod refuses to start.
        Env var ``AUDIT_WRAPPER_ROWS_RETIRED``.
    operation_search_store_query_text:
        Also store the query text of each ``search_operations`` call in its
        search record (#4750). Default ``False``: the record keeps only a
        SHA-256 hash of the query, because the text can show what someone
        was working on. The records exist only when
        ``REQUEST_USAGE_RETENTION_DAYS`` is set, and the same daily job
        deletes them. Env var ``OPERATION_SEARCH_STORE_QUERY_TEXT``.
    audit_secret_read_as:
        Show the field ``secret_read_as`` in every audit read (REST, CLI, MCP
        and the web console): the login under which the secret the call used
        was read from the store, in this call or in an earlier call of the
        same caller (a login MEHO kept in memory names who read it, or
        ``kept-login:reader-unknown``); empty when the call used no secret.
        MEHO writes the column on every install. Default
        ``True``. When off, no audit read shows the field. Env var
        ``AUDIT_SECRET_READ_AS``.
    audit_client_identity:
        Write a ``client`` block into every audit row: the login client
        (``azp``), the channel (``web`` or ``token``), the principal kind
        and a short hash of the sign-in session. An approval request and an
        approval decision also name the client of the person, and a new
        MCP session writes one ``mcp.session_open`` row with the client
        name and version the tool sent about itself. Default
        ``False``: the rows stay as before. See
        :mod:`meho_backplane.auth.client_identity`. Env var
        ``AUDIT_CLIENT_IDENTITY``.
    result_cache_redis_url:
        Connection URL for the dedicated result-cache Valkey that holds
        result-handle rows, apart from the broadcast store. Env
        ``RESULT_CACHE_REDIS_URL``. When unset, :func:`get_settings` uses
        ``broadcast_redis_url`` (and its password), so reads and writes stay
        on the broadcast store until the result-cache pod is deployed. Same
        scheme rules as ``broadcast_redis_url``.
    result_cache_redis_password:
        Optional ``requirepass`` for the result-cache store. Env
        ``RESULT_CACHE_REDIS_PASSWORD`` (chart secretKeyRef). ``None`` means
        no auth.
    result_cache_writer_enabled:
        Writer gate for the result-cache move. ``False`` (default): new
        result handles are written to the broadcast store under the old key.
        ``True``: they are written to the result-cache store under the
        ``meho:reshandle:v2`` keys. Reads always check the result-cache store
        first and then the broadcast store, so turn this on only after every
        backplane replica runs that reader code. Env
        ``RESULT_CACHE_WRITER_ENABLED``.
    topology_refresh_interval_seconds:
        Cadence of the G9.1-T3 background topology-refresh loop, in
        seconds. The scheduler (registered in the FastAPI lifespan)
        sleeps this long between full sweeps of every tenant's
        targets. Default 3600 (1 h) matches Initiative #363's stated
        cadence; operators on fast-moving inventories tighten it via
        ``TOPOLOGY_REFRESH_INTERVAL_SECONDS``. Per-target failure
        backoff is derived from this value (2x, capped at 4 h) inside
        the scheduler, not a separate knob. Read once per loop
        iteration through :func:`get_settings`'s cache.
    memory_user_default_ttl_days:
        Default time-to-live for user-scoped (``kind="memory-user"``)
        memory entries, in days. G5.2-T2 (#624) consumes this on the
        ``POST /api/v1/memory`` handler to inject
        ``expires_at = now() + memory_user_default_ttl_days`` when the
        caller does not supply an explicit value. Range ``[1, 365]``:
        below one day defeats the auto-expiry contract; above one year
        is functionally "permanent" and operators wanting that should
        pass ``expires_at=null`` explicitly. Default 7 matches
        consumer-needs.md §G5 ("session-scoped hints expire after 7
        days unless re-pinned"). Carried here by G5.2-T1 so the
        chassis owns one settings shape; the write path follows in T2.
    memory_expiry_tick_interval_seconds:
        Cadence of the G5.2-T1 memory-expiry sweeper background loop,
        in seconds. The sweeper (registered in the FastAPI lifespan)
        sleeps this long between scans of the ``documents`` table for
        expired ``source="memory"`` rows. Default 86400 (24 h)
        matches Initiative #374's stated cadence; tests override to
        sub-second values via env-var monkeypatch + :func:`get_settings`
        cache-clear. Range ``[60, 86400]``: below one minute makes the
        sweeper compete with normal request load on a tight loop;
        above 24 hours is the operator-facing maximum (longer than one
        day risks accumulating soft-hidden rows that pollute
        :meth:`~meho_backplane.memory.service.MemoryService.search_memories`'s
        candidate pool). Read once per loop iteration through
        :func:`get_settings`'s cache.
    memory_expiry_enabled:
        Whether to start the G5.2-T1 memory-expiry sweeper background
        task in the FastAPI lifespan. Default ``True``: the in-process
        ``asyncio`` loop is the shipped cleanup mechanism. Operators
        running a different cleanup mechanism (k8s CronJob, etc.)
        flip ``MEMORY_EXPIRY_ENABLED=false`` so the chassis does not
        race the external job; expired rows still surface as soft-
        hidden through the read-side filter
        :func:`~meho_backplane.memory._internal.is_expired` until the
        external job reaps them. Read once at lifespan startup; toggling
        post-start requires a pod restart to take effect.
    knowledge_upkeep_interval_seconds:
        How often the knowledge upkeep job runs, in seconds
        (:mod:`meho_backplane.lessons.upkeep`). Default 604800 (one
        week). The job merges duplicate knowledge entries, retires
        expired ones, sets ``confirmed_at`` again on used confirmed
        entries and writes one report per tenant. Its window for "used"
        is the same length. The interval counts from the last recorded
        run, so a restart does not start it again. Range ``[60, 604800]``.
    knowledge_upkeep_enabled:
        Whether to start the knowledge upkeep job in the FastAPI
        lifespan. Default ``False``: the job changes which entries
        ``search_knowledge`` returns (it merges and retires entries), so
        it stays off until an operator turns it on with
        ``KNOWLEDGE_UPKEEP_ENABLED=true``. Read once at startup.
    topology_history_retention_days:
        Maximum age (in days) of ``graph_node_history`` /
        ``graph_edge_history`` rows the G9.3-T6 (#858) retention prune
        task preserves. Rows whose ``valid_from`` is older than
        ``now() - topology_history_retention_days`` are deleted in one
        bounded batch per run. Default 90 matches Initiative #365
        work-item #8 ("quarterly ops review without unbounded growth").
        ``0`` is the opt-out sentinel: when set, the prune is a no-op
        and history grows forever (disk-growth tradeoff flagged in the
        Helm chart values comment + topology runbook). Range ``[0, 3650]``:
        the upper bound is 10 years, which is functionally permanent for
        a v0.2 chassis -- operators wanting longer retention export via
        ``meho topology timeline --json`` to cold storage rather than
        pinning to the chassis's prune cadence. Read once per prune-tick
        through :func:`get_settings`'s cache.
    topology_history_prune_interval_seconds:
        Cadence of the G9.3-T6 (#858) retention prune background loop,
        in seconds. The prune task (registered in the FastAPI lifespan)
        sleeps this long between scans of the history tables. Default
        604800 (7 d / weekly) matches Initiative #365's stated cadence
        ("a weekly background task prunes rows"). Range ``[60, 604800]``:
        below one minute the prune competes with normal write load; the
        ceiling is the documented weekly cadence -- operators wanting
        slower pruning raise ``topology_history_retention_days`` instead
        (it pushes the deletion horizon further out without changing the
        sweep cadence). Tests override to sub-second values via env-var
        monkeypatch + :func:`get_settings` cache-clear, mirroring the
        memory-expiry sweeper test pattern.
    topology_history_prune_enabled:
        Whether to start the G9.3-T6 (#858) retention prune background
        task in the FastAPI lifespan. Default ``True``: the in-process
        ``asyncio`` loop is the shipped retention mechanism. Operators
        running a different retention mechanism (k8s CronJob hitting the
        DB directly, archive-then-delete via cold storage, etc.) flip
        ``TOPOLOGY_HISTORY_PRUNE_ENABLED=false`` so the chassis does not
        race the external job. Distinct from
        ``topology_history_retention_days=0``: ``0`` keeps the loop
        running but every tick is a no-op (cheap heartbeat that proves
        retention is policy-driven); ``enabled=False`` skips starting
        the loop entirely (no audit-row noise, no log line). Read once
        at lifespan startup; toggling post-start requires a pod restart.
    raw_payload_retention_days:
        Maximum age (in days) of the pre-redaction connector response
        captured in ``audit_log.raw_payload`` (security review S19 #307).
        Rows whose ``occurred_at`` is older than ``now() -
        raw_payload_retention_days`` have **only** ``raw_payload`` NULLed by
        the age-off sweeper (:mod:`meho_backplane.audit_retention`); the
        redacted ``payload`` (carrying ``redaction_policy_id``), the
        ``redaction_manifest`` and every other column -- the governance
        record of account -- are left intact. Default 90 mirrors
        ``topology_history_retention_days`` (auditor reconstruction stays
        available for a quarter, then the un-redacted body ages off). ``0``
        is the opt-out "keep forever" sentinel: **un-redacted pre-redaction
        bodies then live in ``raw_payload`` and every DB backup forever** --
        the security tradeoff flagged in the Helm values comment and
        ``docs/architecture/audit.md``. Range ``[0, 3650]`` (10y ceiling is
        functionally permanent for a v0.2 chassis). Read once per tick.
    raw_payload_prune_interval_seconds:
        How often the #307 raw-payload age-off runs, in seconds. The interval
        counts from the **last recorded run** (the newest
        ``audit.raw_payload.prune`` audit row; every run writes one), not
        from process start, so a pod restart does not start it again. After
        a start the task (registered in the FastAPI lifespan) waits one
        minute, then runs at once if a full interval has passed since the
        last run or no run is recorded; otherwise it waits only for the
        rest of the interval. After that it runs once per interval.
        Default 604800 (7d / weekly) matches the topology-history prune.
        Range ``[60, 604800]``: below one minute competes with write load;
        the ceiling is the weekly cadence -- operators wanting a tighter
        exposure window lower ``raw_payload_retention_days`` instead (it pulls
        the age-off horizon in without changing the sweep cadence). Tests
        override to sub-second values via env-var monkeypatch +
        :func:`get_settings` cache-clear.
    raw_payload_prune_enabled:
        Whether to start the #307 raw-payload age-off task in the FastAPI
        lifespan. Default ``True``: the in-process ``asyncio`` loop is the
        shipped age-off mechanism. Operators running a different mechanism
        (k8s CronJob, archive-then-scrub) flip
        ``RAW_PAYLOAD_PRUNE_ENABLED=false`` so the chassis does not race the
        external job. Distinct from ``raw_payload_retention_days=0``: ``0``
        keeps the loop running but every tick is a no-op (heartbeat proving
        the age-off surface is alive); ``enabled=False`` skips starting the
        loop entirely. Read once at lifespan startup.
    operation_result_retention_days:
        How many days MEHO keeps the stored answer of a run
        (``operation_run.result``) and the copy of the answer on an approved
        request (``approval_request.resume_result``). After that, a daily
        clean-up (:mod:`meho_backplane.operations.stored_answer_retention`)
        replaces the answer with a small stub that keeps only the state
        (status and outcome) and says the answer was removed. The audit log
        is not touched. Default 30. ``0`` keeps stored answers for ever.
        Set via ``OPERATION_RESULT_RETENTION_DAYS``. Read once per run.
    spaces_enabled:
        Off by default. Turns on spaces (who owns which system inside a
        tenant, :mod:`meho_backplane.spaces`). The tables always exist; with
        this off, nothing in an install changes. Env ``SPACES_ENABLED``.
    """

    #: Test-only: when True, ``encode_endpoint_text`` returns a zero
    #: vector instead of computing the real fastembed embedding for a
    #: descriptor at registration time. Set via
    #: ``MEHO_TEST_STUB_DESCRIPTOR_EMBEDDING`` by the test conftest so
    #: the per-test app-lifespan boot (which re-runs
    #: ``run_typed_op_registrars`` against a fresh per-test DB) does not
    #: re-embed every typed-op descriptor — the dominant unit-job cost
    #: per #771. Tests that exercise operation semantic-search seed
    #: their own real embeddings and leave this off. NEVER set in
    #: production: stubbed descriptor vectors make operation search
    #: return meaningless rankings.
    test_stub_descriptor_embedding: bool = False
    #: Test-only: when True, ``run_typed_op_registrars`` snapshots the
    #: built-in descriptor + operation-group rows into a per-process
    #: cache on its first invocation, then on every subsequent
    #: invocation bulk-inserts that snapshot instead of re-running every
    #: connector's registrar callable. Set via
    #: ``MEHO_TEST_AMORTIZE_TYPED_OP_REGISTRARS`` by the test conftest:
    #: the unit suite boots the FastAPI app ~200+ times (once per
    #: app-booting test) against a fresh per-test DB, and replaying a
    #: cached snapshot as two bulk inserts is ~100x cheaper than
    #: re-running ~90 per-op registrations (group resolve + natural-key
    #: lookup + INSERT + flush) on every boot. NEVER set in production:
    #: a pod boots once, so the cache never hits, and a stale cache from
    #: a prior boot would mask a connector's registration change. See
    #: ``run_typed_op_registrars`` for the snapshot/replay contract.
    test_amortize_typed_op_registrars: bool = False
    #: Test-only: when True, the start fails on purpose right after the
    #: built-in operation rows and the release stamp were written, inside
    #: their transaction, after changing every built-in row in a visible
    #: way. The CI proof on a throwaway install (``helm-test`` in
    #: ``chart.yml``) sets ``MEHO_TEST_FAIL_START_AFTER_REGISTRATION=1``
    #: on a broken release to show that a failed start changes no row and
    #: that ``helm rollback`` serves again (#5024). NEVER set in production:
    #: the pod never starts.
    test_fail_start_after_registration: bool = False
    # On by default. When on and the stored vectors come from another model
    # than ``RETRIEVAL_EMBEDDING_MODEL``, the start adds the readiness check
    # ``embedding_model`` (seen in ``/ready`` and ``meho_status``). The start
    # warning is logged either way. Set via ``EMBEDDING_MODEL_HEALTH_CHECK``.
    embedding_model_health_check: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    database_url: str = Field(min_length=1)
    database_pool_size: int = Field(default=10, gt=0)
    database_pool_timeout: float = Field(default=30.0, gt=0)
    retrieval_embedding_model: str = Field(
        default=DEFAULT_EMBEDDING_MODEL,
        min_length=1,
    )
    retrieval_model_cache_dir: str = Field(
        default=BAKED_MODEL_CACHE_DIR,
        min_length=1,
    )
    # #6785 -- how many index groups the meaning half of the search looks
    # into. 0 sets nothing and keeps the server default (1). Above 0, the
    # vector query sets ``ivfflat.probes`` for its own transaction.
    retrieval_ivfflat_probes: int = Field(default=0, ge=0, le=100, json_schema_extra=AGENT_FACING)
    # L8 + L14 (#101) — root the server-side kb bulk-ingest is confined
    # to. The ingest ``directory`` argument is resolved (symlinks
    # followed) and rejected unless it lands within this root, so a
    # tenant_admin cannot read an arbitrary ``.md`` elsewhere on the
    # host (path-traversal / LFI). Default ``/opt/meho/kb-ingest``
    # mirrors the ``/opt/meho`` parent ``retrieval_model_cache_dir``
    # already uses; operators mount their kb content there or override
    # via ``KB_INGEST_ROOT``. See the field docstring for the full
    # deploy contract.
    kb_ingest_root: str = Field(default="/opt/meho/kb-ingest", min_length=1)
    broadcast_redis_url: str = Field(
        default="redis://localhost:6379",
        min_length=1,
    )
    #: Optional ``requirepass`` for the broadcast Valkey store. The Helm
    #: chart enables Valkey auth by default and injects this via
    #: ``BROADCAST_REDIS_PASSWORD`` (secretKeyRef), keeping the password out
    #: of the plaintext ``BROADCAST_REDIS_URL``. ``None`` (unset) means the
    #: client connects without auth — the pre-auth default and the local-dev
    #: ``redis://localhost:6379`` path. Applied as the ``password`` kwarg on
    #: :func:`redis.asyncio.from_url` in :mod:`meho_backplane.broadcast.client`.
    broadcast_redis_password: str | None = Field(default=None, repr=False)
    broadcast_retention_hours: int = Field(default=24, gt=0)
    # Broadcast v2 T2 (#2547) -- durable-announcement retention prune
    # knobs. ``days=0`` is the keep-forever opt-out sentinel;
    # ``enabled=False`` skips starting the background task entirely
    # (mirrors the TOPOLOGY_HISTORY_* shape). Distinct from
    # ``broadcast_retention_hours`` (the stream read-window heuristic).
    broadcast_announcement_retention_days: int = Field(default=90, ge=0, le=3650)
    broadcast_announcement_prune_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    broadcast_announcement_prune_enabled: bool = True
    # Longest life of one ``GET /api/v1/feed`` stream (see the docstring).
    feed_stream_max_seconds: int = Field(default=3600, gt=0)
    # Request usage events (#3734). ``None`` = collection off. There is no
    # default window on purpose: the operator chooses how long to keep them.
    request_usage_retention_days: int | None = Field(default=None, ge=1, le=3650)
    # #3757: off by default. Must stay declared after
    # ``request_usage_retention_days``: its validator reads that value.
    audit_wrapper_rows_retired: bool = False
    # #4750: off by default; the search record keeps only the query hash.
    operation_search_store_query_text: bool = False
    # Off by default; with it off the audit rows stay as before.
    audit_client_identity: bool = False
    # On by default; with it off no audit read shows ``secret_read_as``.
    audit_secret_read_as: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    result_cache_redis_url: str = Field(default="redis://localhost:6379", min_length=1)
    result_cache_redis_password: str | None = Field(default=None, repr=False)
    result_cache_writer_enabled: bool = Field(default=False)
    topology_refresh_interval_seconds: int = Field(default=3600, gt=0)
    memory_user_default_ttl_days: int = Field(default=7, ge=1, le=365)
    memory_expiry_tick_interval_seconds: int = Field(default=86400, ge=60, le=86400)
    memory_expiry_enabled: bool = True
    # Weekly knowledge upkeep and its report (lessons/upkeep.py).
    knowledge_upkeep_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    knowledge_upkeep_enabled: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # Spaces (spaces/); see the docstring.
    spaces_enabled: bool = False
    # G9.3-T6 #858 — topology history retention prune knobs. ``days=0`` is
    # the opt-out sentinel ("keep forever"); ``enabled=False`` skips the
    # background task entirely. The two flags are deliberately distinct
    # (see field docstring): ``days=0`` keeps a cheap heartbeat that proves
    # retention is policy-driven, while ``enabled=False`` matches the
    # MEMORY_EXPIRY_ENABLED shape for operators with external retention.
    topology_history_retention_days: int = Field(default=90, ge=0, le=3650)
    topology_history_prune_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    topology_history_prune_enabled: bool = True
    # Security review S19 #307 — audit_log.raw_payload age-off knobs. Same
    # opt-out shape as the topology-history prune: ``days=0`` keeps the loop
    # as a heartbeat (un-redacted pre-redaction bodies then live forever, the
    # documented security tradeoff), while ``enabled=False`` skips the loop for
    # operators running an external age-off. NULLs only ``raw_payload``; the
    # redacted ``payload`` record of account is left intact (see field docstring).
    raw_payload_retention_days: int = Field(default=90, ge=0, le=3650)
    raw_payload_prune_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    raw_payload_prune_enabled: bool = True
    # Keep time of stored run answers and approval copies (days, 0 = for ever).
    operation_result_retention_days: int = Field(default=30, ge=0, le=3650)

    @field_validator("result_cache_redis_url")
    @classmethod
    def _result_cache_url_must_use_supported_scheme(cls, value: str) -> str:
        """Reject schemes redis-py would refuse, same rule as the broadcast URL."""
        if not value.startswith(_SUPPORTED_BROADCAST_URL_SCHEMES):
            supported = ", ".join(_SUPPORTED_BROADCAST_URL_SCHEMES)
            raise ValueError(
                f"RESULT_CACHE_REDIS_URL must use a redis-py-supported scheme; "
                f"supported: {supported}. Got: {value!r}",
            )
        return value

    @field_validator("broadcast_redis_url")
    @classmethod
    def _broadcast_url_must_use_supported_scheme(cls, value: str) -> str:
        """Reject schemes redis-py would refuse at runtime.

        :func:`redis.asyncio.from_url` raises :class:`ValueError` at
        URL-parse time for anything outside ``redis://`` / ``rediss://`` /
        ``unix://``. Pulling that validation up to :class:`Settings`
        construction converts a misconfigured ``BROADCAST_REDIS_URL``
        into a fail-fast startup error with an actionable message
        naming the supported schemes, rather than a deferred crash on
        the first :func:`get_broadcast_client` call.
        """
        if not value.startswith(_SUPPORTED_BROADCAST_URL_SCHEMES):
            supported = ", ".join(_SUPPORTED_BROADCAST_URL_SCHEMES)
            raise ValueError(
                f"BROADCAST_REDIS_URL must use a redis-py-supported scheme; "
                f"supported: {supported}. Got: {value!r}",
            )
        return value

    @field_validator("database_url")
    @classmethod
    def _database_url_must_be_async(cls, value: str) -> str:
        """Reject sync SQLAlchemy DSNs at construction time.

        ADR 0004 mandates that every database I/O path off the request
        hot loop is ``await``-able. A sync DSN
        (``postgresql://`` / ``sqlite:///``) would silently work for
        engine construction but would block the FastAPI event loop on
        every checkout — the failure mode is a saturated worker that
        looks healthy on ``/healthz`` but starves at ``/api/...``. Fail
        fast at startup instead, with an actionable error message that
        names the supported schemes so the operator can fix the
        ``DATABASE_URL`` env var directly without grepping the codebase.
        """
        if not value.startswith(_SUPPORTED_DATABASE_URL_SCHEMES):
            supported = ", ".join(_SUPPORTED_DATABASE_URL_SCHEMES)
            raise ValueError(
                f"DATABASE_URL must use an async driver scheme; "
                f"supported: {supported}. Got: {value!r}",
            )
        return value

    @field_validator("audit_wrapper_rows_retired")
    @classmethod
    def _wrapper_cutover_needs_request_usage(cls, value: bool, info: ValidationInfo) -> bool:
        """Refuse to start when the wrapper rows are retired without usage events (#3757).

        After the cutover, routine REST and MCP activity is recorded only
        as request usage events. Those are written only when
        ``REQUEST_USAGE_RETENTION_DAYS`` is set. Retiring the rows without
        it would make that activity leave no trace, so this fails closed.
        """
        if value and info.data.get("request_usage_retention_days") is None:
            raise ValueError(
                "AUDIT_WRAPPER_ROWS_RETIRED=true needs REQUEST_USAGE_RETENTION_DAYS. "
                "Without request usage events, routine REST and MCP activity would "
                "leave no record. Set REQUEST_USAGE_RETENTION_DAYS, or set "
                "AUDIT_WRAPPER_ROWS_RETIRED=false."
            )
        return value


def storage_env() -> dict[str, Any]:
    """Read the fields of :class:`StorageSettings` from the environment."""
    broadcast_redis_url = os.environ.get("BROADCAST_REDIS_URL", "redis://localhost:6379")
    # ``or None`` collapses an empty-string env to no-auth, so an
    # accidentally-blank BROADCAST_REDIS_PASSWORD does not send a
    # zero-length password on the AUTH command.
    broadcast_redis_password = os.environ.get("BROADCAST_REDIS_PASSWORD") or None
    # An unset RESULT_CACHE_REDIS_URL falls back to the broadcast store (URL
    # and password), so the reader-first result cache is a no-op until the
    # dedicated pod ships.
    result_cache_redis_url = os.environ.get("RESULT_CACHE_REDIS_URL") or None
    if result_cache_redis_url is None:
        result_cache_redis_url = broadcast_redis_url
        result_cache_redis_password = broadcast_redis_password
    else:
        result_cache_redis_password = os.environ.get("RESULT_CACHE_REDIS_PASSWORD") or None
    # An unset or blank REQUEST_USAGE_RETENTION_DAYS keeps request usage
    # collection off (#3734).
    request_usage_retention_raw = os.environ.get("REQUEST_USAGE_RETENTION_DAYS", "").strip()
    request_usage_retention_days = (
        int(request_usage_retention_raw) if request_usage_retention_raw else None
    )
    return env_kwargs(
        test_stub_descriptor_embedding=parse_bool_env(
            os.environ.get("MEHO_TEST_STUB_DESCRIPTOR_EMBEDDING"),
        ),
        test_amortize_typed_op_registrars=parse_bool_env(
            os.environ.get("MEHO_TEST_AMORTIZE_TYPED_OP_REGISTRARS"),
        ),
        test_fail_start_after_registration=parse_bool_env(
            os.environ.get("MEHO_TEST_FAIL_START_AFTER_REGISTRATION"),
        ),
        embedding_model_health_check=parse_bool_env(
            os.environ.get("EMBEDDING_MODEL_HEALTH_CHECK", "true")
        ),
        database_url=os.environ["DATABASE_URL"],
        database_pool_size=int(os.environ.get("DATABASE_POOL_SIZE", "10")),
        database_pool_timeout=float(
            os.environ.get("DATABASE_POOL_TIMEOUT", "30.0"),
        ),
        retrieval_embedding_model=os.environ.get(
            "RETRIEVAL_EMBEDDING_MODEL",
            DEFAULT_EMBEDDING_MODEL,
        ),
        retrieval_model_cache_dir=os.environ.get(
            "RETRIEVAL_MODEL_CACHE_DIR",
            BAKED_MODEL_CACHE_DIR,
        ),
        retrieval_ivfflat_probes=int(os.environ.get("RETRIEVAL_IVFFLAT_PROBES", "0")),
        kb_ingest_root=os.environ.get(
            "KB_INGEST_ROOT",
            "/opt/meho/kb-ingest",
        ).strip(),
        broadcast_redis_url=broadcast_redis_url,
        broadcast_redis_password=broadcast_redis_password,
        broadcast_retention_hours=int(
            os.environ.get("BROADCAST_RETENTION_HOURS", "24"),
        ),
        broadcast_announcement_retention_days=int(
            os.environ.get("BROADCAST_ANNOUNCEMENT_RETENTION_DAYS", "90"),
        ),
        broadcast_announcement_prune_interval_seconds=int(
            os.environ.get("BROADCAST_ANNOUNCEMENT_PRUNE_INTERVAL_SECONDS", "604800"),
        ),
        broadcast_announcement_prune_enabled=parse_bool_env(
            os.environ.get("BROADCAST_ANNOUNCEMENT_PRUNE_ENABLED", "true"),
        ),
        feed_stream_max_seconds=int(os.environ.get("FEED_STREAM_MAX_SECONDS", "3600")),
        request_usage_retention_days=request_usage_retention_days,
        audit_wrapper_rows_retired=parse_bool_env(
            os.environ.get("AUDIT_WRAPPER_ROWS_RETIRED", "false"),
        ),
        operation_search_store_query_text=parse_bool_env(
            os.environ.get("OPERATION_SEARCH_STORE_QUERY_TEXT", "false"),
        ),
        audit_client_identity=parse_bool_env(
            os.environ.get("AUDIT_CLIENT_IDENTITY", "false"),
        ),
        audit_secret_read_as=parse_bool_env(
            os.environ.get("AUDIT_SECRET_READ_AS", "true"),
        ),
        result_cache_redis_url=result_cache_redis_url,
        result_cache_redis_password=result_cache_redis_password,
        result_cache_writer_enabled=parse_bool_env(
            os.environ.get("RESULT_CACHE_WRITER_ENABLED", "false"),
        ),
        topology_refresh_interval_seconds=int(
            os.environ.get("TOPOLOGY_REFRESH_INTERVAL_SECONDS", "3600"),
        ),
        memory_user_default_ttl_days=int(
            os.environ.get("MEMORY_USER_DEFAULT_TTL_DAYS", "7"),
        ),
        memory_expiry_tick_interval_seconds=int(
            os.environ.get("MEMORY_EXPIRY_TICK_INTERVAL_SECONDS", "86400"),
        ),
        memory_expiry_enabled=parse_bool_env(
            os.environ.get("MEMORY_EXPIRY_ENABLED", "true"),
        ),
        knowledge_upkeep_interval_seconds=int(
            os.environ.get("KNOWLEDGE_UPKEEP_INTERVAL_SECONDS", "604800"),
        ),
        knowledge_upkeep_enabled=parse_bool_env(
            os.environ.get("KNOWLEDGE_UPKEEP_ENABLED", "false"),
        ),
        spaces_enabled=parse_bool_env(os.environ.get("SPACES_ENABLED", "false")),
        topology_history_retention_days=int(
            os.environ.get("TOPOLOGY_HISTORY_RETENTION_DAYS", "90"),
        ),
        topology_history_prune_interval_seconds=int(
            os.environ.get("TOPOLOGY_HISTORY_PRUNE_INTERVAL_SECONDS", "604800"),
        ),
        topology_history_prune_enabled=parse_bool_env(
            os.environ.get("TOPOLOGY_HISTORY_PRUNE_ENABLED", "true"),
        ),
        raw_payload_retention_days=int(
            os.environ.get("RAW_PAYLOAD_RETENTION_DAYS", "90"),
        ),
        raw_payload_prune_interval_seconds=int(
            os.environ.get("RAW_PAYLOAD_PRUNE_INTERVAL_SECONDS", "604800"),
        ),
        raw_payload_prune_enabled=parse_bool_env(
            os.environ.get("RAW_PAYLOAD_PRUNE_ENABLED", "true"),
        ),
        operation_result_retention_days=int(
            os.environ.get("OPERATION_RESULT_RETENTION_DAYS", "30"),
        ),
    )
