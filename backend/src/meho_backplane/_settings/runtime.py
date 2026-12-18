# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Runtime settings: the agent runtime and its model backends, the
scheduler, checks, mail, and background jobs.

Part of :class:`meho_backplane.settings.Settings`.
"""

import os
from typing import Any, Final
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from meho_backplane._settings._env import (
    AGENT_FACING,
    env_kwargs,
    parse_bool_env,
)

#: The values ``AGENT_MODEL_BACKEND`` accepts (#5850). Each names one
#: backend of :func:`meho_backplane.agent.models.settings_model_resolver`.
AGENT_MODEL_BACKENDS: Final[tuple[str, ...]] = ("anthropic", "openai", "bedrock", "vcf-paif")


class RuntimeSettings(BaseModel):
    """Runtime settings.

    Attributes
    ----------
    checks_evidence_retention_days:
        Maximum age (in days) of ``sensor_results`` per-tick evidence rows
        the #2756 retention prune task preserves. Rows whose
        ``evaluated_at`` is older than
        ``now() - checks_evidence_retention_days`` are deleted in one
        bounded batch per run. Default 7 -- the conservative single-digit
        window the ops report asked for ("nobody's DB grows
        surprisingly"). Range ``[0, 3650]`` (10-year ceiling).

        **``0`` disables the feature entirely** -- no history rows are
        written at all (``record_sensor_result`` skips the append), so the
        latest-only projection behaviour that predates #2756 is restored
        and the table stays empty. This DELIBERATELY DIVERGES from the
        ``broadcast_announcement_retention_days=0`` /
        ``topology_history_retention_days=0`` keep-forever sentinel: an
        evidence history that grows forever is exactly the surprise the
        report wanted the default to avoid, so ``0`` here means "off", not
        "unbounded". Read once per prune-tick, and once per persist, through
        :func:`get_settings`'s cache.
    checks_evidence_prune_interval_seconds:
        Cadence of the #2756 evidence retention prune background loop, in
        seconds. The task (registered in the FastAPI lifespan) sleeps this
        long between scans of ``sensor_results``. Default 604800 (7 d /
        weekly), matching the announcement + topology-history prune
        cadences. Range ``[60, 604800]``: below one minute the prune
        competes with the runner's persist load; the ceiling is the weekly
        cadence. Tests override to sub-second values via env-var monkeypatch
        + :func:`get_settings` cache-clear.
    checks_evidence_prune_enabled:
        Whether to start the #2756 evidence retention prune background task
        in the FastAPI lifespan. Default ``True``. Operators running an
        external retention mechanism (k8s CronJob, archive-then-delete) flip
        ``CHECKS_EVIDENCE_PRUNE_ENABLED=false`` so the chassis does not race
        the external job. Distinct from
        ``checks_evidence_retention_days=0``: ``0`` turns the *feature* off
        (no writes, nothing to prune) while a running loop still heartbeats;
        ``enabled=False`` skips starting the loop entirely. Read once at
        lifespan startup; toggling post-start requires a pod restart.
    anthropic_api_key:
        Anthropic API key the G11.1 agent runtime's bounded tool-use loop
        authenticates with. Empty (the default) is fail-closed: the seam's
        model factory (:func:`meho_backplane.agent.run.default_model_factory`)
        raises rather than starting a loop with no credentials, so a
        misconfigured deploy surfaces at first agent invocation rather than
        mid-loop. Set via ``ANTHROPIC_API_KEY``. The G11 initiative runs
        against Anthropic only; multi-provider routing (Bedrock, on-prem
        OpenAI-compatible, VCF Private AI Foundation) is G11.5.
    agent_default_model:
        Pinned Anthropic model id the agent loop uses when an
        ``AgentDefinition`` does not override it. A full id
        (``anthropic:claude-sonnet-5-5``), never a moving ``-latest`` tag,
        so a model swap is a deliberate config push. Set via
        ``AGENT_DEFAULT_MODEL``.
    agent_max_output_tokens:
        Most output tokens the agent asks the model for in one answer
        (``max_tokens`` on each request). Output tokens are the text the
        model writes back. Used by the two Anthropic agent builders only;
        the Bedrock and OpenAI-compatible backends keep their model's own
        default. Default 4096, the value MEHO has always sent. Range
        [1, 128000]; a value outside it stops the start. A higher value
        costs more and can make one answer take much longer; above about
        21,000 the request is sent as a stream. Set via
        ``AGENT_MAX_OUTPUT_TOKENS``.
    agent_model_backend:
        Which model server MEHO's own agent runs use: hosted runs,
        scheduled runs, event-triggered runs, agents started by an
        agent, and the investigator. ``anthropic`` (the default) uses
        ``ANTHROPIC_API_KEY`` and :attr:`agent_default_model`.
        ``openai`` uses an OpenAI-compatible endpoint (OpenAI, vLLM,
        Ollama, OpenRouter) from ``OPENAI_BASE_URL``, ``OPENAI_API_KEY``
        and :attr:`openai_default_model`. ``bedrock`` uses AWS Bedrock
        (:attr:`bedrock_default_model`), and ``vcf-paif`` uses VCF
        Private AI Foundation (:attr:`vcf_paif_model`). Every risk level
        of an agent uses this one backend. A run never falls back to
        another backend: when the chosen backend is not set up, the run
        fails and its record says why. Set via ``AGENT_MODEL_BACKEND``.
    bedrock_region:
        AWS region the Bedrock backend builder
        (:func:`meho_backplane.agent.models.bedrock_backend_builder`)
        constructs its provider against (G11.5-T2 #1076). Empty (the
        default) defers to boto3's region-resolution chain
        (``AWS_DEFAULT_REGION`` / ``AWS_REGION`` / shared profile); set
        ``BEDROCK_REGION`` to pin the region explicitly when none of
        those sources is wired (local dev, ad-hoc smoke tests).
        Credentials follow the same boto3 chain (env vars / IRSA role
        / EC2 instance profile / shared profile) — the backplane does
        not surface AWS-credential settings of its own. A no-region,
        no-credentials deployment that routes a tier to Bedrock
        fail-closes at first agent invocation with an ``AgentRunError``
        wrapping the underlying ``NoRegionError`` / auth error.
    bedrock_default_model:
        Pinned Bedrock model id the Converse loop uses when no per-tier
        override is set. A full Bedrock id including the geo-prefix and
        ``-v1:0`` suffix (e.g. ``us.anthropic.claude-sonnet-4-5-v1:0``),
        never an alias — same posture as :attr:`agent_default_model`.
        Set via ``BEDROCK_DEFAULT_MODEL``.
    agent_sync_timeout_seconds:
        Server-side timeout for a *synchronous* agent invocation
        (G11.1-T4 #811). A sync ``POST /api/v1/agents/{name}/run`` blocks
        up to this many seconds; a run still executing at the deadline
        converts to async — the call returns the run handle, the loop keeps
        running in the background, and the operator polls. Bounds how long
        the surface holds an HTTP connection open for a short interactive
        run before degrading to the pollable shape. Set via
        ``AGENT_SYNC_TIMEOUT_SECONDS``.
    agent_approval_wait_timeout_seconds:
        Overall wall-clock cap on the agent runtime's wait for a
        ``requires_approval`` operation's decision broadcast event
        (G11.1-T9 #1117). When an in-loop ``call_operation`` returns
        ``awaiting_approval``, the wrapped tool subscribes to
        ``approval.{approved,rejected}`` on the per-tenant Valkey stream
        and blocks until the decision arrives, this cap elapses, or the
        run is cancelled. Default 1800s = 30 minutes: long enough for
        human review across timezone-distant teams without tying up an
        agent loop indefinitely on a forgotten request. Set via
        ``AGENT_APPROVAL_WAIT_TIMEOUT_SECONDS``.
    openai_api_key:
        Bearer token the OpenAI-compatible backend builder
        (G11.5-T3 #1077) authenticates with. Empty (the default) is
        fail-closed: a deploy whose policy never routes any tier to an
        OpenAI-compat backend never reads the value, so the default
        single-tenant Anthropic shape keeps working with no extra env
        var. Set via ``OPENAI_API_KEY`` for OpenAI SaaS, the on-prem
        proxy's bearer token for VCF PAIF, or any non-empty value for
        local vLLM/Ollama (most expect *some* string but don't enforce
        it). The builder reads this **once** at construction time per
        invocation, so rotating the key requires a resolver rebuild.
    openai_base_url:
        Endpoint base URL the OpenAI-compatible backend builder targets.
        Empty (the default) routes to the OpenAI SaaS endpoint
        (``api.openai.com``). A non-empty value points at an on-prem
        endpoint: vLLM exposes ``http://<host>:8000/v1``, Ollama
        ``http://<host>:11434/v1``, VCF Private AI Foundation a
        deploy-specific path under
        ``/api/v1/compatibility/openai/v1/``. The value is passed
        verbatim to :class:`pydantic_ai.providers.openai.OpenAIProvider`,
        which then constructs an underlying ``AsyncOpenAI`` client. Set
        via ``OPENAI_BASE_URL``. The setting is per-deploy: tenants
        that route to *different* on-prem endpoints construct their
        backend builders explicitly via
        :func:`~meho_backplane.agent.models.openai_compat_backend_builder`
        rather than the settings-driven default.
    openai_default_model:
        Pinned model id the OpenAI-compatible backend uses when an
        ``AgentDefinition`` does not override it. Either the bare model
        name the endpoint serves (``gpt-4o-mini``,
        ``meta-llama/Llama-3.1-8B-Instruct``, ``llama3.1:8b``) or the
        same name with an ``openai:`` prefix (``openai:gpt-4o-mini``).
        MEHO removes the ``openai:`` prefix before it sends the name;
        pydantic_ai's :class:`OpenAIChatModel` sends the name unchanged,
        and an endpoint answers "model not found" for the prefixed form.
        Same posture as ``agent_default_model``: a full id,
        never a moving alias, so model swaps are deliberate config
        pushes. Set via ``OPENAI_DEFAULT_MODEL``.
    agent_budget_degrade_threshold:
        Fraction of a per-identity budget window's limit at which the
        graceful-degradation policy (G11.5-T6 #1080) downgrades the
        resolved tier one step before the model is built. Default
        ``0.8`` per Initiative #806 ("at 80% drop to a cheaper tier; at
        100% refuse"). Set via ``AGENT_BUDGET_DEGRADE_THRESHOLD``. The
        downgrade ladder is INVESTIGATE → SUMMARIZE → TRIAGE; TRIAGE
        cannot downgrade further (it is the cheapest tier) and is
        allowed to run until the hard cap fires. Values outside
        ``[0, 1)`` are rejected.
    agent_runs_disabled_global:
        Global kill switch (G11.5-T6 #1080). When ``true``, every agent
        run is refused before any model is resolved or any DB row is
        created, raising
        :class:`~meho_backplane.agent.run.BudgetExceededError`. Default
        ``false``. Set via ``AGENT_RUNS_DISABLED_GLOBAL``. The
        operator's emergency stop for an in-flight cost runaway when
        per-identity caps are not enough. Per-tenant gating is
        ``agent_runs_disabled_tenants``; per-identity gating is
        ``identity_budget.request_limit=0`` (set via the consumption
        service's ``set_limits``).
    agent_runs_disabled_tenants:
        Comma-separated tenant UUIDs whose agent runs are kill-
        switched (G11.5-T6 #1080). Case-insensitive; whitespace
        between values ignored. An empty string (the default) means no
        tenants are disabled. Set via ``AGENT_RUNS_DISABLED_TENANTS``.
    vcf_paif_base_url:
        Base URL of the VCF Private AI Foundation OpenAI-compatible
        endpoint (G11.5-T4 #1078), **including** the fixed sub-path
        ``/api/v1/compatibility/openai/v1/`` PAIF mounts the API under
        (Broadcom developer docs — see
        :data:`~meho_backplane.agent.models.VCF_PAIF_OPENAI_COMPAT_BASE_PATH`).
        Example: ``https://pais.airgap.local/api/v1/compatibility/openai/v1/``.
        Empty (the default) is fail-closed: a deploy whose policy
        never routes any tier to PAIF never reads the value. Set via
        ``VCF_PAIF_BASE_URL``. Per-tenant routing to *different* PAIF
        appliances uses
        :func:`~meho_backplane.agent.models.vcf_paif_backend_builder`
        directly rather than this single-knob default.
    vcf_paif_model:
        Pinned model id the PAIF backend uses when an
        ``AgentDefinition`` does not override it. The bare model name
        or the name with an ``openai:`` prefix
        (``openai:meta-llama/Llama-3.1-8B-Instruct``). MEHO removes the
        prefix before it sends the name, as for
        :attr:`openai_default_model`. Set via ``VCF_PAIF_MODEL``.
    vcf_paif_oidc_token_url:
        The IdP token endpoint the bundled OIDC token provider POSTs
        the ``client_credentials`` grant against. Example (Keycloak):
        ``https://kc.airgap.local/realms/<realm>/protocol/openid-connect/token``.
        Empty is fail-closed for a deploy that registered the PAIF
        backend. Set via ``VCF_PAIF_OIDC_TOKEN_URL``.
    vcf_paif_oidc_client_id:
        OIDC client id registered with the IdP for the backplane →
        PAIF integration. Set via ``VCF_PAIF_OIDC_CLIENT_ID``.
    vcf_paif_oidc_client_secret:
        OIDC client secret. Sourced upstream from Vault / external-
        secret / sealed-secret the same way ``ANTHROPIC_API_KEY`` is
        wired today; **never** logged. Set via
        ``VCF_PAIF_OIDC_CLIENT_SECRET``.
    vcf_paif_oidc_scope:
        Optional ``scope`` to include in the OIDC token request.
        Empty (the default) sends no scope parameter — most IdPs
        accept this for ``client_credentials`` and issue a default
        scope. Deployments with fine-grained scope enforcement set
        this to the value the IdP expects. Set via
        ``VCF_PAIF_OIDC_SCOPE``.
    runner_checks_enabled:
        Off by default. When on, a check bound to a runner counts like a
        central check: the result a runner posts for its own check sets the
        state of the check, shows on the dashboard, sends mails on change and
        recovery and can start the investigator. A dead runner shows its
        checks as ``unknown``. When off, MEHO only stores runner results.
        Env ``RUNNER_CHECKS_ENABLED``.
    runner_check_results_retention_days:
        Days the clean-up job keeps raw runner result rows while
        ``RUNNER_CHECKS_ENABLED`` is on (default 7; ``0`` keeps them). With
        the switch off, the job deletes none. Env
        ``RUNNER_CHECK_RESULTS_RETENTION_DAYS``.
    """

    # Checks per-tick evidence retention (#2756, Initiative #2780) -- the
    # sensor_results history table + its retention sweeper. Same mould as the
    # broadcast-announcement knobs above, with ONE deliberate divergence: here
    # ``days=0`` DISABLES the feature (no history rows written -- the
    # latest-only behaviour predating #2756), where the other sweepers treat
    # ``0`` as keep-forever. See the class docstring for the rationale.
    checks_evidence_retention_days: int = Field(default=7, ge=0, le=3650)
    checks_evidence_prune_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    checks_evidence_prune_enabled: bool = True
    # G11.3-T4 #825 -- agent_run reaper knobs. Same opt-out shape as
    # GRANT_EXPIRY_ENABLED / MEMORY_EXPIRY_ENABLED so an operator
    # running an external lease-reclaim mechanism (DBOS Transact, a
    # workflow engine, etc.) can disable the in-tree reaper without
    # patching code.
    #
    # The default tick (30s) + the default lease TTL (60s) give a
    # worker two heartbeat windows of slack before reclaim -- a
    # transient ~20s GC pause / network blip does not cost a run. The
    # MAX_PER_TICK bound (50) keeps a post-outage backlog from
    # monopolising one Postgres backend; a 500-row backlog drains
    # across ~10 ticks.
    agent_run_reaper_enabled: bool = True
    agent_run_reaper_tick_interval_seconds: int = Field(default=30, ge=5, le=3600)
    agent_run_reaper_max_per_tick: int = Field(default=50, ge=1, le=1000)
    agent_run_lease_ttl_seconds: int = Field(default=60, ge=10, le=3600)
    # Async governed dispatch (#3079) -- the operation-run reaper reclaims
    # a governed dispatch whose worker died mid-flight (pod restart, OOM,
    # network partition). Same lease + tick shape as the agent-run reaper,
    # but a single always-fail-into-audit policy: an orphaned governed op
    # is never re-dispatched (it can wrap a non-idempotent vendor write),
    # so it is driven to ``failed`` (an audited terminal state), never
    # re-run. Gated on OPERATION_RUN_REAPER_ENABLED so operators running an
    # external lease-reclaim mechanism can disable the in-tree reaper.
    operation_run_reaper_enabled: bool = True
    operation_run_reaper_tick_interval_seconds: int = Field(default=30, ge=5, le=3600)
    operation_run_reaper_max_per_tick: int = Field(default=50, ge=1, le=1000)
    operation_run_lease_ttl_seconds: int = Field(default=60, ge=10, le=3600)
    # How long a stopping pod waits for running operations to finish
    # (#5024). Counted from the stop signal. The chart sets it together with
    # uvicorn's own limit (UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN) and keeps the
    # pod's grace period longer. See docs/codebase/shutdown-drain.md.
    shutdown_drain_seconds: int = Field(default=60, ge=0, le=3600)
    # Dispatch flight recorder (#3212, F1/F4/F6 of
    # ``docs/decisions/dispatch-flight-recorder.md``).
    #
    # ``flight_recorder_enabled`` is the **global kill switch** (F1). Read
    # fail-open by :mod:`meho_backplane.flight_recorder.config`: ``False`` =
    # capture nothing anywhere (overrides every per-tenant / per-target
    # setting), and the resolver never fails a dispatch on it. Default ``True``
    # so the per-tenant default (OFF except lab-class) governs in normal
    # operation; an operator flips this to ``False`` to hard-stop all capture.
    flight_recorder_enabled: bool = True
    # Global default trace retention window in days (F4). Overridden per-tenant
    # by ``tenant.flight_recorder_retention_days`` (14 for lab-class). Resolved
    # at trace-write time and stamped onto ``dispatch_trace.expires_at``.
    flight_recorder_retention_days_default: int = Field(default=7, ge=1, le=365)
    # Retention reaper knobs (F4). Same opt-out shape as the other in-tree
    # reapers: ``FLIGHT_RECORDER_REAPER_ENABLED=false`` lets an operator with
    # an external retention mechanism skip starting the loop. The sweep is a
    # bounded ``DELETE ... WHERE expires_at < now()`` on an indexed column, so
    # an hourly cadence is ample for a 7-14 day window. ``max_per_tick`` is
    # capped at 10000: the reaper materializes up to that many trace ids into an
    # ``IN (...)`` delete, so the ceiling stays well under PostgreSQL's ~65535
    # bind-parameter limit (a self-catching-up sweep handles higher volume
    # across successive ticks).
    flight_recorder_reaper_enabled: bool = True
    flight_recorder_reaper_tick_interval_seconds: int = Field(default=3600, ge=60, le=86400)
    flight_recorder_reaper_max_per_tick: int = Field(default=500, ge=1, le=10000)
    # Initiative #2415 (#2501) -- gateway runner dead-man switch. Same
    # opt-out shape as AGENT_RUN_REAPER_ENABLED, but default-on is what
    # "mandatory" means: a runner cannot opt out of heartbeating (the stamp
    # is a request side effect) and central enforcement is on by default.
    # The stale threshold is ``gateway_runner_stale_after_multiplier x
    # GATEWAY_LONGPOLL_MAX_WAIT_SECONDS`` (30s) -- default 3x = 90s. It must
    # clear the runner's real idle cadence: the runner fetches its assignment
    # every ``tick_interval_seconds`` (#2499, default 60s), re-stamping
    # last_seen_at each tick even when idle, so 90s > 60s leaves ~1.5 poll
    # cadences of slack. Invariant: keep multiplier x
    # GATEWAY_LONGPOLL_MAX_WAIT_SECONDS >= the runner tick_interval_seconds
    # or a healthy idle runner false-trips.
    gateway_deadman_enabled: bool = True
    gateway_deadman_tick_interval_seconds: int = Field(default=30, ge=5, le=3600)
    gateway_runner_stale_after_multiplier: int = Field(default=3, ge=1, le=100)
    # Initiative #2901 (#3193) -- un-reported-mint security alarm. A separate
    # sweeper from the dead-man switch above: it flags a *security* condition (a
    # minted remote-write capability past ``expires_at`` still unconsumed, so its
    # effect was never reported -- threat T4), distinct from the liveness
    # ``stale_at`` flip. Default-on for the same reason central enforcement is
    # mandatory; an external monitor can disable the in-tree sweep. The cadence
    # is its own knob (not the dead-man's) because the two monitors watch
    # different clocks -- liveness vs capability expiry.
    gateway_unreported_mint_enabled: bool = True
    gateway_unreported_mint_tick_interval_seconds: int = Field(default=60, ge=5, le=3600)
    # G11.1-T1 #808 — agent runtime LLM access. The bounded tool-use loop
    # (``meho_backplane.agent``) runs against Anthropic for the G11
    # initiative; multi-provider routing is G11.5. ``anthropic_api_key``
    # empty is the fail-closed default — the seam's model factory raises
    # rather than starting a loop with no credentials. ``agent_default_model``
    # is the pinned model id the loop uses when an ``AgentDefinition`` does
    # not override it (full id in config, not a moving ``-latest`` tag).
    anthropic_api_key: str = Field(default="", repr=False)
    agent_default_model: str = Field(default="anthropic:claude-sonnet-5-5", min_length=1)
    # #3997 -- output-token limit for each Anthropic agent request. Since
    # pydantic-ai 2.52 an unset ``max_tokens`` means the model's maximum
    # (128,000 for claude-sonnet-5-5), sent as a stream, so the builders
    # always send this value. 4096 keeps requests as they were before.
    agent_max_output_tokens: int = Field(default=4096, ge=1, le=128_000)
    # #5850 -- which backend MEHO's own agent runs use. Every risk level
    # goes to this one backend; there is no fallback to another one.
    agent_model_backend: str = "anthropic"
    # G11.5-T2 #1076 — AWS Bedrock backend configuration. The Bedrock
    # builder (``meho_backplane.agent.models.bedrock_backend_builder``)
    # uses pydantic_ai's :class:`BedrockConverseModel` + ``boto3`` via
    # the ``[bedrock]`` extra. ``bedrock_region`` empty (the default)
    # defers to boto3's standard region-resolution chain
    # (``AWS_DEFAULT_REGION`` / ``AWS_REGION`` / shared profile);
    # ``boto3`` credentials follow the same chain (env vars / IRSA
    # role / instance profile / shared profile). Set ``BEDROCK_REGION``
    # to pin a region explicitly when the chain would otherwise miss
    # (no env var + no IRSA, e.g. local dev). ``bedrock_default_model``
    # is the pinned full Bedrock model id (geo-prefixed, ``-v1:0``-
    # suffixed) the loop uses when an ``AgentDefinition`` doesn't
    # override it. Like ``agent_default_model``, never a moving alias.
    bedrock_region: str = ""
    bedrock_default_model: str = Field(
        default="us.anthropic.claude-sonnet-4-5-v1:0",
        min_length=1,
    )
    # G11.1-T4 #811 — server-side timeout for a *synchronous* agent run.
    # A sync ``POST /api/v1/agents/{name}/run`` blocks up to this many
    # seconds; a run still going at the deadline converts to async (the
    # call returns the run handle, the loop keeps running, the operator
    # polls). Bounds how long the surface holds an HTTP connection open
    # for a short interactive run before degrading to the pollable shape.
    agent_sync_timeout_seconds: float = Field(default=30.0, gt=0)
    # G11.1-T9 #1117 — overall wall-clock cap on the agent runtime's wait
    # for a ``requires_approval`` operation's decision broadcast event.
    # When an in-loop ``call_operation`` returns ``awaiting_approval``, the
    # wrapped tool subscribes to ``approval.{approved,rejected}`` on the
    # per-tenant Valkey stream and blocks until the decision arrives, this
    # cap elapses, or the run is cancelled. Default 1800s = 30 minutes:
    # long enough for human review across timezone-distant teams without
    # tying up an agent loop indefinitely on a forgotten request. Set via
    # ``AGENT_APPROVAL_WAIT_TIMEOUT_SECONDS``.
    agent_approval_wait_timeout_seconds: float = Field(default=1800.0, gt=0)
    # G11.5-T3 #1077 — OpenAI-compatible backend configuration for the
    # agent runtime's multi-provider resolver. Sources the credentials
    # the settings-driven default OpenAI backend builder consumes; tenants
    # that need a different base_url / api_key per backend construct
    # their builders via ``openai_compat_backend_builder(...)`` explicitly
    # and never touch these settings. Empty defaults are fail-closed: a
    # deploy whose policy never registers an OpenAI-compat backend reads
    # none of these knobs (the bare ``Anthropic``-only path is unchanged).
    openai_api_key: str = Field(default="", repr=False)
    openai_base_url: str = ""
    openai_default_model: str = Field(default="openai:gpt-4o-mini", min_length=1)
    # G11.5-T6 #1080 — pre-execution budget enforcement knobs. The
    # threshold is the fraction of a window's limit at which the
    # graceful-degradation policy fires: at or above this ratio the
    # runtime downgrades the resolved tier one step (INVESTIGATE →
    # SUMMARIZE → TRIAGE) before resolving, so a high-cost backend
    # stops getting picked while there is still some headroom. Default
    # 0.8 mirrors the Initiative #806 acceptance criteria ("at 80% drop
    # to a cheaper tier; at 100% refuse"). Set via
    # ``AGENT_BUDGET_DEGRADE_THRESHOLD``; values outside [0, 1) are
    # rejected (0 = always-degrade, useless; ≥1 = never-degrade, defeats
    # the point — use the global kill switch for "no agent runs" instead).
    agent_budget_degrade_threshold: float = Field(default=0.8, ge=0, lt=1)
    # G11.5-T6 #1080 — global kill switch. When ``true``, every
    # ``AgentInvoker.run`` / ``run_scheduled`` / ``stream_events`` call
    # is refused before any model is resolved or any DB row is created,
    # raising :class:`~meho_backplane.agent.run.BudgetExceededError`.
    # Default ``false``. Set via ``AGENT_RUNS_DISABLED_GLOBAL`` — the
    # operator's emergency stop for an in-flight cost runaway when
    # per-identity caps are not enough. Per-tenant gating is the
    # comma-separated ``AGENT_RUNS_DISABLED_TENANTS`` list below;
    # per-identity gating is ``identity_budget.request_limit=0`` (which
    # the consumption service already exposes via ``set_limits``).
    agent_runs_disabled_global: bool = False
    # G11.5-T6 #1080 — per-tenant kill switch. Comma-separated tenant
    # UUIDs (case-insensitive, whitespace ignored). A run whose
    # operator's ``tenant_id`` matches any value here is refused
    # exactly like the global switch. An empty string (the default) is
    # "no tenants disabled". Set via ``AGENT_RUNS_DISABLED_TENANTS``.
    agent_runs_disabled_tenants: str = ""
    # G11.5-T4 #1078 — VCF Private AI Foundation backend. PAIF is the
    # air-gapped enterprise target: OpenAI-compatible wire format under
    # a fixed ``/api/v1/compatibility/openai/v1/`` sub-path, OpenID
    # bearer auth (the bundled provider runs the OAuth ``client_credentials``
    # grant against the IdP's token endpoint). Empty defaults are
    # fail-closed: a deploy whose policy never registers the PAIF
    # backend reads none of these knobs. Multi-PAIF deploys (per-tenant
    # routing to different appliances) construct their builders via
    # ``vcf_paif_backend_builder(...)`` explicitly and never touch
    # these settings.
    vcf_paif_base_url: str = ""
    vcf_paif_model: str = Field(default="openai:meta-llama/Llama-3.1-8B-Instruct", min_length=1)
    vcf_paif_oidc_token_url: str = ""
    vcf_paif_oidc_client_id: str = ""
    vcf_paif_oidc_client_secret: str = Field(default="", repr=False)
    vcf_paif_oidc_scope: str = ""
    # G11.3-T2 #823 — cron + one-off trigger scheduler. ``tick_interval``
    # bounds how often the loop scans for due triggers; the default
    # (30 s) is the consumer-doc-accepted granularity for cron triggers
    # (one minute is the finest cron-expression boundary, so a 30 s
    # tick guarantees the trigger fires inside its minute window). The
    # ``enabled`` flag mirrors the MEMORY_EXPIRY / TOPOLOGY_HISTORY_PRUNE
    # shape so operators using an external scheduler can opt out.
    scheduler_tick_interval_seconds: int = Field(default=30, ge=1, le=3600)
    scheduler_enabled: bool = True
    # Initiative #2416 (#2505) — deterministic sensor check-runner. The
    # lifespan-owned interval-tick loop scans for due Sensor rows and evaluates
    # each (dispatch → assertion → projection) with no LLM in the path.
    # ``tick_interval`` bounds how often it scans; the default (10 s) supports
    # the sub-minute interval cadence a Sensor may carry (sub-tick cadences
    # quantize to this grid, documented on the runner module). ``enabled``
    # mirrors the SCHEDULER_ENABLED shape so an operator running an external
    # evaluator (or the test path without a runner) can opt out.
    sensor_runner_enabled: bool = True
    sensor_runner_tick_interval_seconds: int = Field(default=10, ge=1, le=3600)
    # A Sensor whose target refuses the login this many times in a row is
    # paused, so a stale credential is not tried on every tick.
    sensor_auth_failure_park_threshold: int = Field(default=3, ge=1, le=1000)
    # #2763 — evaluation-loop watchdog. A stall is "no completed runner tick
    # for stall_after_ticks x tick_interval_seconds" (default 6 x 10 s = 60 s);
    # the threshold scales with the tick grid so a deployment that slows the
    # cadence widens the stall window with it. Floor of 2: a threshold at or
    # below one tick interval would flag every ordinary sleep-then-tick gap.
    # The watchdog itself has no enable flag -- it starts and stops with
    # SENSOR_RUNNER_ENABLED (a watchdog with its own kill switch is how the
    # silent-stall class stays invisible).
    sensor_runner_stall_after_ticks: int = Field(default=6, ge=2, le=1000)
    # Initiative #2416 (#2507) — tiered-triage investigator wiring. A Dashboard
    # green→non-green transition (detected at #2505's persist seam) fires a
    # diagnose-only agent run via ``AgentInvoker.run_scheduled`` against the
    # tenant's enabled definition whose name matches ``checks_investigator_agent``
    # (opt-in: absent/disabled ⇒ the wiring logs and skips). A deep investigation
    # routinely outlives ``agent_sync_timeout_seconds`` (converts to async), so
    # ``checks_investigation_poll_timeout_seconds`` bounds the background poll that
    # waits for the terminal finding before the memory write-back. Set via
    # ``CHECKS_INVESTIGATOR_AGENT`` / ``CHECKS_INVESTIGATION_POLL_TIMEOUT_SECONDS``.
    checks_investigator_agent: str = "checks-investigator"
    checks_investigation_poll_timeout_seconds: int = Field(default=600, ge=1, le=86400)
    # #6180 (Initiative #6179): with this switch on, a confirmed Sensor change
    # and a Dashboard change are written to the event outbox
    # (``check.sensor.changed`` / ``check.dashboard.changed``), so event
    # triggers can match them. Off by default: nothing is written and nothing
    # else changes. Set via ``CHECKS_AGENT_EVENTS``.
    checks_agent_events: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # With this switch on, the stored result of a check run whose call failed
    # also names the HTTP status of the call, or the phase when no HTTP
    # answer came. Off by default: the result is as before. Set via
    # ``CHECKS_FAILED_CALL_DETAILS``.
    checks_failed_call_details: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # With this switch on, the results of a runner count like the results of a
    # central check: they set the state of the check, show on the dashboard,
    # send mails and can start the investigator. Off by default: results are
    # only stored. Set via ``RUNNER_CHECKS_ENABLED``.
    runner_checks_enabled: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # Days the clean-up job keeps raw ``runner_check_results`` rows while
    # ``RUNNER_CHECKS_ENABLED`` is on. ``0``, or the switch off, keeps them for
    # ever. Set via ``RUNNER_CHECK_RESULTS_RETENTION_DAYS``.
    runner_check_results_retention_days: int = Field(default=7, ge=0, le=3650)
    # #2717 (Initiative #2716) — mail.* typed connector: one deployment-level
    # SMTP block shared by the agent-callable ``mail.send`` op and the checks
    # notifier's ``send_email()`` transport. ``mail_smtp_host`` empty (the
    # default) leaves the transport unconfigured — every send is refused with
    # ``reason="smtp_unconfigured"`` (return-failures contract, never an
    # exception). Port 465 selects implicit TLS (``smtplib.SMTP_SSL``,
    # RFC 8314); any other port opens plaintext and upgrades via STARTTLS
    # when ``mail_smtp_starttls`` is set. ``SMTP.login()`` runs only when a
    # username is configured. ``mail_recipient_allowlist`` is the hard floor
    # (the ``net.*`` allowlist mould, inverted default): comma-separated full
    # addresses and/or recipient domains naming the entire permitted
    # recipient space; empty ⇒ every send refused (the connector is inert).
    mail_smtp_host: str = Field(default="")
    mail_smtp_port: int = Field(default=587, gt=0, le=65535)
    mail_smtp_starttls: bool = True
    # F08 (#270) — both TLS paths (implicit ``SMTP_SSL`` and ``STARTTLS``)
    # verify the MTA's certificate against a validating
    # ``ssl.create_default_context`` with hostname checking on. Empty (the
    # default) trusts the system CA bundle; set to a PEM CA-bundle path to
    # pin an internal relay's CA instead (the file's CAs *replace* the
    # system trust, matching the target-level ``tls_ca_pin`` posture). There
    # is deliberately no blanket "skip verification" knob — an internal
    # relay with a private CA is trusted by pointing this at its CA, never
    # by disabling verification.
    mail_smtp_ca_bundle: str = Field(default="")
    mail_smtp_username: str = Field(default="")
    mail_smtp_password: str = Field(default="", repr=False)
    mail_from: str = Field(default="")
    mail_recipient_allowlist: str = Field(default="")
    # G11.3-T2 #823 / G0.19-T2 #1478 — autonomous-agent credential
    # sourcing for the scheduler. ``run_scheduled`` (G11.2-T2 #1096)
    # wants ``(client_id, client_secret)``; the scheduler resolves
    # ``client_id`` from the trigger's :class:`AgentDefinition.identity_ref`
    # and resolves the secret **Vault-first** (see
    # :func:`meho_backplane.scheduler.credentials.resolve_agent_credentials`):
    # it reads the agent's secret from Vault at
    # ``scheduler_agent_vault_path_pattern`` under the scheduler's static
    # service token (:attr:`vault_scheduler_token`), and falls back to an
    # environment variable derived from this pattern only when the Vault
    # read yields nothing. ``{tenant_id}`` and ``{client_id}`` are
    # substituted at fire time from the owning tenant and the agent's
    # ``identity_ref`` (a reversible hex encoding, S10 #298), then the
    # whole name is uppercased — so ``agent:reporter`` in tenant
    # ``t`` resolves to ``MEHO_AGENT_SECRET_<t.hex>_<hex(agent:reporter)>``
    # (uppercased). Both placeholders are required so two distinct
    # principals — name-variants within a tenant, or the same name across
    # tenants — never resolve to the same env var.
    #
    # The env-var path is the documented **fallback / break-glass**: an
    # operator can wire an agent secret into the backplane pod's env (Helm
    # secret / external-secrets / sealed-secret) the same way
    # ``ANTHROPIC_API_KEY`` is wired when Vault is unavailable. The
    # Vault-first path is what makes an API-registered agent schedulable
    # with no pod env var + no redeploy: registration persists the
    # Keycloak secret to Vault at ``scheduler_agent_vault_path_pattern``
    # (see :meth:`AgentPrincipalService.register`) and the scheduler reads
    # it straight back.
    scheduler_agent_secret_env_pattern: str = Field(
        default="MEHO_AGENT_SECRET_{tenant_id}_{client_id}"
    )
    # The Vault KV-v2 *API* path (mount + ``data/`` infix + logical path)
    # where agent ``client_credentials`` secrets live. Registration writes
    # here; the scheduler reads here -- both via ``vault_path_for_client_id``,
    # so the two cannot diverge. ``{tenant_id}`` is substituted with the
    # owning tenant's ``.hex`` and ``{client_id}`` with a **reversible,
    # UPPER-CASED hex** encoding of the identity_ref (S10 #298), e.g.
    # ``agent:ops-writer`` in tenant ``t`` ->
    # ``secret/data/agents/<t.hex>_<hex(agent:ops-writer)>/credentials``.
    # Threading both means two distinct principals — name-variants within a
    # tenant, or the same name across tenants — never collide on one key.
    # The default joins them under one ``_`` (a single dynamic path
    # segment) so the deployed ``secret/data/agents/+/credentials`` ACL
    # keeps matching without a policy re-scope
    # (``docs/cross-repo/vault-provisioning.md``). The default addresses the
    # ``secret/`` KV-v2 mount; the leading ``secret/data/`` is the raw API
    # path Vault's HTTP surface uses, which the read/write helpers split
    # into hvac's ``(mount_point, logical_path)`` form.
    scheduler_agent_vault_path_pattern: str = Field(
        default="secret/data/agents/{tenant_id}_{client_id}/credentials"
    )
    # G11.3-T3 #824 — event-outbox drain loop cadence. 10 s default
    # mirrors the consumer doc's accepted-latency target (the
    # LISTEN/NOTIFY wake hint drops the typical latency to sub-second;
    # this is the polled fall-back when no listener is connected).
    # ``enabled`` mirrors SCHEDULER_ENABLED so operators using an
    # external orchestrator (or running tests without the drain) opt out.
    event_drain_tick_interval_seconds: int = Field(default=10, ge=1, le=3600)
    event_drain_enabled: bool = True

    @field_validator("agent_model_backend")
    @classmethod
    def _agent_model_backend_must_be_known(cls, value: str) -> str:
        """Stop the start when ``AGENT_MODEL_BACKEND`` names no known backend.

        A typo must not send agent runs to a backend the operator did not
        pick, so an unknown value fails at startup with the allowed list.
        """
        if value not in AGENT_MODEL_BACKENDS:
            allowed = ", ".join(AGENT_MODEL_BACKENDS)
            raise ValueError(f"AGENT_MODEL_BACKEND must be one of: {allowed}. Got: {value!r}")
        return value

    @field_validator("scheduler_agent_secret_env_pattern")
    @classmethod
    def _scheduler_secret_pattern_must_substitute_placeholders(cls, value: str) -> str:
        """Reject env-var patterns missing ``{tenant_id}`` or ``{client_id}``.

        Pulled up to :class:`Settings` construction so these otherwise-
        silent failure shapes surface at pod startup rather than at
        first scheduled fire:

        * **Pattern lacks ``{client_id}``** (typo / copy-paste error):
          ``str.format`` returns the literal pattern, every agent
          resolves to the same env-var key, all scheduled runs share
          one secret.
        * **Pattern lacks ``{tenant_id}``** (S10 #298): two principals
          with name-variants that hex-encode distinctly still stay
          per-tenant only if the tenant is in the key; without it the
          env fallback loses the per-tenant isolation the Vault path has.
        * **Pattern uses positional ``{0}`` instead of a named
          placeholder**: ``str.format(...)`` raises :class:`KeyError` on
          first fire. The precondition gate logs
          ``scheduler_credentials_unresolved`` and skips forever.
        * **Pattern has unbalanced braces**: ``str.format`` raises
          :class:`ValueError` on first fire. Same skip-forever path.

        Same fail-closed-at-startup discipline as
        :meth:`_broadcast_url_must_use_supported_scheme` and
        :meth:`_database_url_must_be_async` -- a misconfigured env var
        should fail the import chain immediately with an actionable
        message, not days later under load.
        """
        for placeholder in ("{tenant_id}", "{client_id}"):
            if placeholder not in value:
                raise ValueError(
                    f"SCHEDULER_AGENT_SECRET_ENV_PATTERN must include "
                    f"'{placeholder}' so each agent resolves to its own "
                    f"per-tenant env var; got: {value!r}"
                )
        try:
            value.format(tenant_id="TEST_TENANT_ID", client_id="TEST_CLIENT_ID")
        except (IndexError, KeyError, ValueError) as exc:
            raise ValueError(
                f"SCHEDULER_AGENT_SECRET_ENV_PATTERN must be a valid "
                f"str.format pattern; got: {value!r}"
            ) from exc
        return value

    @field_validator("scheduler_agent_vault_path_pattern")
    @classmethod
    def _scheduler_vault_path_pattern_must_substitute_placeholders(cls, value: str) -> str:
        """Reject Vault path patterns missing ``{tenant_id}`` or ``{client_id}``.

        The write (registration) and the read (scheduler / event matcher /
        checks investigator) both render this pattern via
        :func:`~meho_backplane.scheduler.vault_credentials.vault_path_for_client_id`.
        A pattern that drops either placeholder collapses two distinct
        principals onto one Vault key — the exact silent-clobber this
        filing (S10 #298) closes — so, like
        :meth:`_scheduler_secret_pattern_must_substitute_placeholders`,
        the fault surfaces at pod startup rather than at first fire.
        """
        for placeholder in ("{tenant_id}", "{client_id}"):
            if placeholder not in value:
                raise ValueError(
                    f"SCHEDULER_AGENT_VAULT_PATH_PATTERN must include "
                    f"'{placeholder}' so each agent resolves to its own "
                    f"per-tenant Vault key; got: {value!r}"
                )
        try:
            value.format(tenant_id="TEST_TENANT_ID", client_id="TEST_CLIENT_ID")
        except (IndexError, KeyError, ValueError) as exc:
            raise ValueError(
                f"SCHEDULER_AGENT_VAULT_PATH_PATTERN must be a valid "
                f"str.format pattern; got: {value!r}"
            ) from exc
        return value

    @field_validator("agent_runs_disabled_tenants")
    @classmethod
    def _agent_runs_disabled_tenants_must_be_uuid_csv(cls, value: str) -> str:
        """Reject ``AGENT_RUNS_DISABLED_TENANTS`` entries that aren't UUIDs.

        Pulled up to :class:`Settings` construction so a typo'd env var
        fails the pod start rather than silently matching nothing at
        gate-evaluation time (the kill switch is supposed to fire, and a
        deploy that thinks it's kill-switched but isn't is the worst-
        case outcome). Same fail-closed-at-startup discipline as
        :meth:`_broadcast_url_must_use_supported_scheme` and
        :meth:`_scheduler_secret_pattern_must_substitute_placeholders`:
        misconfigured env vars surface at import time with an
        actionable message that names the offending entry.

        Empty values (the documented default, "no tenants disabled")
        and blank-separator artefacts (trailing comma, double comma)
        are tolerated -- the gate parser at
        :func:`~meho_backplane.operations.budget_enforcement.evaluate_pre_run_budget`
        skips empty chunks already, and this validator mirrors that
        leniency so the validator's accept-set is exactly the
        gate's accept-set.
        """
        for chunk in (part.strip() for part in value.split(",")):
            if not chunk:
                continue
            try:
                UUID(chunk)
            except ValueError as exc:
                raise ValueError(
                    f"AGENT_RUNS_DISABLED_TENANTS entries must be UUIDs; got {chunk!r}"
                ) from exc
        return value


def runtime_env() -> dict[str, Any]:
    """Read the fields of :class:`RuntimeSettings` from the environment."""
    return env_kwargs(
        checks_evidence_retention_days=int(
            os.environ.get("CHECKS_EVIDENCE_RETENTION_DAYS", "7"),
        ),
        checks_evidence_prune_interval_seconds=int(
            os.environ.get("CHECKS_EVIDENCE_PRUNE_INTERVAL_SECONDS", "604800"),
        ),
        checks_evidence_prune_enabled=parse_bool_env(
            os.environ.get("CHECKS_EVIDENCE_PRUNE_ENABLED", "true"),
        ),
        agent_run_reaper_enabled=parse_bool_env(
            os.environ.get("AGENT_RUN_REAPER_ENABLED", "true"),
        ),
        agent_run_reaper_tick_interval_seconds=int(
            os.environ.get("AGENT_RUN_REAPER_TICK_INTERVAL_SECONDS", "30"),
        ),
        agent_run_reaper_max_per_tick=int(
            os.environ.get("AGENT_RUN_REAPER_MAX_PER_TICK", "50"),
        ),
        agent_run_lease_ttl_seconds=int(
            os.environ.get("AGENT_RUN_LEASE_TTL_SECONDS", "60"),
        ),
        # Async governed dispatch (#3079) -- operation-run reaper knobs.
        operation_run_reaper_enabled=parse_bool_env(
            os.environ.get("OPERATION_RUN_REAPER_ENABLED", "true"),
        ),
        operation_run_reaper_tick_interval_seconds=int(
            os.environ.get("OPERATION_RUN_REAPER_TICK_INTERVAL_SECONDS", "30"),
        ),
        operation_run_reaper_max_per_tick=int(
            os.environ.get("OPERATION_RUN_REAPER_MAX_PER_TICK", "50"),
        ),
        operation_run_lease_ttl_seconds=int(
            os.environ.get("OPERATION_RUN_LEASE_TTL_SECONDS", "60"),
        ),
        shutdown_drain_seconds=int(os.environ.get("SHUTDOWN_DRAIN_SECONDS", "60")),
        # Dispatch flight recorder (#3212, F1/F4/F6).
        flight_recorder_enabled=parse_bool_env(
            os.environ.get("FLIGHT_RECORDER_ENABLED", "true"),
        ),
        flight_recorder_retention_days_default=int(
            os.environ.get("FLIGHT_RECORDER_RETENTION_DAYS_DEFAULT", "7"),
        ),
        flight_recorder_reaper_enabled=parse_bool_env(
            os.environ.get("FLIGHT_RECORDER_REAPER_ENABLED", "true"),
        ),
        flight_recorder_reaper_tick_interval_seconds=int(
            os.environ.get("FLIGHT_RECORDER_REAPER_TICK_INTERVAL_SECONDS", "3600"),
        ),
        flight_recorder_reaper_max_per_tick=int(
            os.environ.get("FLIGHT_RECORDER_REAPER_MAX_PER_TICK", "500"),
        ),
        gateway_deadman_enabled=parse_bool_env(
            os.environ.get("GATEWAY_DEADMAN_ENABLED", "true"),
        ),
        gateway_deadman_tick_interval_seconds=int(
            os.environ.get("GATEWAY_DEADMAN_TICK_INTERVAL_SECONDS", "30"),
        ),
        gateway_runner_stale_after_multiplier=int(
            os.environ.get("GATEWAY_RUNNER_STALE_AFTER_MULTIPLIER", "3"),
        ),
        gateway_unreported_mint_enabled=parse_bool_env(
            os.environ.get("GATEWAY_UNREPORTED_MINT_ENABLED", "true"),
        ),
        gateway_unreported_mint_tick_interval_seconds=int(
            os.environ.get("GATEWAY_UNREPORTED_MINT_TICK_INTERVAL_SECONDS", "60"),
        ),
        anthropic_api_key=os.environ.get("ANTHROPIC_API_KEY", "").strip(),
        agent_default_model=os.environ.get(
            "AGENT_DEFAULT_MODEL",
            "anthropic:claude-sonnet-5-5",
        ),
        agent_max_output_tokens=int(
            os.environ.get("AGENT_MAX_OUTPUT_TOKENS", "4096"),
        ),
        agent_model_backend=os.environ.get("AGENT_MODEL_BACKEND", "anthropic").strip().lower(),
        bedrock_region=os.environ.get("BEDROCK_REGION", "").strip(),
        bedrock_default_model=os.environ.get(
            "BEDROCK_DEFAULT_MODEL",
            "us.anthropic.claude-sonnet-4-5-v1:0",
        ),
        agent_sync_timeout_seconds=float(
            os.environ.get("AGENT_SYNC_TIMEOUT_SECONDS", "30.0"),
        ),
        agent_approval_wait_timeout_seconds=float(
            os.environ.get("AGENT_APPROVAL_WAIT_TIMEOUT_SECONDS", "1800.0"),
        ),
        openai_api_key=os.environ.get("OPENAI_API_KEY", "").strip(),
        openai_base_url=os.environ.get("OPENAI_BASE_URL", "").strip(),
        openai_default_model=os.environ.get(
            "OPENAI_DEFAULT_MODEL",
            "openai:gpt-4o-mini",
        ),
        agent_budget_degrade_threshold=float(
            os.environ.get("AGENT_BUDGET_DEGRADE_THRESHOLD", "0.8"),
        ),
        agent_runs_disabled_global=parse_bool_env(
            os.environ.get("AGENT_RUNS_DISABLED_GLOBAL"),
        ),
        agent_runs_disabled_tenants=os.environ.get(
            "AGENT_RUNS_DISABLED_TENANTS",
            "",
        ),
        vcf_paif_base_url=os.environ.get("VCF_PAIF_BASE_URL", "").strip(),
        vcf_paif_model=os.environ.get(
            "VCF_PAIF_MODEL",
            "openai:meta-llama/Llama-3.1-8B-Instruct",
        ),
        vcf_paif_oidc_token_url=os.environ.get("VCF_PAIF_OIDC_TOKEN_URL", "").strip(),
        vcf_paif_oidc_client_id=os.environ.get("VCF_PAIF_OIDC_CLIENT_ID", "").strip(),
        vcf_paif_oidc_client_secret=os.environ.get("VCF_PAIF_OIDC_CLIENT_SECRET", "").strip(),
        vcf_paif_oidc_scope=os.environ.get("VCF_PAIF_OIDC_SCOPE", "").strip(),
        scheduler_tick_interval_seconds=int(
            os.environ.get("SCHEDULER_TICK_INTERVAL_SECONDS", "30"),
        ),
        scheduler_enabled=parse_bool_env(
            os.environ.get("SCHEDULER_ENABLED", "true"),
        ),
        sensor_runner_tick_interval_seconds=int(
            os.environ.get("SENSOR_RUNNER_TICK_INTERVAL_SECONDS", "10"),
        ),
        sensor_auth_failure_park_threshold=int(
            os.environ.get("SENSOR_AUTH_FAILURE_PARK_THRESHOLD", "3"),
        ),
        sensor_runner_enabled=parse_bool_env(
            os.environ.get("SENSOR_RUNNER_ENABLED", "true"),
        ),
        sensor_runner_stall_after_ticks=int(
            os.environ.get("SENSOR_RUNNER_STALL_AFTER_TICKS", "6"),
        ),
        checks_investigator_agent=os.environ.get(
            "CHECKS_INVESTIGATOR_AGENT",
            "checks-investigator",
        ),
        checks_investigation_poll_timeout_seconds=int(
            os.environ.get("CHECKS_INVESTIGATION_POLL_TIMEOUT_SECONDS", "600"),
        ),
        checks_agent_events=parse_bool_env(os.environ.get("CHECKS_AGENT_EVENTS", "false")),
        checks_failed_call_details=parse_bool_env(os.environ.get("CHECKS_FAILED_CALL_DETAILS")),
        runner_checks_enabled=parse_bool_env(os.environ.get("RUNNER_CHECKS_ENABLED", "false")),
        runner_check_results_retention_days=int(
            os.environ.get("RUNNER_CHECK_RESULTS_RETENTION_DAYS", "7"),
        ),
        mail_smtp_host=os.environ.get("MAIL_SMTP_HOST", "").strip(),
        mail_smtp_port=int(os.environ.get("MAIL_SMTP_PORT", "587")),
        mail_smtp_starttls=parse_bool_env(
            os.environ.get("MAIL_SMTP_STARTTLS", "true"),
        ),
        mail_smtp_ca_bundle=os.environ.get("MAIL_SMTP_CA_BUNDLE", "").strip(),
        mail_smtp_username=os.environ.get("MAIL_SMTP_USERNAME", "").strip(),
        mail_smtp_password=os.environ.get("MAIL_SMTP_PASSWORD", "").strip(),
        mail_from=os.environ.get("MAIL_FROM", "").strip(),
        mail_recipient_allowlist=os.environ.get("MAIL_RECIPIENT_ALLOWLIST", ""),
        scheduler_agent_secret_env_pattern=os.environ.get(
            "SCHEDULER_AGENT_SECRET_ENV_PATTERN",
            "MEHO_AGENT_SECRET_{tenant_id}_{client_id}",
        ),
        scheduler_agent_vault_path_pattern=os.environ.get(
            "SCHEDULER_AGENT_VAULT_PATH_PATTERN",
            "secret/data/agents/{tenant_id}_{client_id}/credentials",
        ),
        event_drain_tick_interval_seconds=int(
            os.environ.get("EVENT_DRAIN_TICK_INTERVAL_SECONDS", "10"),
        ),
        event_drain_enabled=parse_bool_env(
            os.environ.get("EVENT_DRAIN_ENABLED", "true"),
        ),
    )
