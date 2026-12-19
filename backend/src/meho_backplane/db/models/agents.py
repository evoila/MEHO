# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""Agent definitions, agent runs, and operation runs."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum

import sqlalchemy as sa
from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_JSON, Base, _ck_in

__all__ = [
    "AgentDefinition",
    "AgentRun",
    "AgentRunStatus",
    "AgentRunTrigger",
    "OperationRun",
    "OperationRunOrigin",
    "OperationRunStatus",
]


class AgentDefinition(Base):
    """A first-class, tenant-scoped definition of an LLM agent MEHO can run.

    G11.1-T2 (#809) under Initiative #802 (the P1 agent runtime). The
    runtime (T1 #808) executes a tool-use loop in MEHO's process; this
    table is what that loop loads to know *which* agent it is running:
    the identity it runs as, the logical model tier, the system prompt,
    the toolset spec, the turn budget, and an optional structured-output
    schema. Storing the definition as a typed row (not an ad-hoc API
    payload) makes agents listable, versionable, and auditable objects.

    Dedicated-table choice
    ----------------------

    Unlike kb / memory (which wrap the shared ``documents`` retrieval
    substrate), an agent definition is a *structured* record with typed
    columns -- an integer turn budget, a bounded model tier, a JSON
    toolset spec -- not a retrievable text blob. The
    :class:`BroadcastOverride` precedent (a dedicated tenant-scoped
    CRUD table with a real FK to ``tenant.id``) is the load-bearing
    shape this model copies.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. Same portable :class:`Uuid` shape
      every other model uses; PG gets ``gen_random_uuid()`` via the
      migration, the ORM falls back to ``default=uuid.uuid4`` on
      SQLite.
    * ``tenant_id`` -- UUID NOT NULL with a real ``REFERENCES
      tenant(id)`` FK. Same precedent as :class:`Document` /
      :class:`BroadcastOverride`: a brand-new table with no chassis-era
      rows and a clean downgrade that drops the whole table can enforce
      the FK at the substrate boundary without a backfill/cascade
      trade-off. An orphan row for a typo'd / deleted / replayed tenant
      id surfaces as :class:`IntegrityError` at insert time rather than
      as a never-resolving definition at run time.
    * ``name`` -- Text NOT NULL. The operator-facing slug
      (``incident-triage``, ``vm-inventory-bot``). Validated against the
      safe-URL alphabet at the API / service layer (it is a URL path
      segment for the REST surface). Unique per tenant via the named
      ``agent_definition_tenant_name_idx``.
    * ``identity_ref`` -- Text NOT NULL. A *reference* to the agent
      principal whose permissions the toolset is intersected with at run
      time (G11.2). Stored as opaque text (a soft reference, no FK) --
      the agent-identity table itself is G11.2-T1's scope, and this
      Task deliberately stores only the reference, not the identity.
    * ``model_tier`` -- Text NOT NULL. A *logical* tier
      (``standard`` / ``fast`` / ``deep``) that G11.5's multi-provider
      resolver maps to a concrete backend at run time. The bounded set
      is enforced at the Pydantic layer (a ``Literal``), not via a DB
      ``CHECK``, so a future tier lands without a migration -- the same
      forward-compat argument :class:`BroadcastOverride.scope_field`
      makes.
    * ``system_prompt`` -- Text NOT NULL. The agent's system prompt.
      Stored as-is; the runtime feeds it to the model verbatim.
    * ``toolset`` -- Portable :class:`JSON` -> :class:`JSONB`, NOT NULL
      DEFAULT ``{}``. The allowed meta-tools / connector-ops spec.
      T3 (#810) resolves it and intersects it with the identity's
      permissions; T2 only stores it. JSON-shaped so the spec can grow
      (allow-lists, glob patterns, per-op arg constraints) without a
      migration.
    * ``turn_budget`` -- Integer NOT NULL. The maximum number of
      model turns the runtime allows before stopping the loop (maps to
      Pydantic AI's ``UsageLimits(request_limit=...)`` in T1). A
      positive-integer floor is enforced at the Pydantic layer.
    * ``output_schema`` -- Portable JSON, *nullable*. An optional JSON
      Schema the runtime uses for structured output (Pydantic AI's
      ``output_type``); ``NULL`` means free-form text output.
    * ``enabled`` -- Boolean NOT NULL DEFAULT ``True``. A soft on/off
      switch so an operator can park a definition without deleting it
      (and the run surface T4 can refuse to start a disabled agent).
    * ``created_by_sub`` -- Text NOT NULL. JWT ``sub`` of the
      tenant-admin who created the definition -- captures authorship
      for the audit trail, mirroring
      :attr:`BroadcastOverride.created_by_sub`.
    * ``created_at`` / ``updated_at`` -- ``timestamptz`` NOT NULL.
      PG-side ``now()`` server defaults via the migration; the ORM also
      declares ``default=lambda: datetime.now(UTC)`` plus
      ``onupdate=lambda: datetime.now(UTC)`` on ``updated_at`` so
      ORM-side edits bump the timestamp.

    Index
    -----

    * ``agent_definition_tenant_name_idx`` -- unique composite b-tree
      on ``(tenant_id, name)``. Enforces per-tenant name uniqueness
      (the natural key for the CRUD upsert / lookup) and drives the
      tenant-scoped list query. Uniqueness is declared exclusively via
      the named index (no per-column ``unique=True``) so PG does not
      auto-create a redundant duplicate -- the
      :class:`Tenant` / :class:`Target` / :class:`BroadcastOverride`
      convention.

    The model deliberately ships with no helper methods -- read / write
    paths live in :mod:`meho_backplane.agents.service`. The ORM class is
    a pure data shape.
    """

    __tablename__ = "agent_definition"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NOT NULL with a real REFERENCES tenant(id) FK -- see class
    # docstring for the Document / BroadcastOverride precedent rationale.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    # Soft reference to the G11.2 agent principal -- no FK (that table is
    # G11.2-T1's scope; this Task stores only the reference).
    identity_ref: Mapped[str] = mapped_column(Text, nullable=False)
    # Logical tier ("standard" | "fast" | "deep"); bounded at the
    # Pydantic layer, not via a DB CHECK (forward-compat -- see docstring).
    model_tier: Mapped[str] = mapped_column(Text, nullable=False)
    system_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    toolset: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    turn_budget: Mapped[int] = mapped_column(Integer, nullable=False)
    # Optional JSON Schema for structured output; NULL = free-form text.
    output_schema: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    enabled: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=True,
    )
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # The person who last changed the definition. NULL until the first
    # change after migration ``0178`` on a row the migration could not fill.
    # An edit by a machine login keeps the person.
    updated_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "agent_definition_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
    )


class AgentRunStatus(StrEnum):
    """Closed lifecycle status of an :class:`AgentRun`.

    Initiative #802 (G11.1 Agent runtime), Task #813 (T6). The runtime
    hosts an LLM tool-use loop in MEHO's process; every invocation is
    one ``agent_run`` row whose ``status`` walks an explicit, enforced
    state machine. The legal transitions live in
    :data:`meho_backplane.operations.agent_run.ALLOWED_TRANSITIONS`; the
    service rejects any edge not on that map so an illegal jump (e.g.
    ``succeeded`` -> ``running``) cannot land in the DB.

    Members:

    * :attr:`PENDING` -- the row was created but the loop has not
      started executing yet (initial state on insert).
    * :attr:`RUNNING` -- the loop is executing tool-use turns.
    * :attr:`AWAITING_APPROVAL` -- the loop is paused on a
      policy-gated tool call whose verdict is ``needs-approval``
      (G11.2 resolves the verdict; the runtime parks the run here in
      the meantime). Resumable back to ``running``.
    * :attr:`SUCCEEDED` -- the loop completed and produced ``output``
      (terminal).
    * :attr:`FAILED` -- the loop errored or exhausted its turn budget
      without producing a usable result (terminal).
    * :attr:`CANCELLED` -- an authorized operator cancelled a
      non-terminal run (terminal). The cancellation path is the
      ``running`` / ``pending`` / ``awaiting_approval`` ->
      ``cancelled`` edge.

    Mirrors the closed-enum + DB ``CHECK`` discipline
    :class:`GraphEdgeKind` / :class:`GraphHistoryChangeKind` set: the
    enum and the ``CHECK (status IN (...))`` constraint move in
    lock-step via migration ``0015``; the drift guard
    :func:`tests.test_db_agent_run.test_status_check_matches_enum`
    enforces the equality at unit-test time.
    """

    PENDING = "pending"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentRunTrigger(StrEnum):
    """Closed enum of what initiated an :class:`AgentRun`.

    Initiative #802 (G11.1 Agent runtime), Task #813 (T6). Records the
    provenance of a run so audit / replay (G11.4/C2) can answer "why did
    this agent run". The vocabulary is closed; widening it is a
    coordinated DB + model change (new migration, new member, new
    ``CHECK`` body) so the enum and the constraint never drift.

    Members:

    * :attr:`DIRECT` -- an operator invoked the run synchronously or via
      the async handle surface (G11.1-T4).
    * :attr:`SCHEDULED` -- the scheduler (G11.3) fired the run off a
      cron / one-off trigger.
    * :attr:`EVENT` -- an event trigger (G11.3 transactional outbox)
      fired the run.
    * :attr:`AGENT_INVOKED` -- another agent invoked this run as a child
      (G11.1-T5 agent-invokes-agent composition); the parent run's id is
      carried on :attr:`AgentRun.parent_run_id`.
    """

    DIRECT = "direct"
    SCHEDULED = "scheduled"
    EVENT = "event"
    AGENT_INVOKED = "agent-invoked"


#: Closed enum of :attr:`AgentRun.status` -- the v0.2 six-state
#: lifecycle vocabulary. Derived from :class:`AgentRunStatus` so the enum
#: and the DB-layer ``CHECK`` constraint cannot drift; the drift guard in
#: :mod:`tests.test_db_agent_run` enforces the equality at unit-test time.
_AGENT_RUN_STATUSES: tuple[str, ...] = tuple(s.value for s in AgentRunStatus)

#: Closed enum of :attr:`AgentRun.trigger` -- the four provenance kinds.
#: Derived from :class:`AgentRunTrigger`; same lock-step / drift-guard
#: discipline as :data:`_AGENT_RUN_STATUSES`.
_AGENT_RUN_TRIGGERS: tuple[str, ...] = tuple(t.value for t in AgentRunTrigger)

#: Closed enum of :attr:`AgentRun.in_flight_policy` -- the per-run
#: snapshot of the firing trigger's :class:`ScheduledTriggerInFlightPolicy`
#: copied at run-start so a mid-flight definition edit cannot flip
#: behavior on a run that's already executing (T4 #825). Frozen literal
#: tuple here (not derived from the enum class) because
#: :class:`ScheduledTriggerInFlightPolicy` is defined further down in
#: the module file -- reshuffling the file to import-order matters less
#: than keeping the closed-vocab snapshot self-contained and the
#: file-order grouping (agent-runtime models together, scheduler models
#: together) intact. The drift guard
#: :func:`tests.test_db_agent_run.test_in_flight_policy_check_matches_scheduled_trigger_enum`
#: asserts this tuple matches :class:`ScheduledTriggerInFlightPolicy`
#: at unit-test time so the two cannot silently drift.
_AGENT_RUN_IN_FLIGHT_POLICIES: tuple[str, ...] = (
    "resume",
    "fail_into_audit",
)

#: Per-run default for :attr:`AgentRun.in_flight_policy`. Mirrors
#: :class:`ScheduledTriggerInFlightPolicy.FAIL_INTO_AUDIT` -- the
#: conservative outcome the consumer doc (``agent-runtime-for-ops-spec.md``
#: §P2) explicitly accepts. Operators opt into ``resume`` per agent
#: definition; the scheduler then copies the value into the run row
#: at run-start.
_AGENT_RUN_IN_FLIGHT_POLICY_DEFAULT: str = "fail_into_audit"


class AgentRun(Base):
    """One row per LLM-agent invocation hosted in MEHO's process.

    Initiative #802 (G11.1 Agent runtime), Task #813 (T6). The runtime
    executes an agent's tool-use loop in-process (G11.1-T1); each
    invocation is one durable ``agent_run`` row that ties a session's
    tool calls together, makes the run inspectable + cancellable, and
    seeds the audit/replay lineage. The row's :attr:`id` **is** the
    ``agent_session_id`` lineage key that G11.4/C2 binds into every
    per-tool-call audit row (mirroring :attr:`AuditLog.agent_session_id`,
    migration ``0014``).

    The lifecycle (``status``) is an explicit, enforced state machine --
    illegal transitions are rejected by
    :mod:`meho_backplane.operations.agent_run`, not silently written.
    This model is **storage-only**: no helper / transition logic lives on
    the class (the discipline :class:`AuditLog` / :class:`WebSession`
    follow); the lifecycle service owns every mutation.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. PG production gets
      ``gen_random_uuid()`` via migration ``0015``; :func:`uuid.uuid4`
      is the ORM default for the SQLite dev/test path and out-of-band
      inserts. This id doubles as the ``agent_session_id`` lineage key,
      so it must be globally unique without a central allocator -- UUID
      is the chassis-wide answer (``audit_log.id``, ``web_session.id``).

    * ``agent_definition_id`` -- UUID nullable, **soft-FK**. Points at
      the ``agent_definition`` row (G11.1-T2 / #809) the run executed.
      No FK clause in v0.2: the ``agent_definition`` table lands in a
      sibling task in parallel, so a hard FK here would couple the two
      migrations' ordering; the soft-FK discipline
      (:attr:`AuditLog.target_id`) keeps this migration independently
      reversible. Nullable because an ad-hoc run (no stored definition)
      is a legitimate early-runtime shape.

    * ``tenant_id`` -- UUID NOT NULL with a real ``REFERENCES
      tenant(id)`` FK. ``agent_run`` is a brand-new clean-slate
      substrate (no chassis-era rows), so the FK is enforced at the DB
      layer -- same discipline :class:`GraphNode` / :class:`Document`
      follow. No ``ondelete``: tenant deletion is a major operation that
      must clear the tenant's runs first (default ``NO ACTION`` blocks
      the cascade).

    * ``identity_sub`` / ``identity_act`` -- Text. The RFC 8693
      delegation pair: ``sub`` is the principal the agent acts *for*
      (the human / service operator), ``act`` is the agent principal
      acting on their behalf. ``act`` is nullable because a run invoked
      directly by a human (no delegation) leaves it NULL; ``sub`` is
      NOT NULL because every run has a responsible principal. Mirrors
      :attr:`AuditLog.operator_sub` (the chassis has no ``operator``
      table; the Keycloak ``sub`` is the stable identifier end-to-end).

    * ``trigger`` -- Text NOT NULL with a DB-layer ``CHECK trigger IN
      (...)`` constraint (see :data:`_AGENT_RUN_TRIGGERS`). Closed enum
      (:class:`AgentRunTrigger`).

    * ``model_tier`` -- Text NOT NULL. The *logical* tier the operator
      requested (e.g. ``cheap`` / ``deep``); the multi-provider resolver
      (G11.5) maps it to a concrete provider + model. Free-text, not a
      closed enum: the tier vocabulary is consumer-defined (the harness
      names its own tiers) and MEHO does not enumerate it.

    * ``provider`` / ``model`` -- Text nullable. The *resolved*
      provider (e.g. ``anthropic``) and model id (e.g.
      ``claude-...``) the run actually executed against. Nullable
      because they are unknown until the resolver runs (a ``pending``
      run has not resolved them yet); the runtime populates them at
      ``start`` time.

    * ``status`` -- Text NOT NULL with a DB-layer ``CHECK status IN
      (...)`` constraint (see :data:`_AGENT_RUN_STATUSES`). Closed enum
      (:class:`AgentRunStatus`). Defaults to ``pending`` on insert.

    * ``turns`` -- Integer NOT NULL, default 0. The count of
      **model-request** turns the loop made -- lifted from the framework
      usage accounting (``AgentRunResult.request_count``) and persisted
      at run finalize (#2743). Recorded only on the succeed path, so a
      succeeded run always reports ``turns >= 1``; any non-succeeded run
      reports ``0`` regardless of how many requests it made, because
      ``fail_run`` never writes the column (the #2644 model-init failure,
      which never reaches the model, is one such case). A succeeded run
      therefore never reads ``0``, so it is no longer indistinguishable
      from the model-init outage. The turn *budget*
      (``UsageLimits.request_limit`` in G11.1-T1) is enforced by the
      loop, not this column -- ``turns`` is the observable counter.

    * ``cost`` -- ``Numeric(12, 6)`` nullable. **Stub until G11.5/C3**:
      the column is recorded here so C3 can populate per-identity cost
      attribution without a follow-up migration, but the runtime writes
      NULL in v0.2 (cost computation is explicitly out of scope for this
      Task). ``Numeric`` (not float) because cost is money-shaped --
      exact decimal arithmetic, no binary-float rounding drift. Six
      fractional digits cover sub-cent token pricing.

    * ``output`` -- portable JSON nullable. The run's final result
      (structured output when the agent declared an ``output_type``, or
      a ``{"text": ...}`` projection otherwise). NULL until the run
      reaches a terminal state with a result.

    * ``error`` -- Text nullable. A human-readable failure reason on a
      ``failed`` run (the exception class + message the loop surfaced);
      NULL otherwise. Kept distinct from ``output`` so a failed run's
      diagnostics do not masquerade as a result.

    * ``parent_run_id`` -- UUID nullable, soft-FK to this table's own
      ``id``. Populated when this run was invoked by another agent
      (``trigger='agent-invoked'``, G11.1-T5): the child row points at
      the parent run's id, so the composition tree is walkable. Soft-FK
      (no clause) -- same self-referential discipline
      :attr:`AuditLog.parent_audit_id` follows.

    * ``created_at`` -- ``timestamptz`` NOT NULL. PG-side ``now()``
      server default; ORM ``default=lambda: datetime.now(UTC)`` for
      SQLite.

    * ``started_at`` / ``ended_at`` -- ``timestamptz`` nullable.
      ``started_at`` is set when the run transitions ``pending`` ->
      ``running``; ``ended_at`` when it reaches any terminal state.
      Both NULL until those transitions fire -- the lifecycle service
      stamps them.

    * ``lease_owner`` -- Text nullable. Initiative #804 (G11.3
      Scheduler), Task #825 (T4). The worker process / replica
      identifier that holds the lease on this run while it executes.
      NULL when no worker is executing the run (``pending`` /
      ``awaiting_approval`` after a release / any terminal state). A
      non-NULL value means "this worker is responsible for advancing
      the run". The reaper consults it for diagnostics; the *expiry*
      column drives reclaim.

    * ``lease_expires_at`` -- ``timestamptz`` nullable. The wall-clock
      after which the lease is considered abandoned (the worker died,
      a pod was OOM-killed, the network partitioned). The reaper
      (``meho_backplane.scheduler.reaper``) scans
      ``status='running' AND lease_expires_at < now()`` and applies
      :attr:`in_flight_policy`. The healthy worker bumps this
      forward periodically via the lifecycle service's
      ``heartbeat`` -- as long as heartbeats land, the reaper never
      sees the run. NULL whenever ``lease_owner`` is NULL; the
      lifecycle service keeps both columns in lock-step.

    * ``in_flight_policy`` -- Text NOT NULL with a DB-layer ``CHECK
      in_flight_policy IN (...)`` constraint enforcing the closed
      :class:`ScheduledTriggerInFlightPolicy` vocabulary. Per-run
      snapshot of the trigger's policy copied at run-start (T4 #825),
      so a definition edit mid-flight cannot flip behavior on a run
      that's already executing. Defaults to ``fail_into_audit`` --
      the conservative outcome the consumer doc explicitly accepts.
      ``direct`` and ``agent-invoked`` runs (no scheduler trigger)
      take the default; they cannot resume regardless because nothing
      will re-fire them.

    Indexes
    -------

    * ``agent_run_tenant_created_at_idx`` -- composite b-tree on
      ``(tenant_id, created_at)``. Drives the "list runs for tenant X,
      newest first" inspection surface (G11.1-T4).
    * ``agent_run_status_idx`` -- b-tree on ``status``. Drives the
      "find all running / awaiting-approval runs" query an operator
      needs to inspect / cancel in-flight work.
    * ``agent_run_parent_run_id_idx`` -- b-tree on ``parent_run_id``.
      Drives the composition-tree walk (children of a parent run,
      G11.1-T5).
    * ``agent_run_lease_expires_at_idx`` -- partial b-tree on
      ``lease_expires_at`` (PG ``WHERE status='running'``). Drives
      the reaper's "what leases have expired" query without
      scanning the table. T4 #825.
    * ``agent_run_tenant_work_ref_idx`` -- composite b-tree on
      ``(tenant_id, work_ref)``. Drives the tenant-scoped
      ``--work-ref`` filter on the agent-run list (work_ref I3-T2 #1662).
    """

    __tablename__ = "agent_run"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Soft-FK to agent_definition.id (table lands in parallel #809) --
    # see class docstring for why no FK clause in v0.2.
    agent_definition_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # RFC 8693 delegation pair. ``sub`` = principal acted for (required);
    # ``act`` = agent principal acting (NULL when a human invokes
    # directly with no delegation).
    identity_sub: Mapped[str] = mapped_column(Text, nullable=False)
    identity_act: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    trigger: Mapped[str] = mapped_column(Text, nullable=False)
    model_tier: Mapped[str] = mapped_column(Text, nullable=False)
    provider: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    model: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=AgentRunStatus.PENDING.value,
    )
    turns: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Stub until G11.5/C3 -- recorded NULL in v0.2 (cost compute is out
    # of scope for #813). Numeric (not float) -- cost is money-shaped.
    cost: Mapped[Decimal | None] = mapped_column(
        Numeric(12, 6),
        nullable=True,
        default=None,
    )
    # Token counts of a succeeded run (#5853), summed over its model
    # requests. ``input_tokens`` is the uncached input only; the cached
    # input is in the two cache columns (``0`` when the provider does not
    # report a prompt cache). ``NULL`` on a run that did not succeed and
    # on rows written before migration ``0138``.
    input_tokens: Mapped[int | None] = mapped_column(BigInteger, nullable=True, default=None)
    output_tokens: Mapped[int | None] = mapped_column(BigInteger, nullable=True, default=None)
    cache_read_tokens: Mapped[int | None] = mapped_column(BigInteger, nullable=True, default=None)
    cache_write_tokens: Mapped[int | None] = mapped_column(BigInteger, nullable=True, default=None)
    output: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Self-referential soft-FK -- set on agent-invoked child runs
    # (G11.1-T5). Same discipline as audit_log.parent_audit_id.
    parent_run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    ended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Initiative #804 (G11.3 Scheduler), Task #825 (T4) -- lease /
    # heartbeat / per-run in-flight-policy snapshot. ``lease_owner`` +
    # ``lease_expires_at`` are kept in lock-step by the lifecycle
    # service (both set together at claim, both cleared together at
    # release). ``in_flight_policy`` is the per-run snapshot of the
    # firing trigger's policy; defaults to ``fail_into_audit`` (the
    # conservative outcome the consumer doc accepts).
    lease_owner: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    in_flight_policy: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=_AGENT_RUN_IN_FLIGHT_POLICY_DEFAULT,
    )
    # External change-ticket reference (work_ref I3-T2 #1662). The opaque
    # cross-system reference (a GitHub issue ``"gh:evoila/meho#11"``, a
    # Jira key, a CR id) of the change record this run works under. Set at
    # create time from the request-time ``work_ref_var`` binding (same
    # ContextVar mechanism as run_id / audit_log.work_ref); set-at-create-
    # only -- never re-mutated. Distinct from ``id`` / the
    # ``agent_session_id`` lineage key: ``id`` is the run's own identity,
    # ``work_ref`` is an external reference set from outside the run. NULL
    # when no work_ref is bound (pre-#1662 rows, direct runs without a
    # ticket). No FK -- opaque cross-system string. Added by migration
    # ``0041``.
    work_ref: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "agent_run_tenant_created_at_idx",
            "tenant_id",
            "created_at",
            postgresql_using="btree",
        ),
        # work_ref I3-T2 #1662 -- composite (tenant_id, work_ref) drives
        # the tenant-scoped ``--work-ref`` filter the
        # agent-run list surfaces. Mirrors runbook_runs_tenant_work_ref_idx.
        Index(
            "agent_run_tenant_work_ref_idx",
            "tenant_id",
            "work_ref",
            postgresql_using="btree",
        ),
        Index(
            "agent_run_status_idx",
            "status",
            postgresql_using="btree",
        ),
        Index(
            "agent_run_parent_run_id_idx",
            "parent_run_id",
            postgresql_using="btree",
        ),
        # T4 #825 -- the reaper's claim query is
        # ``WHERE status='running' AND lease_expires_at < now()``.
        # The full index drives the lookup on SQLite (which ignores
        # the postgresql_where); the partial index on PG keeps the
        # index narrow (terminal-state and ``pending`` rows are
        # excluded since they have ``lease_expires_at IS NULL`` and
        # the partial predicate filters them anyway).
        Index(
            "agent_run_lease_expires_at_idx",
            "lease_expires_at",
            postgresql_using="btree",
            postgresql_where=sa.text("status = 'running'"),
        ),
        sa.CheckConstraint(
            _ck_in("status", _AGENT_RUN_STATUSES),
            name="ck_agent_run_status",
        ),
        sa.CheckConstraint(
            _ck_in("trigger", _AGENT_RUN_TRIGGERS),
            name="ck_agent_run_trigger",
        ),
        sa.CheckConstraint(
            _ck_in("in_flight_policy", _AGENT_RUN_IN_FLIGHT_POLICIES),
            name="ck_agent_run_in_flight_policy",
        ),
    )


class OperationRunStatus(StrEnum):
    """Closed lifecycle status of an :class:`OperationRun`.

    Async governed dispatch (#3079). A ``POST /api/v1/operations/call``
    (or ``/approvals/{id}/approve``) submitted in async mode creates one
    durable ``operation_run`` row whose ``status`` walks an explicit,
    enforced state machine. The legal transitions live in
    :data:`meho_backplane.operations.operation_run.ALLOWED_TRANSITIONS`;
    the service rejects any edge not on that map so an illegal jump cannot
    land in the DB.

    Members:

    * :attr:`PENDING` -- the row was created but the background task has
      not started executing the dispatch yet (initial state on insert).
    * :attr:`RUNNING` -- the background task is executing the governed
      dispatch (target resolve + policy + connector call + audit).
    * :attr:`SUCCEEDED` -- the dispatch **completed** and its full
      :class:`~meho_backplane.connectors.schemas.OperationResult` envelope
      is persisted on ``result`` (terminal). Note this is the *run*
      completing, not the op succeeding: a dispatch that returned
      ``status='error'`` / ``'denied'`` / ``'needs-approval'`` is a
      ``succeeded`` **run** whose persisted envelope carries that
      dispatch status. The dropped-response class the feature eliminates
      is exactly this: the envelope is durable regardless of the caller's
      connection.
    * :attr:`FAILED` -- the background task itself did not complete: the
      worker died mid-flight (lease lapsed, reaped by the operation-run
      reaper) or the dispatch raised unexpectedly (terminal). Distinct
      from a persisted error envelope on a ``succeeded`` run.
    * :attr:`CANCELLED` -- an authorized operator cancelled a non-terminal
      run (terminal).
    * :attr:`UNCERTAIN` -- the worker of a run that changes something died
      mid-flight (reaped), so MEHO does not know if the change happened
      (terminal, #5025). A dead run of a read operation is ``failed``.

    There is deliberately no ``awaiting_approval`` state (unlike
    :class:`AgentRunStatus`): a governed dispatch runs to a terminal
    envelope in one shot. A ``needs-approval`` dispatch parks its own
    :class:`ApprovalRequest` and is recorded as a ``succeeded`` run whose
    envelope names the parked request.
    """

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    UNCERTAIN = "uncertain"


class OperationRunOrigin(StrEnum):
    """Closed enum of what created an :class:`OperationRun` (#3079).

    Records the provenance of an async governed-dispatch run so the poll /
    list surfaces and audit can answer "why does this run exist".

    Members:

    * :attr:`DIRECT` -- an operator submitted ``POST
      /api/v1/operations/call`` with ``async=true``.
    * :attr:`APPROVAL_RESUME` -- an operator approved a parked
      ``needs-approval`` request in async mode; the resumed governed
      dispatch runs on the background substrate. The parked request id is
      carried on :attr:`OperationRun.approval_request_id`.
    """

    DIRECT = "direct"
    APPROVAL_RESUME = "approval_resume"


#: Closed enum of :attr:`OperationRun.status` -- kept in lock-step with
#: :class:`OperationRunStatus`. The drift guard in
#: :mod:`tests.test_operation_run_lifecycle` asserts the model enum and the
#: live ``CHECK`` constraint agree.
_OPERATION_RUN_STATUSES: tuple[str, ...] = tuple(s.value for s in OperationRunStatus)

#: Closed enum of :attr:`OperationRun.origin` -- lock-step with
#: :class:`OperationRunOrigin`.
_OPERATION_RUN_ORIGINS: tuple[str, ...] = tuple(o.value for o in OperationRunOrigin)


class OperationRun(Base):
    """One row per async governed operation dispatch (#3079).

    Async governed dispatch: a ``POST /api/v1/operations/call`` (or an
    approval resume) submitted in async mode returns a durable handle (HTTP
    202) instead of holding the connection for the operation's full
    duration; execution proceeds on a background task tracked by this row,
    and the caller polls / cancels via the handle. The motivating incident
    (an 83s vendor call whose 200 was lost in transit) is closed because
    the full :class:`~meho_backplane.connectors.schemas.OperationResult`
    envelope is persisted on ``result`` and retrievable via the handle
    after the submitting connection is gone.

    This reuses the *shape* of :class:`AgentRun` (durable row + lease /
    heartbeat + reaper) without its LLM-loop semantics. Two differences
    are load-bearing:

    * **No ``resume`` in-flight policy.** A governed op can wrap a
      non-idempotent vendor write; auto-re-dispatching a half-executed
      write on pod death would double-execute it. The
      operation-run reaper therefore always drives an orphaned run to
      ``failed`` (audited terminal state) -- never re-runs it. This is the
      safe half of the #3079 acceptance criterion ("survives pod restart
      via lease/reaper **or** terminates into an audited terminal state --
      never silently lost").
    * **Raw params are not persisted.** Only a ``params_hash`` is stored
      (the same privacy posture ``audit_log`` takes): a persisted params
      blob would be a new secret surface, and because the run never
      resumes there is nothing that needs them re-hydrated. The running
      task holds them in memory for the single dispatch.

    Schema highlights (full column rationale in migration ``0080``):

    * ``id`` -- UUID primary key; **the handle** the 202 hands back and
      the poll / cancel routes resolve.
    * ``tenant_id`` -- real FK to ``tenant.id`` (clean-slate substrate).
    * ``identity_sub`` / ``identity_act`` -- the RFC 8693 delegation pair
      captured from the submitting operator.
    * ``origin`` -- :class:`OperationRunOrigin` (``direct`` /
      ``approval_resume``), closed ``CHECK``.
    * ``connector_id`` / ``op_id`` -- the dispatch coordinates, echoed on
      the poll surface so an operator sees what a run executed.
    * ``target_name`` -- the submitted target name (NULL for target-less
      ops); the *name*, not the resolved id, mirroring the ``/call`` body.
    * ``params_hash`` -- the keyed audit hash of the submitted params
      (:func:`~meho_backplane.operations._validate.compute_audit_params_hash`,
      computed like the dispatch audit row's ``params_hash``); NULL for
      a param-less op.
    * ``approval_request_id`` -- soft-FK to ``approval_request.id`` for an
      ``approval_resume`` run; NULL for a ``direct`` run.
    * ``status`` -- :class:`OperationRunStatus`, closed ``CHECK``,
      DEFAULT ``pending``.
    * ``result`` -- portable JSON: the persisted ``OperationResult``
      envelope (``model_dump(mode="json")``) once the run reaches
      ``succeeded``; NULL otherwise.
    * ``error`` -- Text: the run-crash / reaper reason on a ``failed``
      run; NULL otherwise. Kept distinct from ``result`` so a crashed run
      never masquerades as an op result.
    * ``lease_owner`` / ``lease_expires_at`` -- the reaper lease, kept in
      lock-step by the lifecycle service.
    * ``created_at`` / ``started_at`` / ``ended_at`` -- lifecycle
      timestamps.
    * ``mcp_profile`` -- the MCP tool profile of the session that started
      the run, when that profile has a connector list (#6099, migration
      ``0174``); NULL otherwise. Only a session of the same profile reads
      the run over MCP.
    """

    __tablename__ = "operation_run"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    identity_sub: Mapped[str] = mapped_column(Text, nullable=False)
    identity_act: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    origin: Mapped[str] = mapped_column(Text, nullable=False)
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    target_name: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    params_hash: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Soft-FK to approval_request.id -- set on an approval_resume run.
    approval_request_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    mcp_profile: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=OperationRunStatus.PENDING.value,
    )
    result: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    lease_owner: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    ended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "operation_run_tenant_created_at_idx",
            "tenant_id",
            "created_at",
            postgresql_using="btree",
        ),
        Index(
            "operation_run_status_idx",
            "status",
            postgresql_using="btree",
        ),
        Index(
            "operation_run_approval_request_id_idx",
            "approval_request_id",
            postgresql_using="btree",
        ),
        # The reaper's claim query is
        # ``WHERE status='running' AND lease_expires_at < now()``. The full
        # index drives it on SQLite; the partial index on PG keeps it
        # narrow (only ``running`` rows carry a lease).
        Index(
            "operation_run_lease_expires_at_idx",
            "lease_expires_at",
            postgresql_using="btree",
            postgresql_where=sa.text("status = 'running'"),
        ),
        sa.CheckConstraint(
            _ck_in("status", _OPERATION_RUN_STATUSES),
            name="ck_operation_run_status",
        ),
        sa.CheckConstraint(
            _ck_in("origin", _OPERATION_RUN_ORIGINS),
            name="ck_operation_run_origin",
        ),
    )
