# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""Scheduled triggers and runbooks (templates, runs, and step state)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

import sqlalchemy as sa
from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_JSON, Base, _ck_in

__all__ = [
    "RunbookRun",
    "RunbookRunStepState",
    "RunbookTemplate",
    "ScheduledTrigger",
    "ScheduledTriggerInFlightPolicy",
    "ScheduledTriggerKind",
    "ScheduledTriggerStatus",
]


class ScheduledTriggerKind(StrEnum):
    """Closed enum of trigger shapes the G11.3 scheduler dispatches.

    Initiative #804 (G11.3 Scheduler), Task #822 (T1). One
    :class:`ScheduledTrigger` row carries exactly one of three shapes,
    selected by this discriminator; the discriminated-union invariant is
    enforced by the DB-side ``ck_scheduled_trigger_kind_fields`` ``CHECK``
    that pairs each kind with its mandatory column.

    Members:

    * :attr:`CRON` -- recurring trigger driven by a 5-field cron
      expression (``cron_expr`` column). The dispatcher (T2 #823) reads
      the expression via ``croniter`` and materialises ``next_fire_at``.
    * :attr:`ONE_OFF` -- single-shot trigger at a wall-clock time
      (``fire_at`` column). The dispatcher fires it once then marks
      ``status = 'cancelled'`` (or the row stays inactive via
      ``next_fire_at IS NULL``).
    * :attr:`EVENT` -- event-subscription trigger keyed on a JSONB
      filter (``event_filter`` column). The transactional outbox (T3
      #824) matches rows against the filter and dispatches.

    Closed enum -- the vocabulary is fixed at v0.2; widening it is a
    coordinated DB + model change so the enum and the
    :data:`_SCHEDULED_TRIGGER_KINDS` literal (and migration ``0020``'s
    frozen tuple) cannot drift. The lock-step discipline mirrors
    :class:`AgentRunStatus` / :class:`AgentRunTrigger`; the drift guard
    in :mod:`tests.test_db_scheduled_trigger` enforces equality at
    unit-test time.
    """

    CRON = "cron"
    ONE_OFF = "one_off"
    EVENT = "event"


class ScheduledTriggerStatus(StrEnum):
    """Closed lifecycle status of a :class:`ScheduledTrigger`.

    Initiative #804 (G11.3 Scheduler), Task #822 (T1). The admin
    surface (T5 #826) walks triggers through this state machine; the
    dispatcher (T2/T3) only fires rows with :attr:`ACTIVE`.

    Members:

    * :attr:`ACTIVE` -- the trigger is eligible for dispatch.
    * :attr:`PAUSED` -- the trigger is temporarily disabled by an
      operator. ``next_fire_at`` is preserved so resuming reactivates
      without recomputing.
    * :attr:`CANCELLED` -- terminal. The trigger row is retained for
      audit purposes but never fires again.
    * :attr:`FIRED` -- terminal one-off state. Migration ``0025`` (T2
      #823) widened the enum so a one-off trigger transitions
      ``ACTIVE -> FIRED`` after its single dispatch instead of going
      to ``CANCELLED`` (which carries operator-intent semantics).
      :class:`ScheduledTrigger` rows in this state are retained for
      audit (last-fired-at + identity_sub) but never re-dispatched.
    """

    ACTIVE = "active"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    FIRED = "fired"


class ScheduledTriggerInFlightPolicy(StrEnum):
    """Closed policy of what happens to a fired run that gets killed mid-flight.

    Initiative #804 (G11.3 Scheduler), Task #822 (T1) for the column;
    T4 #825 owns the resume/fail mechanics. The closed enum keeps the
    storage shape and the dispatch behaviour aligned across the
    Initiative.

    Members:

    * :attr:`RESUME` -- the dispatcher / lease-reaper (T4) attempts to
      resume a killed run from its last recorded state. At-least-once
      semantics; the underlying agent run should be idempotent-friendly.
    * :attr:`FAIL_INTO_AUDIT` -- the killed run is marked ``failed`` with
      a clean audit row explaining the interruption; the next trigger
      tick fires a fresh run. The consumer doc (``agent-runtime-for-ops-
      spec.md`` §P2) explicitly accepts this outcome as the default
      policy -- which is why Option A (extend roll-our-own) is viable at
      all without DBOS-style automatic resume.

    Default at the migration / ORM layer is :attr:`FAIL_INTO_AUDIT` --
    the conservative policy that requires no extra infrastructure (just
    audit) and matches the consumer's accepted-outcome statement.
    Operators opt into :attr:`RESUME` per definition.
    """

    RESUME = "resume"
    FAIL_INTO_AUDIT = "fail_into_audit"


#: Closed enum of :attr:`ScheduledTrigger.kind` -- derived from
#: :class:`ScheduledTriggerKind` so the enum and the DB-layer ``CHECK``
#: constraint cannot drift. The drift guard in
#: :mod:`tests.test_db_scheduled_trigger` enforces equality at
#: unit-test time. Migration ``0020`` records its own frozen literal
#: tuple of the same shape (an independent snapshot).
_SCHEDULED_TRIGGER_KINDS: tuple[str, ...] = tuple(k.value for k in ScheduledTriggerKind)

#: Closed enum of :attr:`ScheduledTrigger.status` -- derived from
#: :class:`ScheduledTriggerStatus`; same lock-step discipline as
#: :data:`_SCHEDULED_TRIGGER_KINDS`.
_SCHEDULED_TRIGGER_STATUSES: tuple[str, ...] = tuple(s.value for s in ScheduledTriggerStatus)

#: Closed enum of :attr:`ScheduledTrigger.in_flight_policy` -- derived
#: from :class:`ScheduledTriggerInFlightPolicy`; same lock-step
#: discipline as :data:`_SCHEDULED_TRIGGER_KINDS`.
_SCHEDULED_TRIGGER_IN_FLIGHT_POLICIES: tuple[str, ...] = tuple(
    p.value for p in ScheduledTriggerInFlightPolicy
)


class ScheduledTrigger(Base):
    """One row per durable trigger that fires a G11.1 agent run.

    Initiative #804 (G11.3 Scheduler), Task #822 (T1). T1 settles the
    durability-substrate fork the Initiative left open: **Option A --
    extend the existing roll-our-own pattern** (asyncio +
    ``pg_try_advisory_lock``; see :mod:`meho_backplane.topology.scheduler`
    and :mod:`meho_backplane.memory.expiry` for the precedent). DBOS
    Transact was the alternative; the decision rationale is recorded in
    the PR body for #822. T2 / T3 / T4 / T5 build on the storage shape
    landed here.

    Single-table discriminated union
    --------------------------------

    A single ``scheduled_trigger`` table stores all three trigger shapes
    because the dispatcher (T2/T3) scans the table with one "claim the
    next due row" query -- splitting into three tables would force three
    scanners with three advisory locks. The shape is the
    discriminated-union pattern: the :attr:`kind` column picks which of
    :attr:`cron_expr` / :attr:`fire_at` / :attr:`event_filter` carries
    the semantics. A DB-side ``CHECK`` constraint
    (``ck_scheduled_trigger_kind_fields``) enforces the invariant -- the
    right column populated, the others NULL -- so a malformed row
    cannot land at the substrate boundary.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. Same portable :class:`Uuid` shape the
      rest of the chassis uses; PG production gets ``gen_random_uuid()``
      via migration ``0020``, the ORM falls back to
      ``default=uuid.uuid4`` for the SQLite dev/test path.

    * ``tenant_id`` -- UUID NOT NULL with a real ``REFERENCES tenant(id)``
      FK. Clean-slate substrate -- no chassis-era rows -- so the FK is
      enforced at the DB layer (same discipline :class:`AgentRun` /
      :class:`AgentDefinition` follow). An orphan trigger for a typo'd /
      replayed tenant id surfaces as :class:`IntegrityError` at insert.

    * ``agent_definition_id`` -- UUID NOT NULL with a real
      ``REFERENCES agent_definition(id) ON DELETE CASCADE`` FK. The
      parent table already exists at HEAD (``0016`` shipped ahead of this
      work), so the FK is tightened here -- the sibling
      :class:`AgentRun` (``0017``) had to use a soft-FK only because its
      migration landed in parallel with ``0016``. A trigger cannot point
      at a definition that no longer exists: deleting the definition
      cascade-deletes its triggers (``ondelete='CASCADE'`` added by
      migration ``0035`` / #1480), so a once-scheduled definition stays
      deletable instead of being pinned by an audit-retained cancelled
      trigger.

    * ``kind`` -- Text NOT NULL with a DB-layer ``CHECK kind IN (...)``
      constraint enforcing the closed
      :class:`ScheduledTriggerKind` vocabulary.

    * ``cron_expr`` -- Text nullable. Populated only when
      ``kind = 'cron'``; the dispatcher (T2 #823) parses it via the
      ``croniter`` library (not added in this Task; T2's dependency).
      The 5-field cron grammar is fixed; storing the literal preserves
      operator intent on read-back.

    * ``fire_at`` -- ``timestamptz`` nullable. Populated only when
      ``kind = 'one_off'``; the dispatcher fires the trigger once at or
      after this wall-clock time, then either cancels the row or marks
      it idle via ``next_fire_at = NULL``.

    * ``event_filter`` -- portable JSON -> JSONB nullable. Populated
      only when ``kind = 'event'``; T3 #824 matches transactional-outbox
      rows against this filter to drive the dispatch. Shape is
      consumer-defined (a typed schema lives at the API layer; the
      column is the forward-compat substrate).

    * ``status`` -- Text NOT NULL with a DB-layer ``CHECK status IN (...)``
      constraint enforcing the closed :class:`ScheduledTriggerStatus`
      vocabulary. Defaults to ``active`` on insert. The dispatcher only
      fires ``active`` rows.

    * ``in_flight_policy`` -- Text NOT NULL with a DB-layer ``CHECK
      in_flight_policy IN (...)`` constraint enforcing the closed
      :class:`ScheduledTriggerInFlightPolicy` vocabulary. Defaults to
      ``fail_into_audit``. T4 #825 owns the dispatch-time policy
      mechanics; this Task only stores the column.

    * ``next_fire_at`` -- ``timestamptz`` nullable. Materialised
      next-fire timestamp the dispatcher claims on (T2/T3). NULL on a
      freshly-created trigger before T2's "compute next" pass runs.
      Indexed (with ``status``) to drive the dispatch claim query.

    * ``last_fired_at`` -- ``timestamptz`` nullable. Set by the
      dispatcher after a successful fire; observable via the admin
      surface (T5).

    * ``created_by_sub`` -- Text NOT NULL. JWT ``sub`` of the
      tenant-admin who created the trigger. The chassis has no
      ``operator`` table; the Keycloak ``sub`` is the stable identifier
      (the precedent :attr:`AgentDefinition.created_by_sub` and
      :attr:`BroadcastOverride.created_by_sub` set).

    * ``created_at`` / ``updated_at`` -- ``timestamptz`` NOT NULL.
      PG-side ``now()`` server defaults via the migration; the ORM also
      declares ``default=lambda: datetime.now(UTC)`` plus
      ``onupdate=lambda: datetime.now(UTC)`` on ``updated_at`` so
      ORM-side edits bump the timestamp.

    Indexes
    -------

    * ``scheduled_trigger_next_fire_at_idx`` -- b-tree on
      ``(status, next_fire_at)`` (partial on PG with
      ``WHERE status = 'active'``). Drives the dispatcher's "what fires
      next" claim query.
    * ``scheduled_trigger_tenant_idx`` -- b-tree on
      ``(tenant_id, kind)``. Drives the admin surface's tenant-scoped
      list (T5 #826) without sequential-scanning the table.

    The model is storage-only -- no helper / transition logic lives on
    the class (the discipline :class:`AgentRun` / :class:`AuditLog` /
    :class:`WebSession` follow). The dispatcher (T2/T3), policy (T4),
    and admin (T5) services own every mutation.
    """

    __tablename__ = "scheduled_trigger"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real REFERENCES tenant(id) FK -- see class docstring.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # Real REFERENCES agent_definition(id) FK -- the parent table exists
    # at HEAD (0016) so this Task tightens the FK 0017 had to leave soft.
    # ``ondelete='CASCADE'`` (migration 0035, #1480): deleting a
    # definition removes its dependent trigger rows -- including a
    # cancelled one cancel() retains for audit -- so a once-scheduled
    # definition is still deletable. The cascade must be the DB-level FK
    # clause, not an ORM ``cascade=`` relationship: the delete path issues
    # a bulk Core ``DELETE`` that bypasses unit-of-work cascades.
    agent_definition_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("agent_definition.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    # Discriminated by ``kind`` -- exactly one populated; the DB-side
    # ``ck_scheduled_trigger_kind_fields`` CHECK enforces the invariant.
    cron_expr: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Per-trigger IANA timezone name. Cron expressions evaluate in this
    # zone via ``zoneinfo.ZoneInfo`` so an operator scheduling
    # ``0 9 * * *`` in ``Europe/Sarajevo`` fires at 09:00 local rather
    # than 09:00 UTC. Migration ``0025`` adds this column with a server
    # default of ``'UTC'`` for the rows shipped by 0020; the ORM-side
    # default keeps fresh inserts on the same backstop.
    timezone: Mapped[str] = mapped_column(Text, nullable=False, default="UTC")
    fire_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # ``none_as_null=True`` is load-bearing: the discriminated-union CHECK
    # ``ck_scheduled_trigger_kind_fields`` predicates on
    # ``event_filter IS NULL`` for the non-event kinds. Without
    # ``none_as_null``, SQLAlchemy's :class:`JSON` type serialises a
    # Python ``None`` as the JSON literal string ``'null'`` (the value
    # stored is non-NULL at the SQL layer), so the CHECK fires when a
    # cron / one_off row leaves ``event_filter`` defaulted. The flag flips
    # the bind-side behaviour to insert SQL ``NULL`` for ``None``, which
    # is what the CHECK expects. The same shape applies on PG's JSONB
    # variant -- the kwarg is forwarded to the underlying type.
    event_filter: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
        default=None,
    )
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=ScheduledTriggerStatus.ACTIVE.value,
    )
    in_flight_policy: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=ScheduledTriggerInFlightPolicy.FAIL_INTO_AUDIT.value,
    )
    next_fire_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    last_fired_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Skip-state projection (#2327). The tick loop's precondition gate
    # (:func:`~meho_backplane.scheduler.loop._prepare_invocation`) skips a
    # due trigger without advancing its state when the definition is
    # missing/disabled or credentials are unresolved. Before #2327 that
    # skip was invisible on the row -- an operator's ``scheduler list``
    # showed a healthy-looking ``active`` trigger while it silently
    # skipped every 30 s tick for weeks. These three columns project the
    # cumulative skip state onto the row so the read surfaces
    # (``scheduler.list`` / ``scheduler.show`` / the operator console)
    # agree with the pod-log WARNs. Migration ``0057`` adds them.
    #
    # * ``last_skip_reason`` -- the stable machine tag of the most recent
    #   skip cause (``definition_missing`` / ``definition_disabled`` /
    #   ``credentials_unresolved``; a park path also stamps
    #   ``invalid_cron_expr`` / ``unknown_kind``). NULL until the first
    #   skip; cleared back to NULL on the next successful fire.
    last_skip_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # * ``last_skipped_at`` -- UTC time of the most recent skip. NULL
    #   until the first skip; cleared on the next successful fire.
    last_skipped_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # * ``skip_count`` -- consecutive skips since the last successful
    #   fire (reset to 0 on the next fire). The loop parks the trigger
    #   (``status='paused'``) once this reaches
    #   :data:`~meho_backplane.scheduler.loop._PARK_AFTER_CONSECUTIVE_SKIPS`
    #   so a permanently-unresolvable trigger stops silently re-tripping
    #   every tick and the state machine itself communicates "broken,
    #   stopped trying". NOT NULL, default 0; migration 0057 backfills
    #   pre-#2327 rows with the server-side ``0`` default.
    skip_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    # JSON payload forwarded as the agent run's initial input by the
    # dispatcher (T2 #823). Nullable: a trigger that just kicks off an
    # agent definition with no extra parameters leaves this NULL.
    # ``none_as_null=True`` keeps SQL NULL distinct from the JSON
    # literal ``'null'`` -- the same discipline ``event_filter`` uses.
    inputs: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
        default=None,
    )
    # Identity ``sub`` the dispatcher impersonates when starting the
    # agent run. Distinct from :attr:`created_by_sub` because the
    # operator who created the trigger is not necessarily the identity
    # the scheduler should fire under at runtime (e.g. a service
    # principal). Migration ``0025`` adds this column with a server
    # default of ``'__scheduler__'`` (a sentinel) so the rows shipped
    # by 0020 remain valid; production triggers should set this
    # explicitly at create time.
    identity_sub: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="__scheduler__",
    )
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # External change-ticket reference (work_ref I3-T3 #1663). The opaque
    # cross-system reference (a GitHub issue ``"gh:evoila/meho#13"``, a
    # Jira key, a CR id) of the change record this trigger -- and every
    # run it dispatches -- works under. Set at create time; the scheduler
    # binds the shared ``work_ref_var`` ContextVar from this column around
    # each dispatched run so the dispatched ``agent_run.work_ref`` and the
    # run's audit rows inherit the trigger's ref end-to-end
    # (:data:`meho_backplane.operations._audit.work_ref_var`). Triggers
    # have no UPDATE path, so this is set-at-create-only. NULL when no
    # work_ref is bound (pre-#1663 rows). No FK -- opaque cross-system
    # string. Added by migration ``0043``.
    work_ref: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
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
            "scheduled_trigger_next_fire_at_idx",
            "status",
            "next_fire_at",
            postgresql_using="btree",
            postgresql_where=sa.text("status = 'active'"),
        ),
        Index(
            "scheduled_trigger_tenant_idx",
            "tenant_id",
            "kind",
            postgresql_using="btree",
        ),
        # work_ref I3-T3 #1663 -- composite (tenant_id, work_ref) drives
        # the tenant-scoped ``--work-ref`` filter the
        # scheduled-trigger list surfaces. Mirrors
        # agent_run_tenant_work_ref_idx / runbook_runs_tenant_work_ref_idx.
        Index(
            "scheduled_trigger_tenant_work_ref_idx",
            "tenant_id",
            "work_ref",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_in("kind", _SCHEDULED_TRIGGER_KINDS),
            name="ck_scheduled_trigger_kind",
        ),
        sa.CheckConstraint(
            _ck_in("status", _SCHEDULED_TRIGGER_STATUSES),
            name="ck_scheduled_trigger_status",
        ),
        sa.CheckConstraint(
            _ck_in("in_flight_policy", _SCHEDULED_TRIGGER_IN_FLIGHT_POLICIES),
            name="ck_scheduled_trigger_in_flight_policy",
        ),
        # Discriminated-union invariant: exactly one of the three
        # discriminator columns carries the semantics, the other two are
        # NULL. The ``(kind = '...' AND col IS NOT NULL AND other IS
        # NULL)`` form is portable across PG and SQLite -- no
        # dialect-specific syntax. The migration's recorded body
        # (_KIND_FIELDS_CHECK in 0020) is the frozen snapshot of the
        # same predicate; the drift guard in
        # :mod:`tests.test_db_scheduled_trigger` asserts equality.
        sa.CheckConstraint(
            (
                "("
                "(kind = 'cron' AND cron_expr IS NOT NULL "
                "AND fire_at IS NULL AND event_filter IS NULL) OR "
                "(kind = 'one_off' AND fire_at IS NOT NULL "
                "AND cron_expr IS NULL AND event_filter IS NULL) OR "
                "(kind = 'event' AND event_filter IS NOT NULL "
                "AND cron_expr IS NULL AND fire_at IS NULL)"
                ")"
            ),
            name="ck_scheduled_trigger_kind_fields",
        ),
    )


# ---------------------------------------------------------------------------
# Runbook schema (G12.1-T1 / #1292)
# ---------------------------------------------------------------------------


class RunbookTemplate(Base):
    """A versioned runbook recipe (immutable on publish).

    One row per ``(tenant_id, slug, version)`` triple. The ``slug`` is
    the operator-facing stable identifier for the procedure (e.g.
    ``drain-k8s-node``); ``version`` is a monotonically increasing
    integer per ``(tenant_id, slug)`` — first draft starts at 1, each
    edit that bumps the draft creates a new version row. The G12.2
    write layer rejects edits to published templates (a new version must
    be created).

    Schema decisions
    ----------------

    * ``id`` — UUID primary key; ``default=uuid.uuid4`` for the SQLite
      dev/test path (no ``gen_random_uuid()`` server default in v0.2).
    * ``tenant_id`` — UUID NOT NULL. Soft-FK per existing discipline
      (no DB-level FK to ``tenant.id`` in v0.2 — same as every other
      per-tenant table that predates the FK-tightening pass).
    * ``slug`` — Text NOT NULL. Validated against
      :data:`meho_backplane.kb.schemas.SLUG_PATTERN` at the schema
      layer (G12.2); the DB only stores the pre-validated string.
    * ``version`` — Integer NOT NULL. Uniqueness enforced by
      ``runbook_templates_tenant_slug_version_idx`` (unique b-tree on
      ``(tenant_id, slug, version)``).
    * ``steps`` — ``_PORTABLE_JSON`` NOT NULL. Ordered list of step
      descriptors; shape validation (discriminated
      ``type: operation_call`` / ``type: manual`` unions) lives in the
      Pydantic layer (G12.2).
    * ``status`` — Text NOT NULL DEFAULT ``'draft'``. Drives the
      lifecycle machine ``draft → published → deprecated``.
      ``CheckConstraint`` enforces the closed vocabulary.
    * ``created_by`` / ``edited_by`` — operator sub (JWT ``sub`` claim).
      ``edited_by`` mirrors ``created_by`` on first creation; updated by
      the G12.2 edit surface on each subsequent write.
    * ``created_at`` / ``edited_at`` — ``timestamptz`` NOT NULL.
      ``default=lambda: datetime.now(UTC)`` so SQLite dev/test paths
      populate the column without relying on a dialect server default.

    Indexes
    -------

    * ``runbook_templates_tenant_slug_version_idx`` — unique b-tree on
      ``(tenant_id, slug, version)``.  Templates are always
      tenant-scoped so a single full unique index suffices (no partial-
      index split like ``operation_group_global_idx`` /
      ``operation_group_tenant_idx``).
    * ``runbook_templates_tenant_status_idx`` — b-tree on
      ``(tenant_id, status)`` for the ``runbook_list_templates`` query
      path (G12.2).
    """

    __tablename__ = "runbook_templates"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Soft-FK — no DB-level FK to tenant.id in v0.2 (same discipline
    # as every other per-tenant table in this module).
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    slug: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    steps: Mapped[list[dict[str, object]]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=list,
    )
    target_kind: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="draft")
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    edited_by: Mapped[str] = mapped_column(Text, nullable=False)
    edited_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "runbook_templates_tenant_slug_version_idx",
            "tenant_id",
            "slug",
            "version",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "runbook_templates_tenant_status_idx",
            "tenant_id",
            "status",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'published', 'deprecated')",
            name="ck_runbook_templates_status",
        ),
    )


class RunbookRun(Base):
    """An execution of a :class:`RunbookTemplate` — one row per invocation.

    The state machine drives ``in_progress → completed | abandoned``.
    ``template_slug`` and ``template_version`` are pinned at run start so
    later template edits cannot alter an in-flight run's step list. The
    ``params`` column carries the ``${run.params.X}`` substitution context
    (G12.3); it defaults to an empty dict so a params-less run is
    insertable without ambiguity.

    Schema decisions
    ----------------

    * ``run_id`` — UUID primary key; ``default=uuid.uuid4`` for dev/test.
    * ``tenant_id`` — UUID NOT NULL. Soft-FK (no DB-level FK in v0.2).
    * ``template_slug`` / ``template_version`` — pinned at start. Composite
      soft-reference to ``(tenant_id, slug, version)`` in
      ``runbook_templates`` — no DB-level multi-column FK in v0.2 by the
      existing discipline.
    * ``params`` — ``_PORTABLE_JSON`` NOT NULL. ``default=dict`` for the
      SQLite path; PG gets ``'{}'`` as the server default in the migration
      (same pattern as ``event_outbox.payload`` in migration ``0027``).
    * ``state`` — Text NOT NULL DEFAULT ``'in_progress'``.
      ``CheckConstraint`` enforces the closed vocabulary.
    * ``completed_at`` / ``abandoned_at`` — NULL until the respective
      terminal transition.

    Indexes
    -------

    * ``runbook_runs_tenant_assigned_state_idx`` — b-tree on
      ``(tenant_id, assigned_to, state)`` — drives the G12.4 priming
      query ("in-progress runs assigned to this operator") and
      ``runbook_list_runs`` (G12.3).
    * ``runbook_runs_tenant_template_idx`` — b-tree on
      ``(tenant_id, template_slug, template_version)`` — drives the
      G12.3 post-completion read-allowance lookup ("did this operator
      run this template?").
    """

    __tablename__ = "runbook_runs"

    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Soft-FK (same discipline as tenant_id on other tables).
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    # Pinned at start; composite soft-reference to runbook_templates.
    template_slug: Mapped[str] = mapped_column(Text, nullable=False)
    template_version: Mapped[int] = mapped_column(Integer, nullable=False)
    assigned_to: Mapped[str] = mapped_column(Text, nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False)
    params: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    state: Mapped[str] = mapped_column(Text, nullable=False, default="in_progress")
    # External change-ticket reference (work_ref I3-T1 #1661). The opaque
    # cross-system reference (a GitHub issue, a Jira key, a CR id, e.g.
    # ``"gh:evoila/meho#9"``) of the change record this run executes
    # under. Pinned on the run row at start so every per-step
    # ``operation_call`` audit row can inherit it: the engine binds the
    # shared ``work_ref_var`` ContextVar from this column around each
    # step's dispatch (alongside ``run_id``), so the dispatcher's audit
    # writer stamps the same value on each step's ``audit_log.work_ref``
    # (:data:`meho_backplane.operations._audit.work_ref_var`). NULL when
    # the run was started without a change ticket. No FK -- same soft-
    # reference discipline as ``tenant_id`` / ``audit_log.work_ref``.
    # Added by migration ``0040``.
    work_ref: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    started_by: Mapped[str] = mapped_column(Text, nullable=False)
    # The person who last handed the run to a new assignee. NULL when the
    # run was never handed over. A handover by a machine login keeps the
    # person. Added by migration ``0178``.
    reassigned_by: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    abandoned_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "runbook_runs_tenant_assigned_state_idx",
            "tenant_id",
            "assigned_to",
            "state",
            postgresql_using="btree",
        ),
        Index(
            "runbook_runs_tenant_template_idx",
            "tenant_id",
            "template_slug",
            "template_version",
            postgresql_using="btree",
        ),
        Index(
            "runbook_runs_tenant_work_ref_idx",
            "tenant_id",
            "work_ref",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            "state IN ('in_progress', 'completed', 'abandoned')",
            name="ck_runbook_runs_state",
        ),
    )


class RunbookRunStepState(Base):
    """Per-(run, step) state for a :class:`RunbookRun`.

    One row per step per run; created in bulk when a run is started
    (G12.3), all rows initially in ``state='pending'``. The composite PK
    ``(run_id, step_id)`` is the natural join key; no additional index is
    needed because the PK covers the per-run advance query path (G12.3:
    "advance run X to step Y").

    Schema decisions
    ----------------

    * ``run_id`` — part of the composite PK. Real
      ``ForeignKey("runbook_runs.run_id", ondelete="CASCADE")`` — this
      is a new-table child relationship, so a DB-level FK is
      appropriate (same pattern as :class:`GraphEdge` → :class:`GraphNode`
      with ``ondelete="CASCADE"``). Cascade-delete so dropping a run row
      also removes its step states.
    * ``step_id`` — part of the composite PK. Matches the ``id`` field
      inside ``runbook_templates.steps[]``; validated by the G12.3 layer
      at write time.
    * ``state`` — Text NOT NULL DEFAULT ``'pending'``. Drives the per-step
      state machine. ``CheckConstraint`` enforces the closed vocabulary.
    * ``started_at`` — NULL while ``state='pending'``; stamped when the
      step transitions to ``in_progress``.
    * ``verified_at`` — NULL until the step reaches ``verified``.
    * ``verify_response`` — nullable JSONB. Captures the operator's
      confirmation result (``yes`` / ``no`` / ``escalate`` for ``confirm``
      steps) or the dispatched-call result (for ``operation_call`` steps).
      NULL while the step is in-progress or pending.
    """

    __tablename__ = "runbook_run_step_states"

    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("runbook_runs.run_id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )
    step_id: Mapped[str] = mapped_column(Text, primary_key=True, nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False, default="pending")
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    verify_response: Mapped[object] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Every check attempt of the step, oldest first: ``{"at", "passed",
    # "verify_response"}``. ``verify_response`` above holds the latest one.
    # A retry of a failed step adds an entry; no entry is ever replaced.
    attempts: Mapped[object] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )

    __table_args__ = (
        sa.CheckConstraint(
            "state IN ('pending', 'in_progress', 'verified', 'failed')",
            name="ck_runbook_run_step_states_state",
        ),
    )
