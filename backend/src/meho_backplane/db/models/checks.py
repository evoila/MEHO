# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""Checks: sensors, sensor results, check dashboards, and sensor
acknowledgements.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import get_args

import sqlalchemy as sa
from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

# The set-wide five-state check vocabulary is declared exactly once, in
# #2504's assertion spec module (:mod:`meho_backplane.checks.assertions`).
# The ``sensor`` table's ``last_state`` CHECK is drift-guarded against
# it in :mod:`tests.test_db_sensor`; ``db.models`` never re-declares the
# enum. The import is safe against a cycle: the ``checks`` package is
# dependency-pure (stdlib + pydantic + itself) and never imports ``db``.
from meho_backplane.checks.assertions import CheckState
from meho_backplane.db.models._base import _PORTABLE_JSON, Base, _ck_in

__all__ = [
    "SENSOR_ACK_END_REASONS",
    "SENSOR_ACK_REASONS",
    "SENSOR_ACK_STATES",
    "CheckDashboard",
    "CheckDashboardSensor",
    "Sensor",
    "SensorAcknowledgement",
    "SensorCadenceKind",
    "SensorResult",
    "SensorSeverity",
    "SensorStatus",
]

# ---------------------------------------------------------------------------
# Sensor — the deterministic check layer's registration substrate
# (Initiative #2416, Task #2503)
# ---------------------------------------------------------------------------


class SensorCadenceKind(StrEnum):
    """Closed enum of the two cadence shapes a :class:`Sensor` may carry.

    Initiative #2416 (parent goal #221), Task #2503. One ``sensor`` row
    carries exactly one cadence, selected by this discriminator; the
    invariant is enforced by the DB-side ``ck_sensor_cadence_fields``
    CHECK that pairs each kind with its mandatory column (mirroring
    :class:`ScheduledTriggerKind`).

    Members:

    * :attr:`INTERVAL` -- fire every ``interval_seconds`` (5..86400). The
      sub-minute path #2505's interval-tick loop drives.
    * :attr:`CRON` -- fire on a 5-field ``cron_expr`` in ``timezone``. The
      >=1-minute path #2505 rides on #804's durable scheduler discipline.

    Closed enum: widening it is a coordinated DB + model change so the
    enum, the :data:`_SENSOR_CADENCE_KINDS` literal, and migration
    ``0064``'s frozen tuple cannot drift.
    """

    INTERVAL = "interval"
    CRON = "cron"


class SensorStatus(StrEnum):
    """Closed lifecycle status of a :class:`Sensor`.

    ``ScheduledTriggerStatus`` minus the trigger-only terminal states:
    a sensor is either eligible for evaluation (:attr:`ACTIVE`) or held
    (:attr:`PAUSED`). This Task never writes ``paused`` -- ``status`` is
    not accepted at create; #2505 parks a row to ``paused`` (plus a
    ``status_reason``) when it hits an unparseable persisted cadence, and
    #2506's rollup derives ``skip`` for paused rows.
    """

    ACTIVE = "active"
    PAUSED = "paused"


class SensorSeverity(StrEnum):
    """Worst dashboard state a failing assertion on a :class:`Sensor` may drive.

    The per-sensor cap #2506 applies to the rollup: a ``degraded``-severity
    sensor whose assertion fails contributes at most ``degraded``, a
    ``critical`` one contributes ``critical``. The five-state vocabulary
    itself is declared once in #2504's :data:`CheckState`; this is only
    the two operator-selectable severities.
    """

    DEGRADED = "degraded"
    CRITICAL = "critical"


#: Closed ``sensor.cadence_kind`` vocabulary -- derived from
#: :class:`SensorCadenceKind` so the enum and the DB-layer CHECK cannot
#: drift. The drift guard in :mod:`tests.test_db_sensor` asserts equality
#: at unit-test time; migration ``0064`` records its own frozen literal.
_SENSOR_CADENCE_KINDS: tuple[str, ...] = tuple(k.value for k in SensorCadenceKind)

#: Closed ``sensor.status`` vocabulary -- lock-step with :class:`SensorStatus`.
_SENSOR_STATUSES: tuple[str, ...] = tuple(s.value for s in SensorStatus)

#: Closed ``sensor.severity`` vocabulary -- lock-step with :class:`SensorSeverity`.
_SENSOR_SEVERITIES: tuple[str, ...] = tuple(s.value for s in SensorSeverity)

#: Closed ``sensor.last_state`` vocabulary -- the five-state check
#: vocabulary declared once in #2504's :data:`CheckState`. ``db.models``
#: does NOT re-declare it (no ``SensorState`` enum); ``last_state``'s
#: CHECK is populated from ``CheckState``'s members and drift-guarded
#: against them in :mod:`tests.test_db_sensor`.
_SENSOR_LAST_STATES: tuple[str, ...] = get_args(CheckState)

#: Closed ``sensor.pending_state`` vocabulary (#2799) -- ``CheckState``
#: minus ``skip``: ``skip`` is a rollup-side *derivation* for paused
#: members (#2506), never an evaluation outcome, so it can never be a
#: confirmation candidate. Derived from :data:`CheckState` so the two
#: cannot drift; migration ``0070`` records its own frozen literal and
#: the drift guard in :mod:`tests.test_db_sensor` pins all three.
_SENSOR_PENDING_STATES: tuple[str, ...] = tuple(s for s in get_args(CheckState) if s != "skip")

#: Discriminated-union invariant for the cadence union: exactly one of
#: ``interval_seconds`` / ``cron_expr`` carries the semantics, the other
#: is NULL. Portable ``(cadence_kind = '...' AND col IS NOT NULL AND
#: other IS NULL)`` form -- no dialect-specific syntax. Migration
#: ``0064`` records the same predicate as a frozen snapshot; the drift
#: guard in :mod:`tests.test_db_sensor` asserts equality against this
#: constant.
_SENSOR_CADENCE_FIELDS_CHECK: str = (
    "("
    "(cadence_kind = 'interval' AND interval_seconds IS NOT NULL "
    "AND cron_expr IS NULL) OR "
    "(cadence_kind = 'cron' AND cron_expr IS NOT NULL "
    "AND interval_seconds IS NULL)"
    ")"
)


class Sensor(Base):
    """One row per deterministic check the check layer evaluates.

    Initiative #2416 (parent goal #221), Task #2503. The first persisted
    entity of the check layer: a Sensor pins an ``(op + args + assertion
    + cadence + severity)`` tuple that #2505's runner evaluates on a
    schedule and #2506's Dashboard rolls up. Modelled on
    :class:`ScheduledTrigger` (the durable-row mould) but a deliberately
    separate table -- ``ScheduledTrigger.agent_definition_id`` is
    ``NOT NULL`` with a real FK, so the trigger row structurally cannot
    carry an op-based check.

    Single-table cadence union
    --------------------------

    ``cadence_kind`` discriminates ``interval_seconds`` (the sub-minute
    interval-tick path) from ``cron_expr`` + ``timezone`` (the >=1-minute
    cron path). A DB-side ``CHECK`` (``ck_sensor_cadence_fields``)
    enforces the invariant -- the right column populated, the other
    NULL -- exactly as ``ck_scheduled_trigger_kind_fields`` does for the
    trigger. ``next_fire_at`` is materialised at create for both kinds so
    #2505's claim query (``status='active' AND next_fire_at <= now``) is
    uniform; the composite partial index ``sensor_due_idx`` drives it.

    Latest-state projection + per-tick evidence history
    ---------------------------------------------------

    Current state lives as a projection ON the row -- ``last_state`` /
    ``last_value`` / ``last_evidence`` / ``last_evaluated_at`` /
    ``state_since`` -- the in-repo precedent #2327's scheduler skip-state
    set. #2506's rollup and ``for:`` hold-time hysteresis need only the
    current state and how long it has held (``state_since``), so the
    projection stays the fast current-state read path.

    The projection alone was originally the *whole* story (Task #2503
    Decision D: "not a results table", on the grounds a history table
    would demand retention/pruning and was speculative until an operator
    asked). Task #2756 (Initiative #2780) supersedes that: a post-incident
    review needed "when did this first flap / how fast is it filling", and
    every tick overwriting the projection had discarded exactly the history
    the runner already computed. The bounded answer -- a deploy-level
    retention window (``CHECKS_EVIDENCE_RETENTION_DAYS``) -- settles the
    original cost objection, so per-tick evidence now persists to
    :class:`SensorResult` **in the same transaction** as this projection
    update. The single named write path is unchanged
    (:func:`~meho_backplane.checks.repository.record_sensor_result`); it
    now also appends the history row when retention is enabled.

    #2799 extends the projection with a *soft-state* window
    (``pending_state`` / ``pending_count``): because there is no history
    table, the consecutive-confirmation counter the commit gate needs is
    carried as columns on the row (the #2327 ``skip_count`` precedent),
    not derived. ``state_since`` marks the *confirmed* transition
    instant, so the ``for:`` hold measures confirmed time on top of
    confirmation.

    Storage-only
    ------------

    The model carries no transition logic (the discipline
    :class:`ScheduledTrigger` / :class:`AgentRun` follow). The admin
    service (:class:`~meho_backplane.checks.service.SensorAdminService`)
    owns create/list/get/delete; #2505's runner owns claim/advance/park
    and the ``record_sensor_result`` write; #2506 consumes the
    projection.
    """

    __tablename__ = "sensor"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real REFERENCES tenant(id) FK -- clean-slate table, mould parity
    # with ScheduledTrigger. An orphan sensor for a typo'd tenant id
    # surfaces as IntegrityError at insert.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # Operator-facing handle -- Sensors are first-class and referenced by
    # Dashboards (#2506), so the name is unique per tenant (the
    # ``sensor_tenant_name_idx`` unique index below).
    name: Mapped[str] = mapped_column(Text, nullable=False)
    # Op identity: ``connector_id`` is parsed into (product, version,
    # impl_id) and, with ``op_id``, resolves the EndpointDescriptor whose
    # ``safety_level`` the create-time guard reads. Stored verbatim so
    # #2505 dispatches the same op the operator registered.
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    # Portable dispatch target (a target UUID / descriptor the op is
    # scoped to). ``none_as_null=True`` keeps SQL NULL distinct from the
    # JSON literal ``'null'`` -- the discipline the trigger's
    # ``event_filter`` uses.
    target: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
        default=None,
    )
    # Optional direct binding to a topology GraphNode so live sensor health
    # renders on the topology map and rolls up into agent blast-radius queries.
    # NULL falls back to the target's root topology node when target is set.
    graph_node_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="SET NULL"),
        nullable=True,
        default=None,
    )
    # Op params, NOT NULL default ``{}`` (an op with no extra params
    # carries an empty dict, never NULL).
    params: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    # The assertion spec, NOT NULL. Validated at the wire by parsing into
    # #2504's ``AssertionSpec`` (a bad path / comparator is a 422 at
    # create); stored as the serialised dict. #2505 feeds it the op-result
    # payload; #2506 renders the outcome.
    assertion: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
    )
    # Lifecycle status. Default ``active`` on insert; #2505 parks a row to
    # ``paused`` (with a ``status_reason``). The runner only evaluates
    # ``active`` rows.
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=SensorStatus.ACTIVE.value,
    )
    # Machine tag for why a row was parked -- written by #2505 when it
    # parks a row with an unparseable persisted cadence. NULL on a healthy
    # row.
    status_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # Cadence discriminator -- exactly one of ``interval_seconds`` /
    # ``cron_expr`` populated; the DB-side ``ck_sensor_cadence_fields``
    # CHECK enforces the invariant.
    cadence_kind: Mapped[str] = mapped_column(Text, nullable=False)
    interval_seconds: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )
    cron_expr: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Per-sensor IANA timezone name for cron evaluation. Defaults to
    # ``UTC`` (the same backstop the trigger's ``timezone`` uses).
    timezone: Mapped[str] = mapped_column(Text, nullable=False, default="UTC")
    # Materialised next-fire timestamp #2505's claim query scans. Set at
    # create for both cadence kinds; indexed (with ``status``) via the
    # partial ``sensor_due_idx``.
    next_fire_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Worst rollup state a failing assertion may drive (#2506 caps the
    # rollup at this). Default ``critical``.
    severity: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=SensorSeverity.CRITICAL.value,
    )
    # ``for:`` hold-time hysteresis input (#2506). Seconds a failing state
    # must persist before it counts; NOT NULL default 0. Stored here
    # because it is per-sensor configuration exactly like ``severity``.
    for_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    # State-confirmation retries (#2799, Nagios ``max_check_attempts``):
    # consecutive confirming re-evaluations required after the first
    # differing reading before ``record_sensor_result`` commits the new
    # state. 0 (the default) disables confirmation -- every reading
    # commits immediately, the pre-#2799 behaviour.
    retry_times: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    # Accelerated re-check spacing while a state is pending (#2799,
    # Nagios ``retry_interval``). Seconds the runner pulls
    # ``next_fire_at`` forward by after an unconfirmed reading;
    # quantizes up to the runner tick grid like any sub-tick cadence.
    retry_backoff_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=15,
        server_default="15",
    )
    # Latest-state projection (Decision D). ``last_state`` carries the
    # five-state vocabulary #2504's ``CheckState`` declares (default
    # ``unknown``); ``record_sensor_result`` touches ``state_since`` only
    # when the state changes (or the first result confirms the initial
    # ``unknown``) so the ``for:`` hysteresis can read how long the
    # current state has held.
    last_state: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="unknown",
    )
    # The observed scalar the comparator judged (``AssertionOutcome.value``
    # is a JSON scalar, not a dict), or NULL when unknown.
    last_value: Mapped[object | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
        default=None,
    )
    last_evidence: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
        default=None,
    )
    last_evaluated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    state_since: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Soft-state window (#2799). When ``retry_times > 0`` and a reading
    # differs from the committed ``last_state``, the candidate is held
    # here (``pending_state`` + how many consecutive readings agreed)
    # instead of flipping the projection; ``record_sensor_result``
    # commits only once ``pending_count`` exceeds ``retry_times``. NULL
    # / 0 on a sensor with no confirmation in flight. Exposed on
    # ``SensorRead`` so the pending window is observable (the same
    # reason Prometheus exposes ``pending`` via ``ALERTS``).
    pending_state: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    pending_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    # How many evaluations in a row the target refused the login. The runner
    # pauses the Sensor when it reaches the limit
    # (``checks/auth_park.py``). Any other result sets it back to 0.
    auth_failure_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    # Identity ``sub`` #2505's runner dispatches under -- the sensor
    # analogue of the trigger's ``__scheduler__`` sentinel.
    identity_sub: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="__sensor__",
    )
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # Name of the runner (``runner_principal.name``, same tenant) that runs
    # this check at a site. ``NULL`` means the central check loop runs it.
    # A soft reference: the runner row is never hard-deleted.
    runner_name: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The runner's own time (``produced_at``) of the last result counted for
    # this check. Only runner times are compared with it, never MEHO's clock.
    runner_produced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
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
        # #2505's claim query scans ``WHERE status='active' ORDER BY
        # next_fire_at``. Composite b-tree on (status, next_fire_at),
        # partial on PG to only carry the rows the runner claims.
        Index(
            "sensor_due_idx",
            "status",
            "next_fire_at",
            postgresql_using="btree",
            postgresql_where=sa.text("status = 'active'"),
        ),
        # Tenant-scoped list (admin surface).
        Index(
            "sensor_tenant_idx",
            "tenant_id",
            "cadence_kind",
            postgresql_using="btree",
        ),
        # Sensors are referenced by name from Dashboards (#2506); the name
        # is unique within a tenant.
        Index(
            "sensor_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "sensor_tenant_graph_node_idx",
            "tenant_id",
            "graph_node_id",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_in("cadence_kind", _SENSOR_CADENCE_KINDS),
            name="ck_sensor_cadence_kind",
        ),
        sa.CheckConstraint(
            _ck_in("status", _SENSOR_STATUSES),
            name="ck_sensor_status",
        ),
        sa.CheckConstraint(
            _ck_in("severity", _SENSOR_SEVERITIES),
            name="ck_sensor_severity",
        ),
        # ``last_state`` over exactly #2504's ``CheckState`` members. The
        # drift guard asserts this value set equals ``CheckState``.
        sa.CheckConstraint(
            _ck_in("last_state", _SENSOR_LAST_STATES),
            name="ck_sensor_last_state",
        ),
        # ``pending_state`` over ``CheckState`` minus ``skip`` (#2799).
        # NULL passes an IN check (SQL three-valued logic), so the
        # no-window-open state needs no explicit OR IS NULL clause.
        sa.CheckConstraint(
            _ck_in("pending_state", _SENSOR_PENDING_STATES),
            name="ck_sensor_pending_state",
        ),
        # Cadence discriminated-union invariant -- see
        # :data:`_SENSOR_CADENCE_FIELDS_CHECK`.
        sa.CheckConstraint(
            _SENSOR_CADENCE_FIELDS_CHECK,
            name="ck_sensor_cadence_fields",
        ),
    )


# ---------------------------------------------------------------------------
# SensorResult -- append-only per-tick evidence history
# (Initiative #2780, Task #2756)
# ---------------------------------------------------------------------------


class SensorResult(Base):
    """One append-only row per completed Sensor evaluation (#2756).

    The latest-state projection on :class:`Sensor` (``last_state`` /
    ``last_value`` / ``last_evidence`` / ``last_evaluated_at``) answers "what
    is this sensor doing right now" but overwrites the prior tick, so the
    history the runner already computed was discarded. This table preserves
    it: one row per non-stale evaluation, appended in the **same transaction**
    as the projection update
    (:func:`~meho_backplane.checks.repository.record_sensor_result`), so
    history and projection can never diverge.

    Bounded, not unbounded. Rows are pruned past
    ``CHECKS_EVIDENCE_RETENTION_DAYS`` by the lifespan-owned sweeper
    (:mod:`meho_backplane.checks.evidence_retention`); a retention of ``0``
    disables the feature entirely (no rows written), so the latest-only
    behaviour that predates #2756 is one env var away. The forensic read
    surface is the trend query (REST ``GET /api/v1/sensors/{id}/results``, the
    ``meho_sensor_results`` MCP tool, and ``meho sensor results``): binary
    filters (``sensor_id`` exact, ``from`` / ``to``, optional ``state``,
    bounded ``limit``), deterministic ``evaluated_at ASC``, raw rows -- no
    server-side smoothing, downsampling, or scoring (the #1177 determinism
    bound the report cites).

    Per-sensor monotonicity. ``record_sensor_result`` appends only when the
    result's ``evaluated_at`` is strictly newer than the projection's last
    (the monotonicity guard), so ``evaluated_at`` is strictly increasing --
    and therefore unique -- within one sensor's rows. The trend query's
    keyset pagination relies on that: ``evaluated_at`` alone totally orders a
    single sensor's rows, so the cursor needs no tiebreaker.
    """

    __tablename__ = "sensor_results"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    # Real REFERENCES sensor(id) FK with ON DELETE CASCADE -- deleting a
    # Sensor drops its history (the delete-cascades decision #2756 pins; the
    # membership join #2506 cascades off ``sensor.id`` the same way).
    sensor_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("sensor.id", ondelete="CASCADE"),
        nullable=False,
    )
    # The instant the runner evaluated this result (UTC). NOT NULL -- the
    # temporal key the trend query filters and orders on.
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    # The five-state ``CheckState`` verdict, over exactly #2504's vocabulary
    # (the ``ck_sensor_results_state`` CHECK below, drift-guarded via
    # ``_SENSOR_LAST_STATES``).
    state: Mapped[str] = mapped_column(Text, nullable=False)
    # The observed scalar the comparator judged (``AssertionOutcome.value`` --
    # a JSON scalar, not a dict), or NULL when unknown. Mirrors
    # ``sensor.last_value``'s portable-JSON encoding.
    value: Mapped[object | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
        default=None,
    )
    # The full evidence dict the evaluator emitted. Mirrors
    # ``sensor.last_evidence``.
    evidence: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
        default=None,
    )
    # Denormalised machine reason (``evidence['reason']``) -- the evaluator
    # sets it on an ``unknown`` outcome, NULL otherwise. A first-class column
    # so "why did this flap" reads without unpacking the evidence blob.
    reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (
        # The trend query: ``WHERE sensor_id = ? [AND evaluated_at >= ?]
        # [AND evaluated_at <= ?] ORDER BY evaluated_at ASC`` + the keyset
        # ``evaluated_at > :cursor``. A composite btree on
        # (sensor_id, evaluated_at) serves the equality + range + order in one.
        Index(
            "sensor_results_sensor_evaluated_idx",
            "sensor_id",
            "evaluated_at",
            postgresql_using="btree",
        ),
        # The retention sweep: ``DELETE WHERE evaluated_at < cutoff``. A
        # standalone btree on ``evaluated_at`` lets the periodic prune
        # range-scan instead of seq-scanning (the composite above leads with
        # ``sensor_id``, so it cannot drive the fleet-wide cutoff predicate).
        Index(
            "sensor_results_evaluated_at_idx",
            "evaluated_at",
            postgresql_using="btree",
        ),
        # ``state`` over exactly #2504's ``CheckState`` members -- the same
        # closed vocabulary + drift guard ``sensor.last_state`` uses.
        sa.CheckConstraint(
            _ck_in("state", _SENSOR_LAST_STATES),
            name="ck_sensor_results_state",
        ),
    )


# ---------------------------------------------------------------------------
# Dashboard -- named composition of Sensors with a five-state worst-of rollup
# (Initiative #2416, Task #2506)
# ---------------------------------------------------------------------------


#: Closed ``check_dashboards.last_rollup_state`` vocabulary -- the five-state
#: check vocabulary declared once in #2504's :data:`CheckState`. ``db.models``
#: does NOT re-declare it; the memo column's CHECK is populated from
#: ``CheckState``'s members, the same discipline ``sensor.last_state`` follows.
_CHECK_DASHBOARD_ROLLUP_STATES: tuple[str, ...] = get_args(CheckState)


#: Closed ``check_dashboards.notify_min_state`` vocabulary (#2719) -- the
#: notification floor an operator may set. Deliberately **not** derived from
#: :data:`CheckState`: ``ok`` as a floor would mail on every edge, and
#: ``skip`` / ``unknown`` are not severities a threshold is meaningful at.
#: Only the two actionable states qualify.
_CHECK_DASHBOARD_NOTIFY_MIN_STATES: tuple[str, ...] = ("degraded", "critical")
#: What a member check without an answer counts as on a Dashboard.
_CHECK_DASHBOARD_NO_ANSWER_STATES: tuple[str, ...] = ("degraded", "critical")


class CheckDashboard(Base):
    """One named, tenant-scoped composition of Sensors (#2506).

    A Dashboard references member Sensors many-to-many through the
    :class:`CheckDashboardSensor` association table (Sensors are defined once
    by #2503 and referenced by many Dashboards). The serving rollup -- the
    five-state worst-of fold over the members' latest-state projection -- is
    **evaluated on read** (decision on #2506;
    :mod:`meho_backplane.checks.rollup`), never materialised on this row.

    ``last_rollup_state`` is a transition-detection memo shipped UNWRITTEN by
    this Task: #2507's hook at #2505's persist seam is its only writer, and
    this Task's read path never touches it. It exists now so the S5 (#2507)
    green->non-green edge detector has a column to compare against without a
    later migration.

    Storage-only -- no rollup logic on the model (the discipline
    :class:`Sensor` / :class:`ScheduledTrigger` follow). The admin service
    (:class:`~meho_backplane.checks.dashboard_service.CheckDashboardAdminService`)
    owns create / list / get / delete and computes the rollup on read.
    """

    __tablename__ = "check_dashboards"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    # Real REFERENCES tenant(id) FK -- clean-slate table, mould parity with
    # Sensor / ScheduledTrigger. An orphan dashboard for a typo'd tenant id
    # surfaces as IntegrityError at insert.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # Operator-facing handle -- unique per tenant (the
    # ``check_dashboard_tenant_name_idx`` unique index below).
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Transition-detection memo (#2507). Shipped unwritten by this Task; NULL
    # until #2507's hook maintains it. The CHECK admits NULL plus the
    # five-state vocabulary.
    last_rollup_state: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Email-notification config (#2719), read by ``checks.notify`` on every
    # claimed transition. ``notify_email`` NULL means notifications are off
    # for this Dashboard -- the backfilled state for every pre-#2719 row.
    # ``notify_min_state`` is the threshold the edge must reach; NOT NULL so
    # the notifier's rank comparison always reads a concrete state.
    notify_email: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    notify_min_state: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="critical",
        server_default="critical",
    )
    # What a member check without an answer counts as on this Dashboard:
    # ``degraded`` (the default) or ``critical``. Read by the rollup
    # (``checks.rollup.evaluate_member``).
    no_answer_state: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="degraded",
        server_default="degraded",
    )
    # Operator-authored context appended to the investigator's briefing
    # (#2721), read by ``checks.investigate._build_briefing``. NULL means the
    # briefing is built exactly as it was pre-#2721. Length is bounded at the
    # wire boundary (``dashboard_schemas._INVESTIGATOR_PROMPT_MAX_LENGTH``)
    # rather than by a CHECK -- the create path is the column's only writer,
    # and a boundary rejection names the field and its limit where a CHECK
    # violation would surface as an opaque 500.
    investigator_prompt: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Result of the last alert mail attempt, written by ``checks.mail_result``.
    # All three are NULL until the first attempt. ``last_mail_reason`` is the
    # failure reason code and stays NULL when the mail was sent.
    last_mail_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    last_mail_sent: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    last_mail_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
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
        # Tenant-scoped list (admin surface).
        Index(
            "check_dashboard_tenant_idx",
            "tenant_id",
            postgresql_using="btree",
        ),
        # A Dashboard name is unique within a tenant (operator-facing handle).
        Index(
            "check_dashboard_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        # ``last_rollup_state`` over exactly #2504's ``CheckState`` members;
        # NULL is admitted (the memo is unwritten until #2507).
        sa.CheckConstraint(
            _ck_in("last_rollup_state", _CHECK_DASHBOARD_ROLLUP_STATES),
            name="ck_check_dashboards_last_rollup_state",
        ),
        # ``notify_min_state`` over the two actionable states only (#2719).
        sa.CheckConstraint(
            _ck_in("notify_min_state", _CHECK_DASHBOARD_NOTIFY_MIN_STATES),
            name="ck_check_dashboards_notify_min_state",
        ),
        sa.CheckConstraint(
            _ck_in("no_answer_state", _CHECK_DASHBOARD_NO_ANSWER_STATES),
            name="ck_check_dashboards_no_answer_state",
        ),
    )


class CheckDashboardSensor(Base):
    """Association row joining a :class:`CheckDashboard` to a member :class:`Sensor`.

    The first pure many-to-many association table in the schema (no prior
    ``secondary`` / ``sa.Table`` exists). Composite PK
    ``(dashboard_id, sensor_id)`` is the natural join key; both columns are
    real FKs with ``ondelete="CASCADE"`` (the :class:`RunbookRunStepState`
    mould) so deleting a Dashboard or a Sensor removes only the memberships,
    never the other side. Membership is set at Dashboard-create only -- there
    is no PUT; an "edit" is delete + recreate (the trigger-immutability
    posture).
    """

    __tablename__ = "check_dashboard_sensors"

    dashboard_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("check_dashboards.id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )
    sensor_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("sensor.id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )
    # The member's state as this Dashboard last counted it (#5068): the
    # severity-capped, hold-time-applied state the rollup folds. The
    # transition claim (``checks.investigate``) is its only writer and
    # compare-and-swaps it like ``check_dashboards.last_rollup_state``, so
    # a member that gets worse while the Dashboard's own state stays the
    # same still produces exactly one mail. Lives on the link row, not the
    # ``sensor`` row, because one Sensor can sit on several Dashboards and
    # each Dashboard mails on its own. NULL means "not counted yet" (every
    # row from before migration 0116): the first claim records the state
    # without mailing.
    last_member_state: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (
        # Reverse lookup "which Dashboards reference this Sensor" + the index
        # PG wants behind the ``sensor_id`` FK's cascade.
        Index(
            "check_dashboard_sensors_sensor_idx",
            "sensor_id",
            postgresql_using="btree",
        ),
        # ``last_member_state`` over exactly #2504's ``CheckState`` members;
        # NULL is admitted (the state is unwritten until the first claim).
        sa.CheckConstraint(
            _ck_in("last_member_state", _CHECK_DASHBOARD_ROLLUP_STATES),
            name="ck_check_dashboard_sensors_last_member_state",
        ),
    )


#: Why a person acknowledged a Sensor finding (#4128). A closed set, so a
#: report can count the reasons; the short text says the rest.
SENSOR_ACK_REASONS: tuple[str, ...] = ("accepted_risk", "fix_planned", "false_alarm")

#: The Sensor states a person can acknowledge: every state that is not green.
#: ``skip`` is never a Sensor's own state (only a rollup derivation).
SENSOR_ACK_STATES: tuple[str, ...] = ("unknown", "degraded", "critical")

#: Why an acknowledgement ended before or at its end time.
SENSOR_ACK_END_REASONS: tuple[str, ...] = ("expired", "state_worse")


class SensorAcknowledgement(Base):
    """A person's acknowledgement of one Sensor finding, for a set time (#4128).

    While it is active (``ended_at IS NULL`` and ``expires_at`` is in the
    future), the in-band advisory says "acknowledged" and the warning mails
    for this Sensor are not sent again. The Sensor keeps running and its
    real state stays visible.

    It ends at ``expires_at`` (``end_reason='expired'``), or early when the
    Sensor's state gets worse than ``acked_state``
    (``end_reason='state_worse'``). ``checks.acknowledgement`` writes the
    end and its audit row in the same transaction as the Sensor result that
    caused it. A partial unique index allows one open row per Sensor.
    """

    __tablename__ = "sensor_acknowledgements"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    sensor_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("sensor.id", ondelete="CASCADE"),
        nullable=False,
    )
    # The Sensor's state when the person acknowledged it. A later state
    # worse than this one ends the acknowledgement early.
    acked_state: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    end_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (
        Index(
            "sensor_acknowledgements_open_idx",
            "sensor_id",
            unique=True,
            postgresql_where=sa.text("ended_at IS NULL"),
            sqlite_where=sa.text("ended_at IS NULL"),
        ),
        sa.CheckConstraint(
            _ck_in("acked_state", SENSOR_ACK_STATES),
            name="ck_sensor_acknowledgements_acked_state",
        ),
        sa.CheckConstraint(
            _ck_in("reason", SENSOR_ACK_REASONS),
            name="ck_sensor_acknowledgements_reason",
        ),
        sa.CheckConstraint(
            _ck_in("end_reason", SENSOR_ACK_END_REASONS),
            name="ck_sensor_acknowledgements_end_reason",
        ),
    )
