# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``audit_log`` table: one append-only row per accountable event.

The model deliberately omits a backref from :class:`AuditLog` to
:class:`Tenant`. Two reasons: (a) v0.2's ``audit_log.tenant_id``
ships **without** a FK (see ``0002_create_tenant_and_audit_tenant_id``
docstring for the rationale), and a SQLAlchemy ``relationship()``
without a column-level FK requires an explicit ``primaryjoin`` /
``foreign()`` annotation that makes the model harder to reason
about; (b) the audit middleware's hot path never lazy-loads tenant
metadata — it only writes the FK column. v0.2.next can introduce
the relationship together with the FK tightening.

Schema decisions for :class:`AuditLog`:

* ``id`` — UUID primary key. Declared via SQLAlchemy's portable
  :class:`Uuid` type, which compiles to ``UUID`` on PostgreSQL and
  ``CHAR(32)`` on SQLite. The migration sets a PG-only
  ``gen_random_uuid()`` server-default; the model also declares
  ``default=uuid.uuid4`` so the audit middleware works against the
  SQLite dev/test driver too. PG production technically pays the
  server-default cost only when ``id`` is omitted on insert, which
  the middleware never does — but keeping it allows out-of-band
  inserts (operator backfills) to remain straightforward.
* ``occurred_at`` — ``timestamptz``. Server-default ``now()`` set on
  PG; on SQLite the model default uses ``datetime.now(UTC)``. The
  middleware also assigns this explicitly so the value reflects
  request-completion time on the server, not row-insert time.
* ``operator_sub`` — Text NOT NULL. Indexed (b-tree) so audit-by-
  operator queries don't sequential-scan.
* ``method`` / ``path`` / ``status_code`` — request shape, NOT NULL.
* ``request_id`` — UUID, nullable. Carries the
  :class:`~meho_backplane.middleware.RequestContextMiddleware`
  correlation id when the value parses as a UUID; otherwise NULL.
  Some clients send opaque ``X-Request-Id`` strings (hex, k8s
  request ids); rather than reject those at audit time we drop the
  request_id binding for that single row — the audit insert must
  not fail on a request-shape mismatch.
* ``duration_ms`` — ``numeric(10,2)``, nullable. Echoed from the
  middleware's monotonic timer.
* ``payload`` — JSON column NOT NULL DEFAULT ``{}``. Declared via
  ``JSON().with_variant(JSONB(), "postgresql")`` so PG production
  gets binary JSONB (indexable by ``@>``, GIN-friendly) while
  SQLite dev/test gets the generic JSON type that stores text. v0.1
  always writes ``{}``; v0.2 may capture per-route structured data.
  The column is the forward-compat escape hatch for payload
  evolution without DDL changes.
* ``target_id`` — UUID, nullable. Added by migration ``0004``; the
  G0.3 CRUD layer writes the value when a request operates on a
  specific target. Generic requests (health, policy listing) leave
  it NULL. No FK to ``targets.id`` in v0.2 by the same soft-FK
  discipline established for ``tenant_id``.
* ``parent_audit_id`` — UUID, nullable. Added by migration ``0006``;
  the G0.6 dispatcher writes the parent composite operation's
  ``audit_log.id`` here when a composite handler issues a recursive
  ``dispatch_child(...)`` call. Top-level dispatches leave it NULL.
  Drives the recursive-CTE traversal at audit-replay time (G8.1 /
  G8.2). No FK to ``audit_log.id`` in v0.2 by the same soft-FK
  discipline established for ``tenant_id`` / ``target_id``.
* ``agent_session_id`` — UUID, nullable. Added by migration ``0014``;
  the MCP-session correlation id. Populated only on MCP audit rows,
  sourced from the inbound ``Mcp-Session-Id`` header (wired by
  G8.2-T2). Chassis HTTP-side audit rows are not agent sessions by
  design and leave it NULL; pre-G8.2 rows stay NULL too (no backfill).
  Drives the per-session audit-replay query (``meho audit replay
  <session-id>``, G8.2-T6). No FK in v0.2 by the same soft-FK
  discipline as ``tenant_id`` / ``target_id`` / ``parent_audit_id`` —
  the session id is an opaque transport-header correlation key, not a
  row identifier in this schema.

Indexes on :class:`AuditLog`:

* ``audit_log_occurred_at_idx`` — DESC b-tree on ``occurred_at`` so
  "last N audit rows" queries (the dominant CLI query shape) hit
  the index instead of sorting the whole table.
* ``audit_log_operator_sub_idx`` — b-tree on ``operator_sub`` so
  "all rows for operator X" queries (compliance + incident-response
  shape) hit the index.
* ``audit_log_tenant_id_idx`` — b-tree on ``tenant_id`` so
  per-tenant audit queries ("show me everything in
  ``tenant-a``") hit the index. Added by migration ``0002``;
  G0.1 sibling tasks T2/T3 wire the column writes.
* ``audit_log_target_id_idx`` — b-tree on ``target_id`` so
  per-target audit queries hit the index. Added by migration ``0004``.
* ``audit_log_parent_audit_id_idx`` — b-tree on ``parent_audit_id``
  so the recursive-CTE traversal at audit-replay time hits the index.
  Added by migration ``0006``.
* ``audit_log_agent_session_id_idx`` — b-tree on ``agent_session_id``
  so the per-session ``WHERE agent_session_id = ?`` probe (the
  ``meho audit replay <session-id>`` query shape) hits the index.
  Added by migration ``0014``.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum

import sqlalchemy as sa
from sqlalchemy import (
    Boolean,
    DateTime,
    Index,
    Integer,
    Numeric,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.caller_kinds import CALLER_KINDS
from meho_backplane.db.models._base import _PORTABLE_JSON, Base
from meho_backplane.yolo_mode import yolo_mode_active

__all__ = ["AUDIT_EVENT_CLASSES", "AUDIT_LOG_CLIENT_AZP", "AuditEventClass", "AuditLog"]


class AuditEventClass(StrEnum):
    """What kind of accountable event one ``audit_log`` row records (#3733).

    The set is closed. The database CHECK ``ck_audit_log_event_class``
    rejects any other value, so a new class needs a code change and a
    migration together.

    * :attr:`OPERATION_EXECUTION` -- an action ran: a dispatched operation
      (success or failure), or an internal action such as a topology
      edit, a retention sweep or a reaper.
    * :attr:`POLICY_DECISION` -- a gate decided about a call before it ran:
      a policy deny, a rate-limit refusal, or a park for approval.
    * :attr:`APPROVAL_DECISION` -- a person (or a standing grant) approved,
      rejected, or let an approval request expire, or its sender withdrew
      it (#5717). The operation did not run on any of these rows.
    * :attr:`SECURITY_EVENT` -- a security-relevant signal, such as a
      refresh-token replay or a broken satellite effect chain. The
      ``mcp.session_open`` row of a new MCP session has this class too.
    * :attr:`CONFIG_CHANGE` -- an operator changed the settings of
      operations, and none of them ran. Two writers: an edit of one
      operation with ``meho_connector_edit_op`` (turned it on or off, or
      changed its risk level, approval rule, description or guidance,
      #5791), and a tenant's own on or off switch with
      ``meho_connector_tenant_setting``, for one operation or a whole
      group (#5864). The row's ``payload["op_id"]`` names the edited
      operation; a group switch names ``payload["group_key"]`` instead.
    * :attr:`LEGACY_REQUEST` -- a request-level row in the old meaning. Every
      row written before migration ``0106`` reads as this class; it is never
      guessed from ``method`` / ``path``. The REST and MCP request wrapper
      rows also keep this class while ``AUDIT_WRAPPER_ROWS_RETIRED`` is off;
      with it on they write a decision or execution class, or no row
      (#3757, :mod:`meho_backplane.audit_cutover`).
    """

    OPERATION_EXECUTION = "operation_execution"
    POLICY_DECISION = "policy_decision"
    APPROVAL_DECISION = "approval_decision"
    SECURITY_EVENT = "security_event"
    CONFIG_CHANGE = "config_change"
    LEGACY_REQUEST = "legacy_request"


#: Closed tuple mirrored in the CHECK constraint of migrations ``0106`` and ``0137``.
AUDIT_EVENT_CLASSES: tuple[str, ...] = tuple(c.value for c in AuditEventClass)


def _ck_event_class_in(values: tuple[str, ...]) -> str:
    """Render the ``event_class IN (...)`` CHECK body for ``audit_log``."""
    return f"event_class IN ({', '.join(f"'{v}'" for v in values)})"


class AuditLog(Base):
    """One durable accountability record, written synchronously.

    Every writer declares its :class:`AuditEventClass` on ``event_class``
    (see ``tests/cross/test_audit_event_class.py`` for the writer inventory).
    The :class:`~meho_backplane.audit.AuditMiddleware` writes one row per
    authenticated request (class ``legacy_request``) until
    ``AUDIT_WRAPPER_ROWS_RETIRED`` is on (#3757); the dispatcher,
    the approval queue and the domain writers write classified rows.
    Read-only by every other consumer (no UPDATE / DELETE paths exist).

    Field semantics are documented on the module docstring; this
    class deliberately ships with no helper methods — the audit row
    is a write-once record and helper logic belongs in the
    middleware that builds it.
    """

    __tablename__ = "audit_log"

    #: Whether the writer says this row is the row of an audit query. Not a
    #: column: it only keeps the ``caller`` block off the row
    #: (:mod:`meho_backplane.auth.caller_record`). Every writer passes it
    #: (``tests/cross/test_audit_query_statement.py``).
    audit_query = False

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    operator_sub: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(Text, nullable=False)
    path: Mapped[str] = mapped_column(Text, nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    request_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
    )
    duration_ms: Mapped[Decimal | None] = mapped_column(
        Numeric(10, 2),
        nullable=True,
    )
    payload: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    # Nullable on purpose — chassis-era audit rows from before G0.1
    # have no tenant; the column is populated post-G0.1-T3 by the
    # AuditMiddleware reading the contextvar bound from the JWT
    # claim. v0.2.next will tighten to NOT NULL after backfilling.
    # See ``0002_create_tenant_and_audit_tenant_id`` for the FK
    # rationale (none in v0.2 by design).
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Nullable on purpose — requests that don't operate on a specific
    # target (health checks, policy listings) leave this NULL. The G0.3
    # CRUD layer writes the value when a request targets a specific
    # endpoint. No FK to ``targets.id`` in v0.2; same soft-FK discipline
    # as ``tenant_id``. Added by migration ``0004``.
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Nullable on purpose — top-level dispatches leave this NULL.
    # Populated by the G0.6 dispatcher (#396) when a composite handler
    # (``source_kind='composite'``) issues a recursive ``dispatch_child``
    # call: the child row's ``parent_audit_id`` points at the composite
    # parent's ``audit_log.id``. Drives the recursive-CTE traversal at
    # audit-replay time (G8.1 / G8.2). No FK to ``audit_log.id`` in
    # v0.2 -- same soft-FK discipline as ``tenant_id`` / ``target_id``.
    # Added by migration ``0006``.
    parent_audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Nullable on purpose — the MCP-session correlation id. Populated
    # only on MCP audit rows, sourced from the inbound ``Mcp-Session-Id``
    # header (wired by G8.2-T2). Chassis HTTP-side audit rows are not
    # agent sessions by design and leave this NULL; pre-G8.2 rows stay
    # NULL too (no backfill). Drives the per-session audit-replay query
    # (``meho audit replay <session-id>``, G8.2-T6). No FK in v0.2 --
    # the session id is an opaque transport-header correlation key, not
    # a row identifier in this schema. Added by migration ``0014``.
    agent_session_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # RFC 8693 actor (``act.sub``) — the agent that acted on behalf of
    # ``operator_sub`` in a user-initiated agent run (G11.2-T2 #816). MEHO
    # synthesises the delegation binding at the resource server (Keycloak has
    # no delegation token exchange), binding the acting agent's principal into
    # the audit context for the run's lifetime. ``NULL`` for direct-user
    # requests and for autonomous (``client_credentials``) agent runs, where
    # the agent is the subject and there is no separate actor. Added by
    # migration ``0021``.
    actor_sub: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # The id (``sub``) of the login that a secret store accepted when the
    # secret this call used was read. The read can be in this call or in an
    # earlier call (a login MEHO kept in memory), so a value does not prove a
    # new store read. Fixed texts: ``meho`` when the store saw MEHO's own
    # identity; ``check-runner`` when the check runner read the secret and
    # its token has no readable ``sub``; ``kept-login:reader-unknown`` when
    # the call used a login MEHO kept in memory and it is not known whose
    # login read it. NULL when no login read a secret for this call. Never a
    # token, a store path or a store address.
    secret_read_as: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Connector-boundary redaction middleware (G11.4-T2 #1071). The
    # dispatcher captures the raw connector response, hands it to the
    # redaction engine, and stores the raw payload here so an auditor can
    # reconstruct the pre-redaction view. Each value the redaction hides is
    # stored as a keyed fingerprint, not in clear text
    # (``operations/_secret_values.py``). ``redaction_manifest`` carries one entry
    # per rule firing (``rule`` / ``pattern`` / ``action`` / ``count`` /
    # ``span`` / ``reason`` / ``path``) plus the resolved ``policy_id``;
    # the C1-d round-trip CI gate (#1073) replays the manifest against
    # the raw payload to confirm the redactor stays deterministic across
    # policy revisions. Both columns are nullable: pre-G11.4 audit rows
    # carry NULL, and error-path rows (handler/connector raised before
    # producing a response) have no raw payload to redact. Added by
    # migration ``0030``.
    raw_payload: Mapped[object] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    redaction_manifest: Mapped[object] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Runbook correlation (G12.1-T2 #1292). The dispatcher contextvar
    # populates ``run_id`` + ``step_id`` for every operation issued inside
    # a runbook run; pre-G12.1 rows and operations outside a run context
    # carry NULL on both columns. Soft-FK discipline — no DB-level FK
    # constraint to ``runbook_runs.run_id`` in v0.2, same as
    # ``parent_audit_id`` / ``target_id`` / ``agent_session_id``. Added by
    # migration ``0034``.
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    step_id: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # External change-ticket reference (work_ref I1-T1 #1655). Correlates
    # a governed MEHO operation to the out-of-band change record that
    # authorised it (a GitHub issue, a Jira ticket, a CR id) -- an opaque
    # string such as ``"gh:evoila/meho#1"`` carried on the same ContextVar
    # mechanism as ``run_id`` / ``agent_session_id`` / ``parent_audit_id``
    # (:data:`meho_backplane.operations._audit.work_ref_var`). NULL when no
    # work_ref is bound: the bind source is a separate task (I1-T2), so
    # today only a direct contextvar bind populates it, and the
    # system-internal writers (memory/topology/reaper/ui-session) leave it
    # NULL by design. No FK -- same soft-reference discipline as
    # ``tenant_id`` / ``target_id`` / ``parent_audit_id``. Added by
    # migration ``0039``.
    work_ref: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # Policy-gate verdict stamped on the row (#130). The synchronous gate
    # (:func:`meho_backplane.operations._validate.policy_gate`) computes a
    # :class:`PermissionVerdict` on every governed dispatch; the dispatcher
    # binds it to :data:`meho_backplane.operations._audit.policy_decision_var`
    # and both audit writers (the dispatch-row writer and the approval-queue
    # writer) read it here so a consumer can ``WHERE policy_decision = ...``
    # without joining ``method``+``path`` and parsing ``payload``. The closed
    # vocabulary is the real ``PermissionVerdict`` enum
    # (``auto-execute`` / ``needs-approval`` / ``deny``) — DB-enforced by the
    # CHECK below, matching ``agent_permission.verdict``. Nullable: pre-#130
    # rows, and rows written on a path where no gate ran (pre-gate usage
    # errors, system-internal writers), carry NULL. Added by migration
    # ``0051``. No index — it is a low-cardinality equality filter usually
    # combined with a time/principal predicate that an existing index covers.
    policy_decision: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # What kind of accountable event this row records (#3733). Closed
    # vocabulary :class:`AuditEventClass`, DB-enforced by the CHECK below.
    # NOT NULL. The server default ``legacy_request`` is what every row
    # written before migration ``0106`` reads as, and what a row from an
    # older MEHO version writes during a rolling upgrade. There is no
    # Python-side default on purpose: every writer in this codebase passes
    # the class it knows, and the writer-inventory test fails on any
    # ``AuditLog(...)`` call that does not.
    event_class: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        server_default=sa.text("'legacy_request'"),
    )
    # Whether test mode (``YOLO_MODE``) was on when the instance wrote the
    # row. The column keeps its old name. One default sets it for
    # every writer: the ``before_insert`` hook below reads test mode,
    # so no writer names the mark. It is an ORM hook, not a
    # Core column default, on purpose: a Core default would be added to
    # every ``insert(AuditLog)`` statement, also against a database at an
    # older revision (the migration tests do that). The database default
    # ``false`` covers a row written by an older build that does not know
    # the column, and every row from before migration ``0115``. The whole
    # database has one mode, but rows leave it (exports, log stores), and
    # the mark goes with them.
    sandbox_mode: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=sa.false(),
    )
    # The policy rule that matched the call, and the version of the policy
    # file (#6044). The writers read both from
    # :data:`meho_backplane.operations._audit.policy_rule_var`, which the
    # dispatcher binds next to ``policy_decision_var``. It names the rule
    # that decided. On an older row the text can end with
    # ``(shadow)``: the old evaluator matched this rule in shadow mode, but
    # the checks of that time
    # decided. NULL on rows where no gate ran, and on
    # every row from before migration ``0168``.
    policy_rule: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    policy_version: Mapped[int | None] = mapped_column(sa.Integer(), nullable=True, default=None)
    # The kind of caller of the row: one of
    # :data:`meho_backplane.caller_kinds.CALLER_KINDS`, DB-enforced by the
    # CHECK below. Nothing writes it yet, so every row is NULL, also every
    # row from before migration ``0191``.
    caller_kind: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (
        sa.CheckConstraint(
            _ck_event_class_in(AUDIT_EVENT_CLASSES),
            name="ck_audit_log_event_class",
        ),
        # Built from :data:`meho_backplane.caller_kinds.CALLER_KINDS`, the one
        # list of kinds. Migration ``0191`` writes the five kinds out, and
        # ``tests/migrations/test_migration_0191_add_audit_log_caller_kind.py``
        # fails when its text differs from this one.
        sa.CheckConstraint(
            f"caller_kind IN ({', '.join(f"'{v}'" for v in CALLER_KINDS)}) OR caller_kind IS NULL",
            name="ck_audit_log_caller_kind",
        ),
        # Verdict vocabulary is the closed ``PermissionVerdict`` set. The
        # literal mirrors ``_PERMISSION_VERDICTS`` (defined later in this
        # module, after the enum) rather than referencing it — this
        # ``__table_args__`` is evaluated at class-definition time, before the
        # enum/helper exist. The enum is intentionally closed (a fourth verdict
        # is a coordinated code+migration change), so the duplication cannot
        # drift silently. ``... IS NULL`` keeps pre-#130 / no-gate rows valid.
        sa.CheckConstraint(
            "policy_decision IN ('auto-execute', 'needs-approval', 'deny') "
            "OR policy_decision IS NULL",
            name="ck_audit_log_policy_decision",
        ),
        Index(
            "audit_log_occurred_at_idx",
            "occurred_at",
            postgresql_using="btree",
        ),
        Index(
            "audit_log_operator_sub_idx",
            "operator_sub",
            postgresql_using="btree",
        ),
        # Migration ``0172``: the rows of one person, by time.
        Index(
            "audit_log_operator_sub_occurred_at_idx",
            "operator_sub",
            "occurred_at",
            postgresql_using="btree",
        ),
        Index(
            "audit_log_tenant_id_idx",
            "tenant_id",
            postgresql_using="btree",
        ),
        Index(
            "audit_log_target_id_idx",
            "target_id",
            postgresql_using="btree",
        ),
        Index(
            "audit_log_parent_audit_id_idx",
            "parent_audit_id",
            postgresql_using="btree",
        ),
        Index(
            "audit_log_agent_session_id_idx",
            "agent_session_id",
            postgresql_using="btree",
        ),
        Index(
            "audit_log_actor_sub_idx",
            "actor_sub",
            postgresql_using="btree",
        ),
        Index(
            "audit_log_run_id_idx",
            "run_id",
            postgresql_using="btree",
        ),
        Index(
            "audit_log_work_ref_idx",
            "work_ref",
            postgresql_using="btree",
        ),
    )


#: The login client (``azp``) that an audit row names in its ``client``
#: block, as text. ``NULL`` when the row has no such block. The keys are
#: written into the SQL text, not sent as parameters: the index below
#: serves a query only when the query has the same expression, and
#: PostgreSQL cannot match a parameter to it in a reused query plan.
#: PostgreSQL (JSONB) and SQLite (3.38 and newer) both know ``->`` and
#: ``->>``.
AUDIT_LOG_CLIENT_AZP: sa.ColumnElement[str] = AuditLog.payload.op("->")(
    sa.literal_column("'client'")
).op("->>", return_type=sa.Text)(sa.literal_column("'azp'"))

# Migration ``0179``: the newest row of one person for one login client
# (the last use on "Your tools" of the account page).
Index(
    "audit_log_operator_sub_client_azp_occurred_at_idx",
    AuditLog.operator_sub,
    AUDIT_LOG_CLIENT_AZP,
    AuditLog.occurred_at,
    postgresql_using="btree",
)


@sa.event.listens_for(AuditLog, "before_insert")
def _stamp_audit_sandbox_mode(_mapper: object, _connection: object, row: AuditLog) -> None:
    """The one default for ``audit_log.sandbox_mode``: whether test mode is on.

    The column keeps its name; it records test mode
    (:func:`~meho_backplane.yolo_mode.yolo_mode_active`) in every row
    written from now on. A row that an older release wrote keeps its
    value: whether the old sandbox mode was on. Runs for every
    ``AuditLog`` row the ORM inserts. A writer that set the
    mark itself keeps its value (none does today; the writer inventory
    test checks that).
    """
    if row.sandbox_mode is None:
        row.sandbox_mode = yolo_mode_active()
