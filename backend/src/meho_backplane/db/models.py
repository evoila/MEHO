# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: single Base.metadata ORM module — Alembic autogenerate
# reads target_metadata = Base.metadata from this one file; splitting it forks
# the schema graph. Splitting is out of scope for a feature task.

"""SQLAlchemy 2.x ORM models for the backplane database.

The module exposes the declarative :class:`Base` that every model
inherits from, plus :class:`AuditLog` (v0.1), :class:`Tenant`
(v0.2 / G0.1), and :class:`Target` (v0.2 / G0.3). The metadata
object on :data:`Base.metadata` is what :mod:`meho_backplane.alembic.env`
imports as ``target_metadata`` so ``alembic revision --autogenerate``
can diff the model graph against the live schema.

Type-correct ``Mapped[...]`` annotations are non-negotiable per
SQLAlchemy 2.x: the typed-mapped pattern is what gives mypy real
column types instead of ``Any`` and what lets ``DeclarativeBase``
build the column metadata without a separate ``__table_args__`` /
``Column(...)`` recital.

Schema decisions for :class:`Tenant`:

* ``id`` — UUID primary key. Same portable :class:`Uuid` shape the
  audit-log uses; PG production gets a ``gen_random_uuid()``
  server-default via the migration, the ORM falls back to
  ``default=uuid.uuid4`` for the SQLite dev/test driver and for
  out-of-band inserts.
* ``slug`` — Text NOT NULL UNIQUE. The operator-facing identifier
  (``tenant-a``, ``customer-a``); used in URLs, log lines,
  audit displays. Uniqueness is enforced **exclusively** by the
  named ``tenant_slug_idx`` b-tree index (declared
  ``unique=True``); the column itself omits ``unique=True`` so
  PostgreSQL does not auto-create a duplicate unique index next
  to the named one. The named index gives later migrations a
  stable identifier to reference.
* ``name`` — Text NOT NULL. Free-form display label
  (e.g. "Tenant A"); not constrained or indexed.
* ``created_at`` — ``timestamptz``. PG-side ``now()`` server
  default via the migration; the ORM also declares
  ``default=lambda: datetime.now(UTC)`` so SQLite dev/test paths
  populate the column without relying on the dialect.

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

Schema decisions for :class:`Target`:

* ``id`` — UUID primary key. Same portable :class:`Uuid` shape.
* ``tenant_id`` — UUID NOT NULL. Every target belongs to exactly one
  tenant. No FK clause in v0.2 (same soft-FK discipline as
  ``audit_log.tenant_id``); the G0.3 CRUD layer enforces referential
  integrity at the application layer until a tightening migration
  adds the FK.
* ``name`` — Text NOT NULL. Human-readable handle within the tenant.
  Uniqueness enforced by the named ``targets_tenant_name_idx``
  (partial unique b-tree on ``(tenant_id, name)``
  ``WHERE deleted_at IS NULL`` — live rows only, so a soft-deleted
  tombstone frees the name for re-use; migration ``0072`` / #2874).
* ``aliases`` — JSON/TEXT[], nullable. Secondary names for the target
  (DNS aliases, legacy hostnames). Stored as native ``TEXT[]`` on
  PostgreSQL (GIN-indexed for containment queries) and as a JSON
  array on SQLite (no native ARRAY type; GIN index skipped there).
  Portable via ``JSON().with_variant(PG_ARRAY(Text), "postgresql")``.
* ``product`` — Text NOT NULL. Product family identifier
  (e.g. ``kubernetes``, ``ssh``). Indexed with ``tenant_id`` via
  ``targets_tenant_product_idx`` for "list targets by product"
  queries.
* ``host`` — Text NOT NULL. Connection hostname or IP address.
* ``port`` — Integer, nullable. Defaults to the product's standard
  port at the connection layer; NULL means "use default".
* ``fqdn`` — Text, nullable. Fully-qualified domain name when it
  differs from ``host`` (e.g. service mesh names).
* ``secret_ref`` — Text, nullable. Vault path for credentials
  (populated by the G0.3 credential-binding layer, not T1).
* ``auth_model`` — Text NOT NULL DEFAULT ``'shared_service_account'``.
  How the agent authenticates to this target. Extensible via string
  values; the default covers the v0.2 SSA pattern.
* ``vpn_required`` — Boolean NOT NULL DEFAULT ``false``. Whether the
  agent must establish a VPN tunnel before connecting.
* ``verify_tls`` — Boolean NOT NULL DEFAULT ``true``. Whether connector
  dispatch verifies the target's TLS certificate chain. Default-secure;
  setting it ``false`` is the audited per-target opt-out for
  self-signed / internal-CA appliances (the dispatch wiring that
  consumes it lands in #1781). Added by migration ``0044`` with
  ``server_default=true`` so pre-#1780 rows backfill to the secure
  state.
* ``tls_ca_pin`` — Text, nullable. Per-target CA-trust pin: a PEM
  string carrying the CA / cert the connector must trust for this
  target while keeping ``CERT_REQUIRED`` + hostname verification ON
  (``ssl.SSLContext.load_verify_locations(cadata=...)``, the secure
  govc-thumbprint pattern). ``NULL`` (the default) means "no pin".
  The secure supersession of ``verify_tls=false`` and mutually
  exclusive with it (enforced at the API layer). Added by migration
  ``0045``; nullable, so the add-column is safe on a populated table
  with no backfill. The dispatch path that consumes it lands in #1784.
* ``tls_server_name`` — Text, nullable. Per-target TLS SNI /
  certificate-verification hostname, decoupled from ``host`` (the TCP
  connect address + wire ``Host:`` header). ``NULL`` (the default)
  means "derive the SNI / verify name from ``host`` as today". When
  set, dispatch keeps ``base_url=https://<host>`` (connect + ``Host`` =
  IP) and threads ``extensions={"sni_hostname": <name>}`` so the cert
  is verified against the override name -- letting an operator keep
  ``verify_tls=true`` + a cert-CN-pinned FQDN while sending
  ``Host: <IP>`` (the config a cert-CN-pinning appliance accepts).
  Orthogonal to ``verify_tls`` / ``tls_ca_pin`` (no mutual exclusion).
  Added by migration ``0050``; nullable, so the add-column is safe on a
  populated table. The dispatch path that consumes it lands in #2002.
* ``extras`` — JSON NOT NULL DEFAULT ``{}``. JSONB on PostgreSQL
  (binary, GIN-friendly), generic JSON on SQLite. Escape hatch for
  per-product structured data without DDL changes.
* ``notes`` — Text, nullable. Free-form operator notes.
* ``fingerprint`` — JSON nullable. Cached
  :class:`~meho_backplane.connectors.schemas.FingerprintResult` from
  the last successful probe (vendor / product / version / build /
  reachable / probed_at / probe_method / extras). ``NULL`` until first
  probe; populated by the probe route via
  :meth:`~meho_backplane.connectors.base.Connector.fingerprint`. The
  G0.6 resolver reads this column to pick a connector implementation
  without re-probing the live target. Added by migration ``0009``.
* ``preferred_impl_id`` — Text nullable. Operator override for the
  G0.6 resolver's tie-break ladder (#393): when multiple connector
  impls advertise overlapping ``(product, version)`` ranges, the
  resolver consults this column first and falls back to
  :attr:`~meho_backplane.connectors.base.Connector.priority` only when
  ``preferred_impl_id`` is ``NULL``. Plain text in v0.2 — same soft-FK
  discipline as ``product`` (matched against the in-process connector
  registry). Added by migration ``0009``.
* ``created_at`` / ``updated_at`` — ``timestamptz`` NOT NULL.
  PG-side ``now()`` server default via the migration; the ORM also
  declares ``default=lambda: datetime.now(UTC)`` for SQLite dev/test.
  The CRUD layer is responsible for updating ``updated_at`` on every
  write; no trigger is installed in v0.2 (added by convention in the
  application layer).

Indexes on :class:`Target`:

* ``targets_tenant_name_idx`` — partial unique b-tree on
  ``(tenant_id, name)`` ``WHERE deleted_at IS NULL`` — enforces the
  one-*live*-name-per-tenant invariant. Soft-deleted tombstones are
  excluded so a deleted name can be re-registered (migration ``0072``,
  #2874); a live duplicate still collides.
* ``targets_tenant_product_idx`` — b-tree on ``(tenant_id, product)``
  — drives the "list targets by product in tenant" query.
* ``targets_aliases_gin_idx`` — GIN on ``aliases`` (PostgreSQL only).
  Enables ``@>`` / ``&&`` array-containment queries for alias lookups.
  Declared on the model; the migration skips it on non-PG dialects.

References
----------
* https://docs.sqlalchemy.org/en/20/orm/declarative_styles.html
* https://docs.sqlalchemy.org/en/20/dialects/postgresql.html#postgresql-data-types
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from types import MappingProxyType
from typing import Final, cast, get_args

import sqlalchemy as sa
from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import ARRAY as PG_ARRAY
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator, TypeEngine

# The set-wide five-state check vocabulary is declared exactly once, in
# #2504's assertion spec module (:mod:`meho_backplane.checks.assertions`).
# The ``sensor`` table's ``last_state`` CHECK is drift-guarded against
# it in :mod:`tests.test_db_sensor`; ``db.models`` never re-declares the
# enum. The import is safe against a cycle: the ``checks`` package is
# dependency-pure (stdlib + pydantic + itself) and never imports ``db``.
from meho_backplane.caller_kinds import CALLER_KINDS
from meho_backplane.checks.assertions import CheckState
from meho_backplane.yolo_mode import yolo_mode_active

__all__ = [
    "AUDIT_EVENT_CLASSES",
    "AUDIT_LOG_CLIENT_AZP",
    "EVENT_OUTBOX_NOTIFY_CHANNEL",
    "KB_REVISION_ORIGINS",
    "KIND_SLUG_MAX_LENGTH",
    "KIND_SLUG_MIN_LENGTH",
    "KIND_SLUG_PATTERN",
    "KIND_SLUG_RE",
    "SOURCE_SCOPE_GLOBAL",
    "SOURCE_SCOPE_PATTERN",
    "WELL_KNOWN_NODE_KINDS",
    "AgentRun",
    "AgentRunStatus",
    "AgentRunTrigger",
    "AuditEventClass",
    "AuditLog",
    "Base",
    "BroadcastOverride",
    "BudgetWindowKind",
    "ConventionHistoryChangeKind",
    "DispatchTrace",
    "DispatchTraceSpan",
    "Document",
    "EndpointDescriptor",
    "EventOutbox",
    "GraphEdge",
    "GraphEdgeHistory",
    "GraphEdgeKind",
    "GraphHistoryChangeKind",
    "GraphNode",
    "GraphNodeHistory",
    "GraphNodeIdentity",
    "IdentityBudget",
    "IngestedAuthProfile",
    "KbRevision",
    "OperationGroup",
    "RequestUsageEvent",
    "RunbookRun",
    "RunbookRunStepState",
    "RunbookTemplate",
    "SpecProvenance",
    "Target",
    "Tenant",
    "TenantConvention",
    "TenantConventionHistory",
    "WebSession",
    "is_valid_kind_slug",
]


#: PostgreSQL ``LISTEN/NOTIFY`` channel name the event-outbox drain
#: loop subscribes to, and the same channel the writer ``NOTIFY``s on
#: after an outbox insert commits. The notification is a **latency
#: hint** only; the drain loop's durable guarantee comes from the
#: outbox table (G11.3-T3 #824). A dropped notification is benign --
#: the next polled tick picks the row up anyway. Channel names in PG
#: are quoted-lower-case identifiers; lowercase + underscore keeps
#: the ``LISTEN`` / ``NOTIFY`` statements quoting-free.
EVENT_OUTBOX_NOTIFY_CHANNEL: str = "event_outbox_new"


#: Portable JSON column type — :class:`JSONB` on PostgreSQL (binary
#: JSON, indexable by ``@>`` / GIN), generic :class:`JSON` (text)
#: on every other dialect including the SQLite dev/test path.
_PORTABLE_JSON: TypeEngine[dict[str, object]] = JSON().with_variant(JSONB(), "postgresql")

#: Portable ARRAY(Text) column type — native ``TEXT[]`` on PostgreSQL
#: (supports GIN-indexed containment queries); JSON array on every other
#: dialect including the SQLite dev/test path (no native ARRAY type).
_PORTABLE_ARRAY: TypeEngine[list[str]] = JSON().with_variant(PG_ARRAY(Text), "postgresql")


#: Portable 384-dimensional dense-vector column type —
#: :class:`pgvector.sqlalchemy.Vector` (``vector(384)``) on
#: PostgreSQL where the ``vector`` extension is enabled (see
#: migration ``0003``), JSON-encoded ``TEXT`` on every other dialect
#: (SQLite dev/test) via :class:`_PortableVector384`. The 384
#: dimensionality matches the ``BAAI/bge-small-en-v1.5`` model the
#: EmbeddingService in G0.4-T2 (#259) will load by default.
#:
#: The :class:`TypeDecorator` keeps the Python contract
#: ``list[float]`` on **both** dialects: on PG the pgvector adapter's
#: bind/result processors serialize ``list[float]`` ↔ ``vector(384)``
#: natively; on SQLite the decorator JSON-encodes the list on bind
#: and decodes it back on result, so the same ORM call site
#: (``Document(embedding=[0.1, 0.2, ...])``) works against the
#: dev/test driver without ``# type: ignore`` or stringified
#: placeholders. The escape hatch satisfies SQLAlchemy 2.x's typed
#: ``Mapped[list[float]]`` annotation on :attr:`Document.embedding`.
class _PortableVector384(TypeDecorator[list[float]]):
    """Dialect-portable ``vector(384)`` column with a ``list[float]`` Python contract.

    On PostgreSQL the column is the native pgvector type (via
    :meth:`with_variant`); pgvector's own bind/result processors
    handle the ``list[float]`` ↔ ``vector(384)`` round-trip. On every
    other dialect the column compiles to :class:`Text` and the
    :meth:`process_bind_param` / :meth:`process_result_value` hooks
    JSON-encode the list on the way in and decode it on the way back
    so callers see ``list[float]`` regardless of dialect.

    The decorator is :attr:`cache_ok` so SQLAlchemy's query-plan
    cache can hash it — the encoding logic is pure and parameter-
    free, so cache reuse across statements is safe.
    """

    impl = Text
    cache_ok = True

    def process_bind_param(
        self,
        value: list[float] | None,
        dialect: Dialect,
    ) -> str | None:
        if value is None:
            return None
        return json.dumps(value)

    def process_result_value(
        self,
        value: str | None,
        dialect: Dialect,
    ) -> list[float] | None:
        if value is None:
            return None
        decoded = json.loads(value)
        return [float(x) for x in decoded]


_PORTABLE_VECTOR_384: TypeEngine[list[float]] = _PortableVector384().with_variant(
    Vector(384), "postgresql"
)


class Base(DeclarativeBase):
    """Declarative base for every backplane ORM model.

    Imported by :mod:`meho_backplane.alembic.env` as
    ``target_metadata = Base.metadata`` so Alembic's
    ``--autogenerate`` flow can diff the model graph against the
    live schema. Subclasses register themselves into
    :attr:`Base.metadata` at class-definition time; nothing else
    needs to call into Alembic explicitly.
    """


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


class Tenant(Base):
    """A tenant of the meho backplane.

    Every authenticated request post-G0.1 carries a ``tenant_id``
    JWT claim that resolves to a row in this table. The slug
    (``tenant-a``, ``customer-a``) is the operator-facing
    handle; the ``id`` is the FK keystone every per-tenant feature
    (knowledge bases, memory scopes, target registries, broadcast
    streams, audit-log scoping) joins on.

    The model deliberately ships with no helper methods — tenant
    rows are write-mostly (created via the future tenants-CRUD UX
    or seeding migration) and the query patterns are simple enough
    to live at the call site.
    """

    __tablename__ = "tenant"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Uniqueness is enforced exclusively by the named ``tenant_slug_idx``
    # below (declared ``unique=True``). Setting ``unique=True`` on the
    # column too would prompt PostgreSQL to auto-create a second unique
    # index alongside the named one — two structurally identical b-tree
    # indexes maintained on every insert/update of ``tenant`` for zero
    # benefit. One named unique b-tree is enough; later migrations and
    # operators reference it by stable name.
    slug: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # Opt-in per-tenant policy flag for the #3133 dispatch-time announce
    # gate. Boolean NOT NULL DEFAULT ``false`` -- OFF by default. When
    # ``True`` the dispatcher rejects a caution-or-higher write-class op
    # that lacks an active announce claim (read through the cache-aware,
    # fail-open resolver in
    # :mod:`meho_backplane.broadcast.announce_gate`). A first-class typed
    # column -- the structured per-tenant policy store the boolean belongs
    # in, deliberately not the free-form ``tenant_conventions`` Markdown.
    # ``server_default=false`` in migration ``0077`` backfills pre-#3133
    # rows so the ``NOT NULL`` add-column is safe on a populated table.
    announce_gate_enabled: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Per-tenant dispatch flight-recorder capture default (#3212, F1 of
    # ``docs/decisions/dispatch-flight-recorder.md``). Boolean NOT NULL
    # DEFAULT ``false`` -- OFF by default, following the
    # ``announce_gate_enabled`` precedent exactly (there is no "lab-class"
    # marker in the schema; a lab-class tenant is one an operator flips this
    # flag ON for at seeding / tenant administration). Read per-dispatch by
    # the cache-aware, fail-open resolver in
    # :mod:`meho_backplane.flight_recorder.config`; a per-target override
    # (:attr:`Target.flight_recorder_capture`) takes precedence, and the
    # global :attr:`~meho_backplane.settings.Settings.flight_recorder_enabled`
    # kill switch overrides everything. ``server_default=false`` in migration
    # ``0085`` backfills pre-#3212 rows so the ``NOT NULL`` add-column is safe
    # on a populated table. No index -- read by primary-key lookup on a cache
    # miss, never a filter predicate.
    flight_recorder_enabled: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Per-tenant flight-recorder trace retention override in days (#3212, F4).
    # NULL -> use the global default
    # (:attr:`~meho_backplane.settings.Settings.flight_recorder_retention_days_default`,
    # 7 days); a lab-class tenant is configured with ``14`` at seeding. The
    # window is resolved at trace-write time and stamped onto
    # :attr:`DispatchTrace.expires_at`, so the retention reaper is a portable
    # ``WHERE expires_at < now()`` sweep and a later config change re-windows
    # only newly-written traces (debugging exhaust, not a record of account).
    # Nullable so the add-column is safe on a populated table.
    flight_recorder_retention_days: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )
    # Per-tenant gate for the *agent* flight-recorder read surface (#3216, F5
    # of ``docs/decisions/dispatch-flight-recorder.md`` -- the operator
    # override that makes traces agent-readable through the narrow-waist
    # result-handle idiom). **Tri-state**, mirroring the
    # :attr:`Target.flight_recorder_capture` override shape:
    #
    # * ``None`` (default) -- inherit the per-tenant capture default
    #   (:attr:`flight_recorder_enabled`). This is what makes the gate "follow
    #   the F1 default (lab-on)": a lab-class tenant with capture ON exposes
    #   traces to agents by default, no second flag to set.
    # * ``True`` -- force agent-readable ON.
    # * ``False`` -- force agent-readable OFF while the operator plane keeps
    #   full access. The independent gate-off the F5 override requires:
    #   withhold traces from agents without turning capture (and thus operator
    #   visibility) off.
    #
    # Resolved by :func:`meho_backplane.flight_recorder.config.should_expose_to_agent`
    # (cache-aware, fail-open to "no agent exposure"). Nullable, so migration
    # ``0087`` needs no backfill. No index -- read by primary-key lookup on a
    # cache miss, never a filter predicate.
    flight_recorder_agent_readable: Mapped[bool | None] = mapped_column(
        sa.Boolean(),
        nullable=True,
        default=None,
    )
    # Per-tenant mail-recipient allowlist (#3499). A **narrowing** override on
    # top of the deployment-level ``MAIL_RECIPIENT_ALLOWLIST`` instance floor
    # (:mod:`meho_backplane.connectors.mail.allowlist`), evaluated in the
    # ``mail.send`` dispatch handler before the transport's instance screen.
    # Tri-state, but on a Text column rather than a Boolean:
    #
    # * ``NULL`` (default) -- **inherit**: no per-tenant narrowing; the
    #   instance floor alone governs this tenant's dispatched ``mail.send``.
    # * ``""`` (empty string) -- **deny**: the tenant's parsed allowlist is
    #   empty, so every dispatched ``mail.send`` for this tenant is refused
    #   (same inverted-default "empty ⇒ inert" semantics as the instance
    #   floor). This is the shared-instance containment lever: an untrusted
    #   tenant can be pinned to no mail while other tenants keep alert mail.
    # * a comma-separated address/domain string -- the recipients permitted
    #   for this tenant, still intersected with the instance floor at the
    #   transport (a tenant can only narrow, never widen past the floor).
    #
    # Read per dispatch by the cache-aware resolver in
    # :mod:`meho_backplane.connectors.mail.tenant_policy` (fail-**closed** to
    # deny on a read error, the opposite direction from the flight-recorder
    # resolver's fail-open: this is a delivery-authorization decision, so doubt
    # reduces exposure). The checks notifier's direct-import
    # ``transport.send_email`` path is not tenant-dispatched and keeps only the
    # instance floor. Nullable, so migration ``0101`` needs no backfill. No
    # index -- read by primary-key lookup on a cache miss, never a filter.
    mail_recipient_allowlist: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # Per-tenant prices for agent models that MEHO's own price table
    # (``MODEL_PRICING``) does not know, for example an open model on a
    # model server the tenant runs itself (#5853). A map from model id to
    # ``{"input": "<USD>", "output": "<USD>"}`` per million tokens; the
    # prices are decimal strings, so no float rounding gets in. ``NULL``
    # means no prices. Read and written through
    # :mod:`meho_backplane.operations.tenant_model_prices`. A model in
    # ``MODEL_PRICING`` always keeps that price. Nullable, so migration
    # ``0138`` needs no backfill.
    agent_model_prices: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Tenant setting of the run approval (#4126). ``True`` lets a run
    # approval list a target kind (a product, for example ``vcenter``) in
    # place of one target, so targets the run registers itself are covered.
    # ``False`` (default): every entry names one target or no target.
    # ``server_default=false`` in migration ``0143`` backfills existing rows.
    run_approval_target_kinds_enabled: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Where the tenant keeps its lessons (#5976): the key of one docs
    # collection, the tenant's wiki loaded into a knowledge index.
    # ``search_knowledge`` and ``meho kb search`` also search it, and
    # ``add_to_knowledge`` says the lesson goes there as a candidate page
    # (:mod:`meho_backplane.kb.wiki_search`). ``NULL`` (default): lessons
    # live in MEHO only, as before. Nullable, so migration ``0150`` needs
    # no backfill.
    knowledge_wiki_collection: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "tenant_slug_idx",
            "slug",
            unique=True,
            postgresql_using="btree",
        ),
    )


class Document(Base):
    """A retrievable per-tenant document with a dense embedding.

    Shared between G4 (#215, knowledge layer) and G5 (#216, memory
    layer): both ingestion paths write rows here via the
    ``index_document`` helper landed by G0.4-T3 (#260), and the
    ``retrieve`` helper landed by T4 (#261) reads them back through
    hybrid BM25 + cosine RRF. The substrate stays one table, one
    embedding pipeline, one retrieval implementation — splitting it
    across G4 and G5 would fork the model-choice decision and double
    the embedding-compute cost.

    Schema decisions for :class:`Document`:

    * ``id`` — UUID primary key. Same portable :class:`Uuid` shape
      the chassis tables use; PG production gets a
      ``gen_random_uuid()`` server default via migration ``0003``,
      the ORM falls back to ``default=uuid.uuid4`` on SQLite.
    * ``tenant_id`` — UUID NOT NULL with a real ``REFERENCES
      tenant(id)`` FK constraint. Unlike :attr:`AuditLog.tenant_id`
      (chassis-era rows with no real tenant to point at; FK deferred
      to v0.2.next backfill), :class:`Document` is a brand-new table
      with no pre-existing rows and a clean downgrade that drops the
      whole table — there is no backfill or cascade decision to defer.
      Enforcing the FK at the DB layer is the cheapest point to make
      the ownership invariant unbreakable: ``index_document`` (T3)
      cannot silently insert orphan rows for a typo'd / deleted /
      replayed tenant id, and corpus poisoning via a malformed
      contextvar surfaces as an :class:`IntegrityError` at insert
      time instead of as an unreachable row at retrieval time. NOT
      NULL because every document is owned by exactly one tenant and
      tenant-scoped queries are the only retrieval path.
    * ``source`` — Text NOT NULL. Origin namespace (``"kb"``,
      ``"memory"``, ``"docs-sidecar"``, future). One namespace per
      consuming Goal so cross-source filtering is a single column
      lookup, indexed via the composite uniqueness constraint
      together with ``tenant_id`` and ``source_id``.
    * ``source_id`` — Text NOT NULL. The per-source natural-key
      identifier (kb slug, memory file path, etc.). Stored as text
      so different consumers can keep their own identifier
      conventions without a schema change.
    * ``kind`` — Text NOT NULL. Per-source classification
      (``"kb-entry"``, ``"kb-index"``, ``"memory-user"``,
      ``"memory-tenant"``, future). Enables retrieval filters that
      narrow within a source — e.g. ``retrieve(source="memory",
      kind="memory-user")``. Free-form text so consumers add new
      kinds without DDL.
    * ``body`` — Text NOT NULL. The document text — what BM25
      searches, what the embedding is computed from. Stored as-is
      (no chunking in v0.2; chunked retrieval is a v0.2.next
      decision per the Initiative body).
    * ``body_hash`` — Text NOT NULL. SHA-256 hex digest of
      :attr:`body` for change-detection. The ``index_document``
      helper (T3) compares the incoming hash against the existing
      row's and short-circuits the embed step when they match; this
      is the cost optimisation that makes ``meho kb refresh``
      against an unchanged corpus essentially free. Indexed by
      ``documents_body_hash_idx`` so the lookup is a btree probe.
    * ``tokens`` — Integer, nullable. Rough token count populated
      during indexing for budget-tracking by future agent flows
      (G4 + G5 will fill it in via a heuristic, replaceable by
      ``tiktoken`` once we have a model dependency). NULL means
      "not yet estimated"; not a load-bearing retrieval signal.
    * ``embedding`` — :class:`Vector(384)` on PG (via the
      pgvector adapter), :class:`Text` on SQLite (via
      ``with_variant``). NOT NULL — every document must have an
      embedding for cosine retrieval to work; the
      ``index_document`` helper computes one synchronously before
      committing.
    * ``doc_metadata`` (SQL column ``metadata``) — Portable
      :class:`JSON` → :class:`JSONB`, NOT NULL DEFAULT ``{}``.
      Forward-compat escape hatch the same shape
      :attr:`AuditLog.payload` uses. The Python attribute is
      ``doc_metadata`` because ``metadata`` is reserved on
      :class:`DeclarativeBase` (it's the table-registry attribute);
      :func:`mapped_column` carries the SQL column name explicitly
      so the table-side identifier matches the migration verbatim.
    * ``created_at`` / ``updated_at`` — ``timestamptz`` with PG
      server defaults of ``now()`` and ORM-side
      ``default=lambda: datetime.now(UTC)``. ``updated_at`` also
      sets ``onupdate=lambda: datetime.now(UTC)`` so ORM UPDATEs
      bump the timestamp; raw-SQL UPDATEs against PG do not fire
      this hook, which is acceptable in v0.2 because the
      substrate's only writer is the ORM-backed
      :func:`index_document` helper.

    Indexes:

    * ``documents_tenant_source_id_idx`` — unique composite btree on
      ``(tenant_id, source, source_id)``. The natural-key upsert
      target for :func:`index_document`. Uniqueness is enforced
      exclusively by this named index (no per-column ``unique=True``)
      so PG does not auto-create a redundant duplicate.
    * ``documents_body_hash_idx`` — btree on ``body_hash``.
      Cost-optimisation lookup for the unchanged-body short-circuit
      during refresh.
    * ``documents_body_fts_idx`` (PG only) — GIN over
      ``to_tsvector('english', body)``. Powers the BM25 half of
      hybrid retrieval. Declared in migration ``0003`` via raw SQL
      because Alembic has no clean API for expression-based GIN
      indexes; intentionally **not** in :attr:`__table_args__`
      because declaring it would force SQLite to attempt creation
      and fail.
    * ``documents_embedding_idx`` (PG only) — IVFFlat over
      ``embedding`` with ``vector_cosine_ops`` and ``lists = 100``.
      Powers the cosine half of hybrid retrieval. Same migration-
      only handling as the FTS index for the same reason. The
      ``lists = 100`` parameter targets ~10k-document corpora per
      pgvector's recommendation; v0.2.next may switch to HNSW once
      G4 ships corpus-recall numbers.

    The model deliberately ships with no helper methods — read /
    write paths live in :mod:`meho_backplane.retrieval` (landed by
    G0.4 sibling Tasks T2-T5). The ORM class is a pure data shape.
    """

    __tablename__ = "documents"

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
    source: Mapped[str] = mapped_column(Text, nullable=False)
    source_id: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    body_hash: Mapped[str] = mapped_column(Text, nullable=False)
    tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    embedding: Mapped[list[float]] = mapped_column(_PORTABLE_VECTOR_384, nullable=False)
    # ``metadata`` is reserved on :class:`DeclarativeBase` (the
    # table-registry attribute). The Python attribute is
    # ``doc_metadata``; the SQL column name carried as the first
    # positional argument to :func:`mapped_column` keeps the
    # migration's column identifier (``metadata``) authoritative on
    # the table side.
    doc_metadata: Mapped[dict[str, object]] = mapped_column(
        "metadata",
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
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
            "documents_tenant_source_id_idx",
            "tenant_id",
            "source",
            "source_id",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "documents_body_hash_idx",
            "body_hash",
            postgresql_using="btree",
        ),
    )


#: Closed set for :attr:`KbRevision.origin`. ``write`` rows were stored
#: by a kb write. ``backfill-current`` rows were copied from the current
#: kb entry by migration ``0110``; they are not historical versions.
KB_REVISION_ORIGINS: tuple[str, ...] = ("write", "backfill-current")


class KbRevision(Base):
    """One retained, immutable body of a kb entry.

    The :class:`Document` row with ``source="kb"`` stays the latest
    head: it is what search and ``meho://kb/{slug}`` read, and a new
    body overwrites it. Each time a kb write changes the body, the
    service also adds one row here in the same transaction. The row
    is never updated, so an older body stays readable by its revision
    id after the head moves on. It ends only when the entry is
    deleted (explicit delete, or a cascade from the ``documents`` row).

    Columns:

    * ``id`` -- the revision UUID used in
      ``meho://kb/id/{entry}/revision/{revision}``.
    * ``tenant_id`` -- owning tenant; every read filters on it.
    * ``entry_id`` -- the ``documents.id`` of the kb entry (the entry
      UUID). ``ON DELETE CASCADE`` so no revision outlives its entry.
    * ``revision_number`` -- 1, 2, 3, ... per entry. The highest number
      is the current revision. Unique per entry.
    * ``body`` / ``body_hash`` -- the stored text and its SHA-256 hex.
    * ``provenance`` -- the provenance block of the write (see
      :mod:`meho_backplane.kb.provenance`); ``None`` when not recorded.
    * ``origin`` -- one of :data:`KB_REVISION_ORIGINS`.
    * ``embedding_model`` / ``chunker_version`` -- which embedding
      model and chunking rule indexed this body. ``None`` on backfill
      rows, because the migration cannot know them.
    * ``entry_metadata`` -- the entry's metadata (the header) as of this
      revision. A change to the body or to the metadata adds a
      revision, so one revision id names one exact state of the entry.
      ``None`` on rows stored before this column existed.
    * ``created_at`` -- when the revision was stored.
    """

    __tablename__ = "kb_revision"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    entry_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
    )
    revision_number: Mapped[int] = mapped_column(Integer, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    body_hash: Mapped[str] = mapped_column(Text, nullable=False)
    # ``none_as_null`` stores ``None`` as SQL ``NULL``, matching migration 0110.
    provenance: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
    )
    origin: Mapped[str] = mapped_column(Text, nullable=False)
    embedding_model: Mapped[str | None] = mapped_column(Text, nullable=True)
    chunker_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    entry_metadata: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True).with_variant(JSONB(none_as_null=True), "postgresql"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "kb_revision_entry_number_idx",
            "entry_id",
            "revision_number",
            unique=True,
        ),
        sa.CheckConstraint(
            "origin IN ('write', 'backfill-current')",
            name="ck_kb_revision_origin",
        ),
    )


class MemoryRevision(Base):
    """One retained version of a memory entry (body and metadata).

    The :class:`Document` row with ``source="memory"`` stays the latest
    head. Each time a memory write changes the body or the metadata, the
    service adds one row here. A row is never updated. Rows go with the
    entry: ``ON DELETE CASCADE``, and the memory delete paths remove them
    explicitly (SQLite does not enforce the foreign key).

    ``revision_number`` counts 1, 2, 3, ... per entry and is unique per
    entry. ``written_by_sub`` is the OIDC ``sub`` of the writer, or
    ``None`` when the write had no principal.
    """

    __tablename__ = "memory_revision"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    entry_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
    )
    revision_number: Mapped[int] = mapped_column(Integer, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    doc_metadata: Mapped[dict[str, object]] = mapped_column(
        "metadata",
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
    )
    written_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "memory_revision_entry_number_idx",
            "entry_id",
            "revision_number",
            unique=True,
        ),
    )


class LessonRetrieval(Base):
    """One knowledge or memory entry that a search or recall gave to an agent session.

    The weekly knowledge upkeep (:mod:`meho_backplane.lessons.upkeep`) and
    the learning numbers of ``meho audit reflex``
    (:mod:`meho_backplane.lessons.metrics`) read these rows. A row is
    written only for a call that has a session id, because only a session
    can later show that the entry was used.

    * ``tenant_id`` -- the tenant of the session that searched.
    * ``store`` -- ``"kb"`` or ``"memory"``.
    * ``entry_id`` -- the ``documents.id`` of the entry. No foreign key:
      the row stays when the entry is deleted, so the numbers of the past
      do not change.
    * ``entry_tenant_id`` -- the tenant that owns the entry (another
      tenant for a shared knowledge entry).
    * ``status`` -- the header ``status`` of the entry at that moment, or
      ``None``.
    * ``expired`` -- whether the entry's ``expires_at`` had passed at that
      moment.
    * ``channel`` -- how the entry reached the session: ``"search"`` (a
      search tool returned it) or ``"recall"`` (MEHO showed it before an
      operation).
    """

    __tablename__ = "lesson_retrieval"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    store: Mapped[str] = mapped_column(Text, nullable=False)
    entry_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    entry_tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    agent_session_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str | None] = mapped_column(Text, nullable=True)
    expired: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    channel: Mapped[str] = mapped_column(
        Text, nullable=False, default="search", server_default=sa.text("'search'")
    )

    __table_args__ = (
        Index("lesson_retrieval_tenant_time_idx", "tenant_id", "retrieved_at"),
        Index("lesson_retrieval_entry_idx", "entry_id"),
    )


class Target(Base):
    """A registered endpoint that MEHO agents may connect to.

    Per-tenant registry of SSH hosts, Kubernetes API servers, and
    other endpoints the governance layer mediates access to. The
    G0.3 CRUD layer (Tasks T2+) provisions these rows; the G0.3
    policy layer (Tasks T3+) evaluates them against operator
    permissions before yielding connection coordinates to an agent.

    ``tenant_id`` is NOT NULL — every target belongs to exactly one
    tenant. No FK to ``tenant.id`` in v0.2 by the same soft-FK
    discipline as ``audit_log.tenant_id``; the application layer
    enforces referential integrity at insert time until a tightening
    migration adds the FK.

    ``name`` is unique among *live* rows within a tenant (enforced by
    the named ``targets_tenant_name_idx`` partial unique b-tree,
    ``WHERE deleted_at IS NULL``). Operators reference targets by name
    in CLI commands and policy rules; the UUID is the stable
    cross-system identifier.

    ``aliases`` stores secondary names (DNS aliases, legacy hostnames)
    as a native ``TEXT[]`` on PostgreSQL (GIN-indexed for containment
    queries) and as a JSON array on SQLite. NULL means no aliases.

    ``extras`` is the forward-compat escape hatch for per-product
    structured fields that don't yet have first-class columns. v0.2
    always writes ``{}``; later tasks can write product-specific dicts.
    """

    __tablename__ = "targets"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NOT NULL — every target belongs to exactly one tenant.
    # No FK clause in v0.2; application layer enforces integrity.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    # NOT NULL; empty list means no aliases. TEXT[] on PG, JSON array on SQLite.
    # Using [] (never NULL) avoids NULL vs empty ambiguity and simplifies
    # = ANY(aliases) queries on PG.
    aliases: Mapped[list[str]] = mapped_column(
        _PORTABLE_ARRAY,
        nullable=False,
        default=list,
    )
    product: Mapped[str] = mapped_column(Text, nullable=False)
    # Operator-asserted product version, e.g. ``"9.0"``, ``"1.x"``.
    # Nullable so a fresh target without out-of-band version knowledge
    # can still be created and probed; once the probe succeeds the
    # authoritative ``fingerprint.version`` takes precedence at resolver
    # time (see
    # :func:`~meho_backplane.connectors.resolver.resolve_target_version`).
    # G0.15-T6 (#1215) ships this column to break the chicken-and-egg
    # the v0.7.0 dogfood surfaced (RDC #753, signal 6): every typed
    # connector except K8s required ``fingerprint.version`` to resolve,
    # but the probe needed the resolver to find a connector first. The
    # column is the operator-driven entry point; the wildcard
    # registrations fanned out to every typed connector in the same
    # PR are the always-resolvable fallback. Added by migration
    # ``0032``.
    version: Mapped[str | None] = mapped_column(Text, nullable=True)
    host: Mapped[str] = mapped_column(Text, nullable=False)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fqdn: Mapped[str | None] = mapped_column(Text, nullable=True)
    secret_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    auth_model: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="shared_service_account",
    )
    vpn_required: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
    )
    # Whether connector dispatch verifies the target's TLS certificate
    # chain. Default-secure (``True``); ``False`` is the audited
    # per-target opt-out for self-signed / internal-CA appliances. This
    # column only *stores* the flag -- the dispatch path that reads it
    # (passing ``verify=<insecure SSLContext>`` to the pooled httpx
    # client) lands in #1781. ``server_default=true`` in migration
    # ``0044`` backfills pre-#1780 rows to the secure state so the
    # ``NOT NULL`` add-column is safe on a populated table.
    verify_tls: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=True,
        server_default=sa.true(),
    )
    # Per-target CA-trust pin: a PEM string carrying the CA / cert the
    # connector must trust for *this* target, on top of the global
    # ``SSL_CERT_FILE`` bundle. ``NULL`` (the default) means "no pin --
    # verify against the global bundle only". When set, dispatch builds a
    # context with ``ssl.SSLContext.load_verify_locations(cadata=<pem>)``
    # which keeps ``CERT_REQUIRED`` + ``check_hostname`` ON (the secure
    # govc-thumbprint pattern, #1784), so the chain + hostname are still
    # enforced -- against the pinned CA. This is the secure supersession
    # of ``verify_tls=false``: the two are mutually exclusive (a pin makes
    # the insecure opt-out unnecessary), enforced at the API layer. Added
    # by migration ``0045``; nullable, so the add-column is safe on a
    # populated table with no backfill (existing rows read back ``NULL`` =
    # unpinned). The dispatch path that consumes it lives in
    # :mod:`meho_backplane.connectors.adapters.http`.
    tls_ca_pin: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Per-target TLS SNI / certificate-verification hostname, decoupled
    # from ``host`` (the TCP connect address + wire ``Host:`` header).
    # ``NULL`` (the default) means "derive the SNI / verify name from
    # ``host`` as today", so existing rows keep their behaviour
    # byte-identical. When set, dispatch keeps ``base_url=https://<host>``
    # (connect + ``Host`` = the IP a cert-CN-pinning appliance accepts)
    # and threads ``request(..., extensions={"sni_hostname": <name>})``
    # so httpcore drives ``server_hostname`` from the override -- the TLS
    # handshake offers it as SNI and verifies the presented cert's
    # CN/SAN against it. This lets an operator keep ``verify_tls=true``
    # (and optionally ``tls_ca_pin``) while routing ``Host: <IP>``,
    # instead of dropping to the insecure ``verify_tls=false`` to dodge a
    # hostname mismatch (#2002). Orthogonal to ``verify_tls`` /
    # ``tls_ca_pin`` -- it moves the verification *name*, not the trust
    # material or the verify on/off switch -- so there is no mutually
    # exclusive combination to reject. Added by migration ``0050``;
    # nullable, so the add-column is safe on a populated table with no
    # backfill. The dispatch path that consumes it lives in
    # :mod:`meho_backplane.connectors.adapters.http`.
    tls_server_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Per-target secret field names (#3711): ``{connector_field: source_field}``.
    # When a connector reads field ``X`` from the target's secret, the
    # credential reader returns the secret's ``map.get(X, X)`` field instead.
    # Field names only, never a value. ``NULL`` means no map. Added by
    # migration ``0128``; nullable, so no backfill.
    secret_field_map: Mapped[dict[str, str] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    extras: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Cached :class:`FingerprintResult` from the last successful probe.
    # NULL until first probe; the probe route persists
    # ``FingerprintResult.model_dump(mode='json')`` here. Added by
    # migration ``0009``. JSONB on PG, generic JSON (text) on SQLite.
    fingerprint: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Operator override for the G0.6 resolver's tie-break ladder when
    # multiple connector impls advertise overlapping ``(product, version)``
    # ranges. Soft-FK to ``Connector.impl_id`` (no real FK in v0.2 — the
    # registry is in-process). Added by migration ``0009``.
    preferred_impl_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Per-target dispatch flight-recorder capture override (#3212, F1 of
    # ``docs/decisions/dispatch-flight-recorder.md``). Tri-state:
    # ``NULL`` -> inherit the tenant default (:attr:`Tenant.flight_recorder_enabled`);
    # ``True`` -> force capture ON for this target regardless of the tenant
    # default; ``False`` -> force capture OFF. This is the "per-target override
    # in both directions" F1 requires. A first-class typed column (not a key in
    # :attr:`extras`) because the tri-state is a machine-read policy field, and
    # resolution precedence (per-target > per-tenant > global default) is
    # documented on :mod:`meho_backplane.flight_recorder.config`, mirroring the
    # :class:`BroadcastOverride` precedence shape. Nullable so the add-column is
    # safe on a populated table.
    flight_recorder_capture: Mapped[bool | None] = mapped_column(
        sa.Boolean(),
        nullable=True,
        default=None,
    )
    # The "high risk" mark and who set it: ``meho`` (MEHO found its own
    # component) or ``admin``. A target change never sets or clears it; the
    # register and change paths only add it
    # (:mod:`meho_backplane.targets.high_risk`). Added by migration ``0199``.
    high_risk: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    high_risk_source: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # When a person last changed the target (create or update). A probe does
    # not move it. Every MEHO process drops the sign-ins it keeps for the
    # target when this value changes; ``updated_at`` also moves on each probe,
    # so it cannot be that signal. ``NULL`` on a row from before migration
    # ``0170`` is backfilled from ``updated_at``.
    connection_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=lambda: datetime.now(UTC),
    )
    # Soft-delete timestamp. NULL → live row; non-NULL → wall-clock
    # time of the DELETE call. Written by ``DELETE /api/v1/targets/{name}``
    # (G0.14-T4 #1145); never rewritten. Every read path
    # (:func:`~meho_backplane.targets.resolver.resolve_target`, the
    # list endpoint, the dispatcher) filters
    # ``WHERE deleted_at IS NULL`` so a soft-deleted target is
    # invisible to the resolver while staying queryable from the
    # ``audit_log.target_id`` soft-FK (which would otherwise dangle).
    # Added by migration ``0028``.
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        # Partial unique index: matches migration 0072's
        # op.create_index(..., unique=True, postgresql_where/sqlite_where).
        # The ``WHERE deleted_at IS NULL`` predicate scopes uniqueness to
        # live rows so a soft-deleted tombstone (migration 0029) no longer
        # occupies the name slot -- DELETE + POST of the same name now
        # succeeds while a live duplicate still collides (#2874). Using
        # Index rather than UniqueConstraint avoids Alembic autogenerate
        # drift (autogenerate sees constraint vs index as different objects);
        # the postgresql_where / sqlite_where pair keeps the predicate
        # matched on both dialects so autogenerate stays clean.
        Index(
            "targets_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
            postgresql_where=sa.text("deleted_at IS NULL"),
            sqlite_where=sa.text("deleted_at IS NULL"),
        ),
        Index(
            "targets_tenant_product_idx",
            "tenant_id",
            "product",
            postgresql_using="btree",
        ),
        Index(
            "targets_aliases_gin_idx",
            "aliases",
            postgresql_using="gin",
        ),
        sa.CheckConstraint(
            "auth_model IN ('impersonation', 'shared_service_account', 'per_user')",
            name="ck_targets_auth_model",
        ),
        sa.CheckConstraint(
            "high_risk_source IS NULL OR high_risk_source IN ('meho', 'admin')",
            name="ck_targets_high_risk_source",
        ),
    )


class OperationGroup(Base):
    """A named grouping of operations within one connector implementation.

    Initiative #388 (G0.6) substrate. Every row carries an
    LLM-summarised ``when_to_use`` blurb that the
    ``list_operation_groups`` meta-tool (T8 #399) returns verbatim so
    the agent can pick the right group before calling
    ``search_operations`` against it. Examples per connector:
    ``k8s/1.x`` → ``workload`` / ``inventory`` / ``network``;
    ``vault/1.x`` → ``kv`` / ``sys`` / ``auth``.

    ``tenant_id`` is NULL for built-in / global groups (shipped by spec
    ingestion at G0.7 or by typed connectors at register-time) and
    populated for tenant-curated groups. No FK to ``tenant.id`` in
    v0.2 — same soft-FK discipline as ``audit_log.tenant_id``.

    Uniqueness is enforced by **two partial unique indexes** rather
    than a single composite UNIQUE because SQL's NULL != NULL
    semantics mean a single ``UNIQUE (tenant_id, product, version,
    impl_id, group_key)`` constraint would not catch duplicate
    built-in rows. Migration ``0005`` documents the pattern; the same
    split applies to :class:`EndpointDescriptor`.

    ``review_status`` is a bounded enum enforced via a DB-layer CHECK
    (``'staged'`` → freshly ingested, awaiting operator review;
    ``'enabled'`` → live for dispatch; ``'disabled'`` → hidden from
    retrieval). Portable enum-shape across PG + SQLite — see
    :class:`Target.auth_model` for the precedent.

    The model deliberately ships with no helper methods — population
    happens via T4's ``register_typed_operation()`` and G0.7's
    ingestion pipeline; queries land at the dispatcher and the
    meta-tools (T5 / T8).
    """

    __tablename__ = "operation_group"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NULL → built-in/global group; non-null → tenant-curated.
    # No FK clause in v0.2 by soft-FK discipline.
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    product: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    impl_id: Mapped[str] = mapped_column(Text, nullable=False)
    group_key: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    when_to_use: Mapped[str] = mapped_column(Text, nullable=False)
    # SHA-256 hex of the ``when_to_use`` MEHO's code last wrote (#4332).
    # NULL for texts from spec ingestion and for rows MEHO cannot prove it
    # wrote. A row whose text still matches this hash gets the new code
    # text at start-up; an operator edit breaks the match and is kept.
    code_text_hash: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    review_status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="staged",
    )
    # Who confirmed the nine attributes of every imported operation of the
    # group (a person's ``sub``, or ``pack:<product>/<version>`` for a pack's
    # catalog entry), and when. NULL in both: nobody confirmed the group. No
    # decision reads them. See ``docs/codebase/spec-ingestion.md``.
    attributes_confirmed_by: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    attributes_confirmed_at: Mapped[datetime | None] = mapped_column(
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
        # Partial unique on (product, version, impl_id, group_key) for
        # built-in/global rows. WHERE clause emitted by SQLAlchemy on
        # both dialects via the postgresql_where / sqlite_where pair.
        Index(
            "operation_group_global_idx",
            "product",
            "version",
            "impl_id",
            "group_key",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NULL"),
            sqlite_where=sa.text("tenant_id IS NULL"),
        ),
        # Partial unique on (tenant_id, product, version, impl_id,
        # group_key) for tenant-scoped rows.
        Index(
            "operation_group_tenant_idx",
            "tenant_id",
            "product",
            "version",
            "impl_id",
            "group_key",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NOT NULL"),
            sqlite_where=sa.text("tenant_id IS NOT NULL"),
        ),
        sa.CheckConstraint(
            "review_status IN ('staged', 'enabled', 'disabled')",
            name="ck_operation_group_review_status",
        ),
    )


class DocCollection(Base):
    """A named documentation corpus an agent can search (collections-as-data).

    Initiative #1548 (G4.6 Doc-collection catalogue), Task #1550 (T1)
    substrate. One row per corpus (e.g. ``vmware``). This table is the
    docs analogue of :class:`Target` — ``list_targets`` answers "what
    infra can I act on?", ``list_doc_collections`` (T4 #1553) answers
    "what docs can I search?". The registry is **authoritative for
    identity + backend binding** (operator-set); the liveness fields
    (``doc_count`` / ``last_ingested_at`` / ``readiness``) are
    probe-written from the backend (T6 #1555) — the same data split
    ``targets`` rows + ``Target.fingerprint`` use.

    ``tenant_id`` is NULL for global / shared collections (available to
    every tenant) and populated for tenant-curated collections, the
    NULLABLE-tenant idiom :class:`OperationGroup` established. No FK to
    ``tenant.id`` in v0.x by the same soft-FK discipline as
    ``audit_log.tenant_id``.

    Uniqueness on ``collection_key`` is enforced by **two partial unique
    indexes** rather than a single composite UNIQUE because SQL's
    NULL != NULL semantics mean a single ``UNIQUE (tenant_id,
    collection_key)`` would not catch two global rows sharing a
    ``collection_key``. The split lets a global ``vmware`` row and a
    tenant-curated ``vmware`` row coexist (the resolver prefers the
    tenant row); see :class:`OperationGroup` for the precedent.

    ``backend`` is the ``{type, ref}`` routing record the T2 (#1551)
    backend-agnostic search router resolves server-side — the backend
    (``vertex-rag`` / a self-hosted store) never appears in a request or
    response. Operator-set; never probe-written.

    ``status`` is a bounded enum enforced via a DB-layer CHECK
    (``'provisioning'`` → registered, corpus not yet answerable;
    ``'ready'`` → live for search; ``'rebuilding'`` → a managed-RAG
    index rebuild is in flight; ``'disabled'`` → hidden from the
    catalogue). Portable enum-shape across PG + SQLite — see
    :attr:`OperationGroup.review_status` for the precedent. T3 (#1552)
    fails typed against a not-``ready`` collection; the ``readiness``
    JSON column lands here (NULL until T6's probe writes it) so that
    typed failure has somewhere to read its detail from.

    ``when_to_use`` mirrors :attr:`OperationGroup.when_to_use`: a blurb
    ``list_doc_collections`` returns verbatim so an agent can pick the
    right collection *before* searching.

    ``extras`` is the forward-compat escape hatch for per-collection
    structured fields without first-class columns; v1 writes ``{}``.

    The model ships with no helper methods — population is operator-
    managed seed for v1 (no create/import API until a collection needs
    one); read paths land at the resolver (this task) and the
    catalogue / search tools (T3 / T4).
    """

    __tablename__ = "doc_collections"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NULL → global/shared collection (every tenant sees it); non-null →
    # tenant-curated. No FK clause by soft-FK discipline.
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Stable operator-chosen id, e.g. ``"vmware"``. The binary routing +
    # entitlement key the agent passes as ``collection=<key>`` (#1548).
    collection_key: Mapped[str] = mapped_column(Text, nullable=False)
    vendor: Mapped[str] = mapped_column(Text, nullable=False)
    # Products the corpus covers, e.g. ``["vsphere", "nsx"]``. TEXT[] on
    # PG (GIN-indexable containment), JSON array on SQLite. NOT NULL with
    # an empty-list default to avoid NULL vs [] ambiguity (Target.aliases
    # precedent).
    products: Mapped[list[str]] = mapped_column(
        _PORTABLE_ARRAY,
        nullable=False,
        default=list,
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Agent-facing "pick this collection when…" blurb. Mirrors
    # OperationGroup.when_to_use; surfaced verbatim by list_doc_collections
    # (T4) and the initialize.instructions catalogue band.
    when_to_use: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Operator-set ``{type, ref}`` backend routing record (the T2 router
    # key). JSONB on PG, generic JSON (text) on SQLite. NOT NULL with no
    # default — every collection must bind to exactly one backend, so a
    # writer has to supply ``{type, ref}`` explicitly. Unlike
    # ``products`` / ``extras`` / ``readiness`` (where empty is a valid
    # state), an empty ``backend`` is a routing-broken row, so there is
    # no silent ``{}`` fallback at the ORM or migration layer.
    backend: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="provisioning",
    )
    # Probe-written liveness (T6 #1555). NULL until the first probe.
    last_ingested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    doc_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Probe-written readiness detail (T6 #1555); the column lands here so
    # T3 (#1552) can fail typed against a not-ready collection. NULL until
    # the first probe writes it. JSONB on PG, generic JSON on SQLite.
    readiness: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    extras: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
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
        # Partial unique on (collection_key) for global rows. The WHERE
        # clause is emitted on both dialects via the postgresql_where /
        # sqlite_where pair (OperationGroup precedent).
        Index(
            "doc_collections_global_idx",
            "collection_key",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NULL"),
            sqlite_where=sa.text("tenant_id IS NULL"),
        ),
        # Partial unique on (tenant_id, collection_key) for tenant rows.
        Index(
            "doc_collections_tenant_idx",
            "tenant_id",
            "collection_key",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NOT NULL"),
            sqlite_where=sa.text("tenant_id IS NOT NULL"),
        ),
        sa.CheckConstraint(
            "status IN ('provisioning', 'ready', 'rebuilding', 'disabled')",
            name="ck_doc_collections_status",
        ),
    )


class EndpointDescriptor(Base):
    """A single operation an agent can dispatch through the G0.6 substrate.

    Initiative #388 (G0.6) substrate. One row per
    (product, version, impl_id, op_id) — covers every operation the
    dispatcher (T5 #396) might route to, regardless of whether the
    operation was auto-derived from an OpenAPI spec (G0.7,
    ``source_kind='ingested'``), hand-coded into a typed connector
    (G3.x via T4 ``register_typed_operation()``,
    ``source_kind='typed'``), or authored as a composite
    (``source_kind='composite'`` with ``handler_ref`` pointing at a
    Python function that calls ``dispatch(...)`` recursively).

    ``op_id`` is the connector-side natural key. Examples:

    * Ingested HTTP — ``"GET:/repos/{owner}/{repo}/issues"`` (method + path).
    * Typed — ``"vault.kv.read"`` / ``"k8s.pod.list"`` (dotted handle).
    * Composite — ``"gh.composite.repo_create"`` (dotted handle).

    The ``method`` / ``path`` columns are populated for ingested rows
    and NULL for typed/composite; ``handler_ref`` (a Python dotted
    path) is populated for typed/composite and NULL for ingested. The
    dispatcher (T5) branches on ``source_kind`` to know which fields
    to consult.

    ``parameter_schema`` and ``response_schema`` are JSON Schema 2020-12
    documents (OpenAPI 3.1-compatible). The dispatcher validates
    inbound params against ``parameter_schema`` before routing; T4's
    helper and G0.7's ingestion populate both columns from the
    upstream source.

    ``safety_level`` + ``requires_approval`` are the policy-gate
    hooks. ``safety_level='safe'`` operations execute under the
    default-allow policy (v0.2); ``'caution'`` and ``'dangerous'``
    flow through G7 / G10 policy logic once those Goals land.
    ``'destructive'`` is the fourth, most-restrictive tier (#3183):
    an operator-assigned floor for delete-shaped ops that is
    denied for agent principals, parked for service principals, and
    never minted to a satellite — excluded by default at every gate.
    ``requires_approval=true`` (independent of ``safety_level``)
    forces the dispatcher to write an audit row in
    ``status='pending'`` and wait for an operator decision before
    executing.

    ``llm_instructions`` carries per-op agent guidance (when to call,
    parameter collection hints, response interpretation tips). The
    field is JSON-shaped because consumers will want structured
    sub-fields (``"when_to_call"`` / ``"parameter_hints"`` /
    ``"output_format"``) without a schema change.

    ``embedding`` is :class:`pgvector.sqlalchemy.Vector(384)` on PG
    via the ``with_variant`` override, JSON-encoded :class:`Text` on
    SQLite via the shared :class:`_PortableVector384` decorator. Same
    dim (384) as :attr:`Document.embedding` — the agent's hybrid
    retrieval index (T8's ``search_operations``) shares the embedding
    pipeline G0.4 already set up. Nullable on both dialects because
    T1 ships the column shape only; T4 populates it before the row
    is dispatchable for retrieval.

    ``custom_description`` / ``custom_notes`` are operator-authored
    overrides applied at G0.7 ingest-review time. The ingestion
    pipeline writes ``description`` and ``summary`` verbatim from the
    upstream spec; the reviewer's customisation lives in
    ``custom_*`` so the original source-of-truth values stay
    auditable.

    Schema decisions for :class:`EndpointDescriptor`:

    * ``id`` — UUID primary key. Same portable :class:`Uuid` shape
      every other model uses.
    * ``tenant_id`` — UUID nullable. NULL → built-in/global op;
      non-null → tenant-scoped (composite owned by one tenant). No
      FK to ``tenant.id`` in v0.2 by soft-FK discipline.
    * ``group_id`` — UUID nullable with a real ``REFERENCES
      operation_group(id) ON DELETE SET NULL`` FK. Group-less
      descriptors stay dispatchable when their group is deleted; the
      operator's admin UI can re-group them later. See migration
      ``0005`` docstring for the cascade rationale.
    * Bounded enums (``source_kind``, ``safety_level``) — TEXT NOT
      NULL with DB-layer ``CHECK (column IN (...))`` constraints
      enforced by migration ``0005``. Same portable pattern
      :class:`Target.auth_model` uses.

    Indexes on :class:`EndpointDescriptor`:

    * Two partial unique indexes on
      ``(product, version, impl_id, op_id)`` — one ``WHERE
      tenant_id IS NULL`` for built-in rows, one ``WHERE
      tenant_id IS NOT NULL`` including ``tenant_id`` in the key
      for tenant-scoped rows. See :class:`OperationGroup` for the
      rationale on the partial-index split.
    * ``endpoint_descriptor_lookup_idx`` — b-tree on
      ``(product, version, impl_id, group_id, is_enabled)``. Drives
      "list every enabled op in group X for connector
      (product, version, impl_id)" queries from the dispatcher and
      the ``search_operations`` meta-tool.
    * ``endpoint_descriptor_bm25_idx`` (PG only) — GIN over
      ``to_tsvector('english', coalesce(summary, '') || ' ' ||
      coalesce(description, ''))``. Powers the BM25 half of
      ``search_operations``'s hybrid retrieval. Its twin
      ``endpoint_descriptor_bm25_custom_idx`` (migration ``0148``) is
      GIN over the same text with ``nullif(custom_description, '')``
      in place of ``description``; the keyword query uses it while the
      ``AGENT_READS_CUSTOM_DESCRIPTION`` switch is on. Declared in
      migration ``0005`` via raw SQL because Alembic has no clean
      API for expression-based GIN; intentionally **not** in
      :attr:`__table_args__` because declaring it would force
      SQLite to attempt creation and fail.
    * ``endpoint_descriptor_embedding_idx`` (PG only) — IVFFlat over
      ``embedding`` with ``vector_cosine_ops`` and ``lists = 100``.
      Same migration-only handling as the FTS index. The meaning
      half of ``search_operations`` does not use it: that query is an
      exact search over the rows of one connector (#7642).

    The model deliberately ships with no helper methods — write
    paths are T4 (``register_typed_operation()``) and G0.7
    (ingestion), read paths are T5 (dispatcher) and T8 (meta-tools).
    """

    __tablename__ = "endpoint_descriptor"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    product: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    impl_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    source_kind: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str | None] = mapped_column(Text, nullable=True)
    path: Mapped[str | None] = mapped_column(Text, nullable=True)
    handler_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # FK with ON DELETE SET NULL — see model docstring.
    group_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        ForeignKey("operation_group.id", ondelete="SET NULL"),
        nullable=True,
        default=None,
    )
    tags: Mapped[list[str]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=list,
    )
    parameter_schema: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    response_schema: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    llm_instructions: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    safety_level: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="safe",
    )
    requires_approval: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
    )
    #: Not a column. ``True`` on the row of one call that sets a parameter
    #: marked "wait when set"
    #: (:func:`~meho_backplane.operations.wait_when_set.raise_descriptor_for_params`).
    #: Then no standing grant and no run
    #: approval clears a call: a person approves each one.
    policy_always_wait = False
    #: Not a column. ``True`` on the row of one call whose params make it a
    #: call that writes or makes a credential
    #: (:func:`~meho_backplane.op_classes.declare_credential_check`). Then the
    #: call waits for a person, and no standing grant, no agent grant and no
    #: run approval covers it.
    credential_call = False
    #: Not columns. The category, the labels and the classification entry
    #: that set them (``rule_ref``). No call reads the classification of a
    #: stored policy file, so they keep these empty values.
    policy_category = cast("str | None", None)
    policy_install_category = cast("str | None", None)
    policy_labels = cast(Mapping[str, str], MappingProxyType({}))
    policy_rule_ref = cast("str | None", None)
    #: Not a column. On a row that ``apply_effective_policy`` returned, the
    #: schema a call is checked against: a parameter whose switch is off
    #: accepts no value there (``operations/switch_params.py``).
    #: ``parameter_schema`` is then the shown schema, without it.
    parameter_check_schema = cast("dict[str, object] | None", None)
    #: Not columns. The code's own risk level and approval flag (from the
    #: code or the import), kept by ``apply_effective_policy`` and
    #: ``apply_step_policy`` before they set the effective values. ``None``
    #: on a row they did not return: its own columns hold the code's values.
    code_safety_level = cast("str | None", None)
    code_requires_approval = cast("bool | None", None)
    #: Not a column. The stored parameter schema, kept by the same two steps
    #: before a switch hides a field from ``parameter_schema``. ``None`` on a
    #: row they did not return: ``parameter_schema`` is then the stored one.
    code_parameter_schema = cast("dict[str, object] | None", None)
    is_enabled: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=True,
    )
    # #3102: the stored ``parameter_schema`` failed the standalone-
    # resolution check (a schema-position ``$ref`` does not resolve as a
    # JSON Pointer within the stored document), so dispatch returns
    # ``invalid_op_schema`` for every call until the descriptor is
    # repaired. Set by migration ``0076``'s one-time detect pass over
    # rows ingested before #3095's component bundling; cleared by the
    # ingest upsert (``operations/ingest/_upsert.py``) whenever a fresh
    # parse rewrites ``parameter_schema`` — the parser's
    # ``_assert_parameter_schema_standalone`` lint guarantees every
    # newly written schema self-resolves. The remedy is a same-spec
    # re-ingest, which repairs in place (``is_enabled`` / ``group_id`` /
    # operator curation are untouched by the upsert's update branches).
    needs_reingest: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
    )
    # Nullable on both dialects — T1 ships the column shape only;
    # T4 populates it before the descriptor is dispatchable for
    # retrieval. Round-trips as list[float] via _PORTABLE_VECTOR_384
    # (JSON-encoded Text on SQLite, native vector(384) on PG).
    embedding: Mapped[list[float] | None] = mapped_column(
        _PORTABLE_VECTOR_384,
        nullable=True,
        default=None,
    )
    custom_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    custom_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # #5321: the fields an admin edited on a typed or composite op
    # (``custom_description``, ``llm_instructions``). Typed registration
    # at every start leaves these fields as they are. NULL means none.
    admin_edited_fields: Mapped[list[str] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # #5037: the connector package that wrote this row at start. NULL means
    # the op is built into MEHO (or ingested). When the package is not
    # installed, discovery hides the row and dispatch refuses it with
    # ``connector_package_not_installed``. The row and the operator's
    # settings on it stay, so they come back with the package. See
    # ``docs/codebase/connector-packages.md``.
    owner_package: Mapped[str | None] = mapped_column(Text, nullable=True)
    # #6485: the class a connector's safety floor gave to an ingested op
    # (``credential_read`` or ``write``). NULL means none: the class comes
    # from the op id. Stored on the row so every process applies it, also
    # after a restart.
    op_class: Mapped[str | None] = mapped_column(Text, nullable=True)
    # #6959: two facts from the op's own definition in code
    # (``register_typed_operation`` / ``register_composite_operation``).
    # ``hard_to_undo`` is ``deletes``, ``stops`` or ``overwrites`` when a call
    # can do that and no later call of the same connector undoes it; NULL
    # means no. ``changes_rights`` is true when a call gives or takes rights,
    # a login or an access policy in the target; NULL means "not declared".
    # Ingested ops leave both NULL. See ``docs/codebase/policy-classification.md``.
    hard_to_undo: Mapped[str | None] = mapped_column(Text, nullable=True)
    changes_rights: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True)
    # Two more facts from the op's own definition in code. ``effect`` is
    # ``read`` (a call changes nothing in the target and nothing in MEHO's
    # stores) or ``change``. ``deletes`` is true when a call removes an
    # object, an entry or a membership. NULL means "not declared". A
    # confirmed group of an import stores the facts on its rows. The rule of
    # a change (``role_floors.asks_for_change``) reads ``effect``: the Reader
    # check and the read-only check of an MCP profile both use it.
    effect: Mapped[str | None] = mapped_column(Text, nullable=True)
    deletes: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True)
    # Four more yes/no facts from the op's own definition in code: no later
    # call brings the old state back, the target runs code the caller gives,
    # a call can turn off a safeguard, a call stops or moves running work.
    # NULL means "not declared". No rule reads them yet. Ingested ops leave
    # all four NULL.
    cannot_be_undone: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True)
    runs_caller_code: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True)
    turns_off_safeguard: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True)
    interrupts_service: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True)
    # Two more facts from the op's own definition in code: the kind of
    # credential a call handles (``none``, ``read``, ``mint``, ``write`` or
    # ``use``), and whether a parameter is an address that MEHO or the target
    # connects to. NULL means "not declared". Imported ops leave both NULL:
    # for them the op class and the parameter schema give these two facts.
    credential: Mapped[str | None] = mapped_column(Text, nullable=True)
    caller_address: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True)
    # The import's own decision that an imported op deletes: the verb is
    # ``DELETE``, or a delete name is in the ``operationId`` or the path. Each
    # import writes it. NULL for a row written before the column existed, and
    # for typed ops. Only the attribute suggestion reads it.
    deletes_at_import: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True)
    # The catalog version whose safety rules the import used, for example
    # ``9.0`` for a row imported under the label ``9.0.2`` (#8129). Each
    # import writes it. NULL when the product has no catalog row, for typed
    # ops, and for a row written before the column existed.
    rules_version: Mapped[str | None] = mapped_column(Text, nullable=True)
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
            "endpoint_descriptor_global_idx",
            "product",
            "version",
            "impl_id",
            "op_id",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NULL"),
            sqlite_where=sa.text("tenant_id IS NULL"),
        ),
        Index(
            "endpoint_descriptor_tenant_idx",
            "tenant_id",
            "product",
            "version",
            "impl_id",
            "op_id",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NOT NULL"),
            sqlite_where=sa.text("tenant_id IS NOT NULL"),
        ),
        Index(
            "endpoint_descriptor_lookup_idx",
            "product",
            "version",
            "impl_id",
            "group_id",
            "is_enabled",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            "source_kind IN ('ingested', 'typed', 'composite')",
            name="ck_endpoint_descriptor_source_kind",
        ),
        sa.CheckConstraint(
            "safety_level IN ('safe', 'caution', 'dangerous', 'destructive')",
            name="ck_endpoint_descriptor_safety_level",
        ),
        sa.CheckConstraint(
            "hard_to_undo IN ('deletes', 'stops', 'overwrites')",
            name="ck_endpoint_descriptor_hard_to_undo",
        ),
        sa.CheckConstraint(
            "effect IN ('read', 'change')",
            name="ck_endpoint_descriptor_effect",
        ),
        sa.CheckConstraint(
            "credential IN ('none', 'read', 'mint', 'write', 'use')",
            name="ck_endpoint_descriptor_credential",
        ),
    )


class OperationPolicyOverride(Base):
    """An operator's stricter risk level or approval flag for one operation (#4711).

    The value in code (typed operations) or in the API description
    (ingested operations) stays on :class:`EndpointDescriptor`. The
    operator's choice lives here, in its own row, so a start (typed
    registration) or a new ingest never overwrites it. Calls, previews,
    search and the approval check use the stricter of the two; see
    :mod:`meho_backplane.operations.op_policy`.

    ``tenant_id`` is the scope: a tenant UUID for a tenant admin's change
    (it applies to that tenant only), ``NULL`` for a platform admin's
    change (it applies to the whole install). The row is keyed on the
    operation's name ``(product, version, impl_id, op_id)``, not on a
    descriptor id, so it survives a re-ingest that deletes and re-creates
    descriptor rows.

    ``safety_level`` ``NULL`` means "no risk level change in this scope".
    ``requires_approval`` ``True`` means "require approval", ``False``
    means "a platform admin turned approval off" (only allowed with a
    ``reason``, never for a destructive operation), ``NULL`` means "no
    change". A row with both fields ``NULL`` and no category or labels is
    deleted.

    ``category`` and ``labels`` classify this one operation (the most
    specific classification level). They are data: no call reads them; see
    :mod:`meho_backplane.policy.classification`. ``labels`` is a map of
    free ``key=value`` text, kept apart from the code's ``tags``.
    """

    __tablename__ = "operation_policy_override"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    product: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    impl_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    safety_level: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    requires_approval: Mapped[bool | None] = mapped_column(
        sa.Boolean(), nullable=True, default=None
    )
    reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    category: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    labels: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON, nullable=True, default=None
    )
    set_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    set_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "operation_policy_override_install_idx",
            "product",
            "version",
            "impl_id",
            "op_id",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NULL"),
            sqlite_where=sa.text("tenant_id IS NULL"),
        ),
        Index(
            "operation_policy_override_tenant_idx",
            "tenant_id",
            "product",
            "version",
            "impl_id",
            "op_id",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NOT NULL"),
            sqlite_where=sa.text("tenant_id IS NOT NULL"),
        ),
        sa.CheckConstraint(
            "safety_level IS NULL OR safety_level IN "
            "('safe', 'caution', 'dangerous', 'destructive')",
            name="ck_operation_policy_override_safety_level",
        ),
    )


class TenantPolicy(Base):
    """The stored classification policy of one tenant, or of the whole install.

    One row per scope: ``tenant_id`` is a tenant UUID for a tenant's
    policy and ``NULL`` for the install's. ``document`` holds the
    ``taxonomy`` (the categories and the default category) and the
    ``classifications`` (category, labels, risk level and "always wait"
    for connectors, operation groups and operations, matched by pattern).
    The install's taxonomy is the one category list; a tenant's taxonomy
    only adds categories for that tenant.

    The classification part is data: no call reads it; see
    :mod:`meho_backplane.policy.classification`. The policy file import
    writes whole documents here; a single classification edit changes one
    entry.
    """

    __tablename__ = "tenant_policy"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    document: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)
    set_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    set_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "tenant_policy_install_idx",
            sa.text("(tenant_id IS NULL)"),
            unique=True,
            postgresql_where=sa.text("tenant_id IS NULL"),
            sqlite_where=sa.text("tenant_id IS NULL"),
        ),
        Index(
            "tenant_policy_tenant_idx",
            "tenant_id",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NOT NULL"),
            sqlite_where=sa.text("tenant_id IS NOT NULL"),
        ),
    )


class PolicyRevision(Base):
    """One imported policy file (``meho policy import``).

    ``tenant_id`` is the tenant, or ``NULL`` for the install's policy.
    ``file_text`` is the file as sent, ``document`` the stored policy after
    the import, and ``diff`` what the import changed. The service only adds
    rows; when a scope has more than 20, the oldest go
    (:mod:`meho_backplane.policy.service`).
    """

    __tablename__ = "policy_revision"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    imported_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    approved_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    file_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    file_text: Mapped[str] = mapped_column(Text, nullable=False)
    document: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)
    diff: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)

    __table_args__ = (Index("policy_revision_tenant_ts_idx", "tenant_id", "ts"),)


class TenantOperationSetting(Base):
    """One tenant's own on/off choice for one built-in operation (#5029).

    A built-in :class:`EndpointDescriptor` row (``tenant_id IS NULL``) is
    shared by every tenant, so its ``is_enabled`` flag is the install
    default. A row here lets one tenant turn that operation on or off for
    itself only. No row means the tenant uses the install default.

    The row is keyed on the operation's natural key
    ``(product, version, impl_id, op_id)``, not on the descriptor ``id``.
    Start-up registration and spec ingest only write ``endpoint_descriptor``
    rows, so a restart or an update never changes this table.

    Only built-in operations get a row. A connector the tenant imported for
    itself has its own descriptor rows, and their ``is_enabled`` flag is
    the switch. Dispatch, ``search_operations``, ``list_operation_groups``
    and the console read the effective value through
    :func:`meho_backplane.operations._lookup.enabled_for_tenant_clause`.

    ``tenant_id`` is a soft reference, no FK, the same discipline as
    :attr:`EndpointDescriptor.tenant_id`.
    """

    __tablename__ = "tenant_operation_setting"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    product: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    impl_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(sa.Boolean(), nullable=False)
    set_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    set_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id",
            "product",
            "version",
            "impl_id",
            "op_id",
            name="uq_tenant_operation_setting_op",
        ),
    )


class SpecProvenance(Base):
    """One row per accepted spec ingest — durable, non-spoofable provenance.

    A single spec fans out to hundreds of :class:`EndpointDescriptor`
    rows, so provenance lives at the spec level rather than as per-row
    columns (#2291). Before this table the only per-row provenance was
    the spoofable ``spec:<uri>`` tag: an operator's hand-mutated inline
    upload labelled with a vendor's ``https`` URL persisted identically
    to a genuine fetch of that URL, so nothing downstream could tell a
    vendor artifact from a mutation.

    Columns:

    * ``uri`` — the stored form of the source
      (:func:`~meho_backplane.operations.ingest.spec_address.stored_spec_address`):
      a label as typed, or a web address without its name and password,
      query and fragment, with a mark in their place. It is *not* a trust
      signal on its own; ``origin`` + ``sha256`` are.
    * ``sha256`` — hex digest over the **raw spec bytes** (fetched body
      or uploaded content), computed at the ``_load_spec_bytes`` trust
      boundary before any YAML/JSON decode. Different content under the
      same ``uri`` changes this digest.
    * ``origin`` — how the bytes reached the backplane:
      ``fetched`` (https GET), ``inline`` (operator-uploaded content),
      or ``shipped`` (MEHO-authored catalog package data). This is the
      fetched-vs-inline bit that was never persisted before.
    * ``operator_sub`` — the ingesting operator's subject claim
      (nullable for boot-time shipped ingests with no operator).
    * ``ingested_at`` — UTC time the provenance row was last written;
      refreshed on re-ingest so it tracks the latest accepted ingest.

    Scope mirrors :class:`EndpointDescriptor`: ``tenant_id IS NULL`` is
    a built-in/global ingest, non-null is tenant-scoped. The natural key
    is ``(tenant_id, product, version, impl_id, uri)`` enforced by two
    partial unique indexes (NULL != NULL under SQL UNIQUE, so global and
    tenant rows need separate partial indexes — same shape the
    descriptor table uses). Re-ingesting the same spec under the same
    key updates the row in place (new ``sha256`` + ``ingested_at``)
    rather than accumulating duplicates.
    """

    __tablename__ = "spec_provenance"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    product: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    impl_id: Mapped[str] = mapped_column(Text, nullable=False)
    uri: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(Text, nullable=False)
    origin: Mapped[str] = mapped_column(Text, nullable=False)
    operator_sub: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "spec_provenance_global_idx",
            "product",
            "version",
            "impl_id",
            "uri",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NULL"),
            sqlite_where=sa.text("tenant_id IS NULL"),
        ),
        Index(
            "spec_provenance_tenant_idx",
            "tenant_id",
            "product",
            "version",
            "impl_id",
            "uri",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NOT NULL"),
            sqlite_where=sa.text("tenant_id IS NOT NULL"),
        ),
        sa.CheckConstraint(
            "origin IN ('fetched', 'inline', 'shipped')",
            name="ck_spec_provenance_origin",
        ),
    )


class IngestedAuthProfile(Base):
    """The login type an operator chose when ingesting a connector (#5016).

    ``meho connector ingest --auth-scheme <name>`` builds a
    :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector` from
    the chosen login type and registers it in the in-memory connector
    table. This row saves that choice so every start of the backplane (and
    every replica) can build the same class again
    (:func:`~meho_backplane.operations.ingest.ingest_auth_store.restore_ingested_profiled_connectors`).
    Without it the connector has no class after a restart and every call
    fails with ``no_connector``.

    Only the choice is stored: the named scheme and the secret field
    **names**. Never secret values, and no free-form login config.

    One row per connector scope: ``(tenant_id, product, version,
    impl_id)``, with ``tenant_id IS NULL`` for a built-in connector. Two
    partial unique indexes enforce it, the same shape as
    :class:`SpecProvenance`. A re-ingest with a login type replaces the
    row. A connector delete removes it.
    """

    __tablename__ = "ingested_auth_profile"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    product: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    impl_id: Mapped[str] = mapped_column(Text, nullable=False)
    auth_scheme: Mapped[str] = mapped_column(Text, nullable=False)
    secret_fields: Mapped[list[str]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False
    )
    operator_sub: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "ingested_auth_profile_global_idx",
            "product",
            "version",
            "impl_id",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NULL"),
            sqlite_where=sa.text("tenant_id IS NULL"),
        ),
        Index(
            "ingested_auth_profile_tenant_idx",
            "tenant_id",
            "product",
            "version",
            "impl_id",
            unique=True,
            postgresql_where=sa.text("tenant_id IS NOT NULL"),
            sqlite_where=sa.text("tenant_id IS NOT NULL"),
        ),
    )


#: Slug grammar for :attr:`GraphNode.kind` / :attr:`GraphEdge.kind` --
#: the open-vocabulary contract Initiative #2533 (T1 #2534) replaces the
#: closed IN-list CHECKs with. Lowercase alphanumeric runs joined by
#: single ``.`` / ``_`` / ``-`` separators; no leading / trailing /
#: doubled separators. Full validation (pattern + length) lives in
#: Python at every write boundary (:mod:`meho_backplane.topology.nodes`,
#: :mod:`meho_backplane.topology.annotate`, the REST body models, the
#: MCP inputSchemas); the DB layer keeps only the portable minimal
#: shape CHECK below (length bounds + lowercase) because regex CHECKs
#: are not portable across PostgreSQL and the SQLite unit suite.
KIND_SLUG_PATTERN: Final[str] = r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$"

#: Length bounds for a kind slug. Mirrored in migration ``0063``'s
#: shape CHECK and in every boundary schema (Pydantic
#: ``StringConstraints``, MCP ``minLength`` / ``maxLength``).
KIND_SLUG_MIN_LENGTH: Final[int] = 2
KIND_SLUG_MAX_LENGTH: Final[int] = 63

#: Compiled form of :data:`KIND_SLUG_PATTERN` for the Python-side
#: validators. Module-level so the write paths don't recompile per call.
KIND_SLUG_RE: Final[re.Pattern[str]] = re.compile(KIND_SLUG_PATTERN)


def is_valid_kind_slug(kind: str) -> bool:
    """Return ``True`` when *kind* satisfies the open-vocabulary slug grammar.

    The single Python-side source of truth for kind validation --
    :func:`meho_backplane.topology.nodes._validate_kind` and
    :func:`meho_backplane.topology.annotate._validate_kind` both call
    this, so the node and edge paths cannot drift. Checks the length
    bounds first (the regex has no length anchor) and then the slug
    pattern.
    """
    return (
        KIND_SLUG_MIN_LENGTH <= len(kind) <= KIND_SLUG_MAX_LENGTH
        and KIND_SLUG_RE.fullmatch(kind) is not None
    )


#: Well-known :attr:`GraphNode.kind` values -- the documented core set,
#: **not** an enforced vocabulary. Initiative #2533 (T1 #2534) opened
#: the kind space: any slug matching :data:`KIND_SLUG_PATTERN` is a
#: valid node kind, and this tuple survives as the convention layer --
#: docs tables, UI filter dropdowns, and error-message suggestions all
#: source from it. Prefer a well-known kind when one fits; a novel kind
#: (``dns-record``, ``database``, ``certificate``, ...) enters the
#: graph through a normal write. Same open-set-plus-documented-core
#: pattern as Backstage's well-known relations and ServiceNow's
#: extensible CI classes.
WELL_KNOWN_NODE_KINDS: tuple[str, ...] = (
    "target",
    "vm",
    "host",
    "network",
    "datastore",
    "namespace",
    "pod",
    "service",
    "ingress",
    "node",
    "principal",
    "vault-role",
    "vault-mount",
    "volume",
)


class GraphEdgeKind(StrEnum):
    """Well-known :attr:`GraphEdge.kind` values -- the documented core set.

    Initiative #364 (G9.2) originally locked the edge-kind vocabulary at
    these ten members so the (never-shipped) v0.2.next policy-engine
    grammar would stay portable across tenants. Initiative #2533 (T1
    #2534) reversed the lock: the kind space is **open** -- any slug
    matching :data:`KIND_SLUG_PATTERN` is a valid edge kind -- and this
    enum survives as the *well-known* set, the convention layer that
    feeds docs tables, UI suggestion lists (``datalist``), and
    error-message hints. Membership is no longer enforced anywhere;
    prefer a well-known kind when one fits, and use a novel slug
    (``resolves-to``, ``same-as``, ...) when none does. The ``same-as``
    curated-edge convention for cross-system identity stitching is
    documented in :file:`docs/architecture/topology.md`.

    The four auto-discoverable kinds (refresh service writes these on
    every probe-derived edge):

    * :attr:`RUNS_ON` -- ``vm`` ``runs-on`` ``host``, ``pod`` ``runs-on``
      ``node``: the physical / scheduling host of a workload.
    * :attr:`MOUNTS` -- ``vm`` ``mounts`` ``datastore``, ``pod`` ``mounts``
      ``volume``: storage attachment.
    * :attr:`ROUTES_THROUGH` -- ``ingress`` ``routes-through`` ``service``,
      ``service`` ``routes-through`` ``pod``: network routing path.
    * :attr:`BELONGS_TO` -- ``pod`` ``belongs-to`` ``namespace``, ``vm``
      ``belongs-to`` ``host`` (logical group membership).

    The six curated-only kinds (operator-asserted via
    ``meho topology annotate``; cannot be derived from probes):

    * :attr:`AUTHENTICATES_VIA` -- principal -> identity-provider node
      (e.g. ``k8s-sa-foo`` -> ``vault-role-bar``). The canonical
      cross-system example.
    * :attr:`DEPENDS_ON` -- cross-system functional dependency (e.g.
      ``service-X`` -> ``database-Y`` where neither side knows about the
      other in its own probe output).
    * :attr:`REPLICATES_TO` -- operator-asserted replication relationship
      between two storage / database nodes.
    * :attr:`BACKED_UP_BY` -- operator-asserted backup relationship.
    * :attr:`ROUTES_VIA` -- operator-asserted network path through an
      intermediary (e.g., ``vm-A`` -> ``firewall-X`` -> ``vm-B`` when the
      probes only see point-to-point reachability).
    * :attr:`POLICY_BINDS` -- RBAC / policy attachment that crosses
      connector boundaries (e.g., ``kubernetes-namespace-prod`` ->
      ``vault-policy-prod-read``).

    Unlike the closed-enum pattern :class:`AuthModel` follows, this
    enum is **not** paired with a membership CHECK constraint --
    migration ``0063`` replaced ``ck_graph_edge_kind``'s IN-list with
    the minimal slug-shape CHECK (length bounds + lowercase), and full
    slug validation lives Python-side via :func:`is_valid_kind_slug`.
    """

    RUNS_ON = "runs-on"
    MOUNTS = "mounts"
    ROUTES_THROUGH = "routes-through"
    BELONGS_TO = "belongs-to"
    AUTHENTICATES_VIA = "authenticates-via"
    DEPENDS_ON = "depends-on"
    REPLICATES_TO = "replicates-to"
    BACKED_UP_BY = "backed-up-by"
    ROUTES_VIA = "routes-via"
    POLICY_BINDS = "policy-binds"


#: Closed enum of :attr:`GraphNode.source` / :attr:`GraphEdge.source`
#: -- ``auto`` for probe-derived rows (T3 refresh), ``curated`` for
#: operator-asserted ones (G9.2 edges; #2536 node seeds via
#: :func:`meho_backplane.topology.nodes.create_or_get_node`). Shared
#: between ``ck_graph_node_source`` (migration ``0066``) and
#: ``ck_graph_edge_source`` (migration ``0007``) so the two halves of
#: the curated-durability discipline cannot drift.
_GRAPH_SOURCES: tuple[str, ...] = ("auto", "curated")


def _ck_in(column: str, values: tuple[str, ...]) -> str:
    """Render a portable ``column IN ('a', 'b', ...)`` CHECK body."""
    return f"{column} IN ({', '.join(f"'{v}'" for v in values)})"


#: :attr:`GraphNode.source_scope` value for a node whose name means the
#: same thing for the whole tenant, whichever source reported it (#3739).
SOURCE_SCOPE_GLOBAL: Final[str] = "global"

#: The full :attr:`GraphNode.source_scope` grammar (#3739). Three forms:
#:
#: * ``global`` -- the name is tenant-wide (see :data:`SOURCE_SCOPE_GLOBAL`).
#: * ``target:<uuid>`` -- the name is only unique inside one target; the
#:   UUID is that target's ``targets.id``.
#: * ``legacy:<uuid>`` -- a pre-migration row kept apart from scoped rows;
#:   the UUID is the row's own ``graph_node.id``, so two legacy rows never
#:   collide.
#:
#: UUIDs are canonical lowercase text. ``NULL`` means "not resolved yet".
SOURCE_SCOPE_PATTERN: Final[str] = (
    r"^(?:global|(?:target|legacy):"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)


def _ck_source_scope(column: str) -> str:
    """Render the portable CHECK body for :data:`SOURCE_SCOPE_PATTERN`.

    Regex CHECKs are not portable, so the UUID form is checked in four
    portable steps: the 7-character prefix (``=`` is case-sensitive on
    both dialects, unlike SQLite ``LIKE``); the ``LIKE`` layout (length
    and hyphen positions); exactly four hyphens (``_`` in ``LIKE`` also
    matches a hyphen); and ``ltrim`` with the lowercase hex alphabet
    (anything left over is a bad character). ``substr`` / ``replace`` /
    ``ltrim`` mean the same on PostgreSQL and SQLite. Mirrored verbatim
    in migration ``0108``.
    """
    return (
        f"{column} IS NULL "
        f"OR {column} = 'global' "
        f"OR (substr({column}, 1, 7) IN ('target:', 'legacy:') "
        f"AND {column} LIKE '_______________-____-____-____-____________' "
        f"AND length(replace({column}, '-', '')) = 39 "
        f"AND ltrim(substr({column}, 8), '0123456789abcdef-') = '')"
    )


def _ck_kind_shape(column: str) -> str:
    """Render the portable minimal shape CHECK for an open kind column.

    Length bounds plus a lowercase guard -- ``length()`` and ``lower()``
    are portable across PostgreSQL 16 and SQLite, while regex CHECKs
    are not (PG's ``~`` operator has no SQLite equivalent). The full
    slug grammar (:data:`KIND_SLUG_PATTERN`) is enforced Python-side
    at every write boundary; this CHECK is the DB-layer backstop that
    keeps out-of-band inserts from landing obviously-malformed kinds.
    Mirrored verbatim in migration ``0063``.
    """
    return (
        f"length({column}) >= {KIND_SLUG_MIN_LENGTH} "
        f"AND length({column}) <= {KIND_SLUG_MAX_LENGTH} "
        f"AND {column} = lower({column})"
    )


class GraphNode(Base):
    """A node in the per-tenant topology graph.

    Initiative #363 (G9.1) substrate, Task #448 (T1). Each row models
    one object an agent may need to reason about: a registered target,
    a VM, a host, a network, a datastore, a namespace, a pod, a
    service, an ingress, a node, a principal, a vault mount, a vault
    role, a volume -- or any other resource class a connector or
    operator needs to represent: ``kind`` is an open slug-validated
    vocabulary (T1 #2534), with :data:`WELL_KNOWN_NODE_KINDS` as the
    documented core set.

    Schema decisions for :class:`GraphNode`:

    * ``id`` -- UUID primary key. Same portable :class:`Uuid` shape the
      rest of the model graph uses; PG production gets a
      ``gen_random_uuid()`` server default via migration ``0007``, the
      ORM falls back to ``default=uuid.uuid4`` on SQLite and for
      out-of-band inserts.
    * ``tenant_id`` -- UUID NOT NULL with a real
      ``REFERENCES tenant(id)`` FK. Unlike :attr:`AuditLog.tenant_id`
      (chassis-era rows with no real tenant to point at; FK deferred
      to v0.2.next backfill), :class:`GraphNode` is a brand-new
      substrate with no pre-existing rows. Enforcing the FK at the DB
      layer is the cheapest point to make the ownership invariant
      unbreakable: T3's refresh service cannot silently insert orphan
      rows for a typo'd / deleted / replayed tenant id. No
      ``ondelete`` clause -- tenant deletion is a major operation
      that must clear the tenant's graph first; the default
      ``NO ACTION`` blocks the cascade.
    * ``kind`` -- Text NOT NULL with a DB-layer minimal shape CHECK
      (length 2--63, lowercase; migration ``0063``). The vocabulary is
      open: full slug validation (:data:`KIND_SLUG_PATTERN`) runs
      Python-side at every write boundary, and
      :data:`WELL_KNOWN_NODE_KINDS` documents the core set.
    * ``name`` -- Text NOT NULL. Human-readable handle within the
      tenant + kind axis. Uniqueness is enforced by the named
      ``graph_node_tenant_kind_name_idx`` (unique b-tree on
      ``(tenant_id, kind, name)``).
    * ``target_id`` -- UUID NULL with a real
      ``REFERENCES targets(id) ON DELETE SET NULL`` FK. NULL when the
      node is not itself a registered target (an inner-graph VM, pod,
      datastore). ``SET NULL`` because removing a target should not
      cascade-delete the topology data the agent may still want to
      reason about; the node lives on as a non-target row.
    * ``source`` -- Text NOT NULL DEFAULT ``'auto'`` with a DB-layer
      ``CHECK source IN (...)`` constraint (migration ``0066``;
      mirrors :attr:`GraphEdge.source` / ``ck_graph_edge_source``).
      ``auto`` for probe-derived rows (T3 refresh); ``curated`` for
      operator/agent-seeded rows
      (:func:`meho_backplane.topology.nodes.create_or_get_node`).
      The refresh service keys its curated-node durability discipline
      on this column (#2536): a probe re-observation of a curated
      node bumps ``last_seen`` only -- no property overwrite, no
      ``target_id`` adoption -- and no refresh ever soft-deletes a
      curated node.
    * ``properties`` -- portable JSON -> JSONB NOT NULL DEFAULT
      ``{}``. Per-node structured data the connector populates at
      discover time (e.g. a VM's power state, a pod's status phase);
      the column is the forward-compat escape hatch for shape
      evolution without DDL changes.
    * ``discovered_by`` -- Text NOT NULL. Connector product slug
      (``vmware``, ``kubernetes``, ``vault``, ...) when probe-derived,
      or the operator's JWT ``sub`` for manually-seeded rows (G9.2).
      No CHECK constraint -- the value space is open-ended as new
      connectors land.
    * ``first_seen`` -- ``timestamptz`` NOT NULL. PG-side ``now()``
      server default via the migration; the ORM also declares
      ``default=lambda: datetime.now(UTC)`` for SQLite dev/test.
    * ``last_seen`` -- ``timestamptz`` NULL. Refresh writes a
      timestamp on every observation; the refresh service nulls it
      out once a node has been absent past the configured threshold
      (the spec's soft-delete signal -- the row stays queryable for
      G9.3 history replay but is filtered out of default queries).
    * ``source_scope`` -- Text NULL with the portable
      ``ck_graph_node_source_scope`` CHECK (migration ``0108``,
      #3739). Says where the node's name is unique: ``global``,
      ``target:<uuid>`` or ``legacy:<uuid>`` (see
      :data:`SOURCE_SCOPE_PATTERN`). ``NULL`` means not resolved yet:
      the row predates source-qualified identity, and ``target_id``
      only names the last target that saw it, so readers must not
      treat it as the scope. Writers fill it only after the staged
      scope cut-over (#3749, :mod:`meho_backplane.topology.scope_repair`),
      which also makes it ``NOT NULL`` at the database level. This
      declaration keeps the pre-cut-over shape that fresh installs have.
    * ``source_scope_provenance`` -- Text NULL. What set
      ``source_scope`` (``migration:0108`` for the backfill). Lets the
      later repair tell a mechanical value from a rediscovered one.

    Indexes on :class:`GraphNode`:

    * ``graph_node_tenant_kind_name_idx`` -- unique b-tree on
      ``(tenant_id, kind, name)``. Enforces the "one (kind, name) per
      tenant" invariant at the DB layer. Named index only; no
      ``unique=True`` on the column triple to avoid PG auto-generating
      a duplicate anonymous index alongside it. It stays in place until
      the staged cut-over: PostgreSQL treats NULLs as distinct in a
      unique index, so adding ``source_scope`` as a fourth key column
      would let two unresolved rows share a name. The cut-over (#3749)
      drops it and makes ``graph_node_tenant_scope_kind_name_idx``
      unique instead.
    * ``graph_node_tenant_scope_kind_name_idx`` -- non-unique b-tree on
      ``(tenant_id, source_scope, kind, name)`` (migration ``0108``).
      Serves per-scope lookups and the "unresolved rows" scan.

    The model deliberately ships with no helper methods -- write paths
    land in T3's refresh service, read paths in T4's recursive-CTE
    traversal helpers and the API/CLI/MCP fronts in T5--T7.
    """

    __tablename__ = "graph_node"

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
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        ForeignKey("targets.id", ondelete="SET NULL"),
        nullable=True,
        default=None,
    )
    source: Mapped[str] = mapped_column(Text, nullable=False, default="auto")
    properties: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    discovered_by: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    source_scope: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    source_scope_provenance: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "graph_node_tenant_kind_name_idx",
            "tenant_id",
            "kind",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "graph_node_tenant_scope_kind_name_idx",
            "tenant_id",
            "source_scope",
            "kind",
            "name",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_kind_shape("kind"),
            name="ck_graph_node_kind",
        ),
        sa.CheckConstraint(
            _ck_in("source", _GRAPH_SOURCES),
            name="ck_graph_node_source",
        ),
        sa.CheckConstraint(
            _ck_source_scope("source_scope"),
            name="ck_graph_node_source_scope",
        ),
    )


class GraphNodeIdentity(Base):
    """Canonical identity key indexed on a :class:`GraphNode`.

    Enables O(1) lookup by IP, MAC, FQDN, BIOS/hardware UUID, serial, or
    provider/MOID across targets and connectors, driving both deterministic
    cross-layer stitching (e.g. nested VCF ESXi VM <-> inner vCenter HostSystem
    <-> NSX HostNode) and agent ``query_topology(kind="search")`` queries.
    """

    __tablename__ = "graph_node_identity"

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
    node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="CASCADE"),
        nullable=False,
    )
    key_type: Mapped[str] = mapped_column(Text, nullable=False)
    key_value: Mapped[str] = mapped_column(Text, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "graph_node_identity_unique_idx",
            "tenant_id",
            "node_id",
            "key_type",
            "key_value",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "graph_node_identity_lookup_idx",
            "tenant_id",
            "key_type",
            "key_value",
            postgresql_using="btree",
        ),
        Index(
            "graph_node_identity_node_idx",
            "tenant_id",
            "node_id",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_kind_shape("key_type"),
            name="ck_graph_node_identity_key_type",
        ),
        sa.CheckConstraint(
            "length(key_value) BETWEEN 1 AND 255",
            name="ck_graph_node_identity_key_value",
        ),
    )


class GraphEdge(Base):
    """A directed edge between two :class:`GraphNode` rows.

    Initiative #363 (G9.1) substrate, Task #448 (T1). Adjacency-list
    shape -- ``from_node_id`` and ``to_node_id`` are explicit columns
    -- so PG 16's ``WITH RECURSIVE ... CYCLE`` clause (§7.8.2.2 of
    the PG manual) can walk dependents (reverse) and dependencies
    (forward) without a graph extension.

    Schema decisions for :class:`GraphEdge`:

    * ``id`` -- UUID primary key. Same portable :class:`Uuid` shape.
    * ``tenant_id`` -- UUID NOT NULL with a real
      ``REFERENCES tenant(id)`` FK. Same rationale as
      :attr:`GraphNode.tenant_id`.
    * ``from_node_id`` / ``to_node_id`` -- UUID NOT NULL with real
      ``REFERENCES graph_node(id) ON DELETE CASCADE`` FKs.
      Hard-deleting a node hard-deletes its edges; refresh-driven
      soft-deletes (``GraphNode.last_seen=NULL``) leave the edges
      alone, so the cascade is invisible during normal operation and
      exists only for tenant purges + test cleanup.
    * ``kind`` -- Text NOT NULL with a DB-layer minimal shape CHECK
      (length 2--63, lowercase; migration ``0063``). The vocabulary is
      open: full slug validation (:data:`KIND_SLUG_PATTERN`) runs
      Python-side at every write boundary, and :class:`GraphEdgeKind`
      documents the well-known core set (four auto-discoverable kinds
      the refresh service writes plus six curated cross-system kinds).
    * ``source`` -- Text NOT NULL with a DB-layer
      ``CHECK source IN (...)`` constraint. ``auto`` for
      probe-derived (T3 refresh); ``curated`` for the
      operator-asserted edges G9.2 (#364) ships.
    * ``properties`` -- portable JSON -> JSONB NOT NULL DEFAULT
      ``{}``. Per-edge structured data (e.g. a mount's options, a
      route's port). Same forward-compat escape-hatch shape as
      :attr:`GraphNode.properties`.
    * ``discovered_by`` -- Text NOT NULL. Connector slug or
      ``curated``; same shape as :attr:`GraphNode.discovered_by`.
    * ``first_seen`` -- ``timestamptz`` NOT NULL. PG-side ``now()``
      server default; ORM falls back to
      ``default=lambda: datetime.now(UTC)`` on SQLite.
    * ``last_seen`` -- ``timestamptz`` NULL. Same soft-delete
      semantics as :attr:`GraphNode.last_seen` -- refresh writes a
      timestamp on observation, NULL signals soft-delete.

    Indexes on :class:`GraphEdge`:

    * ``graph_edge_tenant_endpoints_kind_idx`` -- unique b-tree on
      ``(tenant_id, from_node_id, to_node_id, kind)``. At most one
      edge of a given ``kind`` between a pair of nodes within a
      tenant.
    * ``graph_edge_tenant_from_idx`` -- b-tree on
      ``(tenant_id, from_node_id)``. Drives the *dependencies*
      (forward) recursive-CTE traversal in T4.
    * ``graph_edge_tenant_to_idx`` -- b-tree on
      ``(tenant_id, to_node_id)``. Drives the *dependents* (reverse)
      recursive-CTE traversal in T4.

    The model deliberately ships with no helper methods -- read /
    write paths live in the refresh service (T3) and the
    recursive-CTE traversal module (T4).
    """

    __tablename__ = "graph_edge"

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
    from_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="CASCADE"),
        nullable=False,
    )
    to_node_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    properties: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    discovered_by: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "graph_edge_tenant_endpoints_kind_idx",
            "tenant_id",
            "from_node_id",
            "to_node_id",
            "kind",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "graph_edge_tenant_from_idx",
            "tenant_id",
            "from_node_id",
            postgresql_using="btree",
        ),
        Index(
            "graph_edge_tenant_to_idx",
            "tenant_id",
            "to_node_id",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_kind_shape("kind"),
            name="ck_graph_edge_kind",
        ),
        sa.CheckConstraint(
            _ck_in("source", _GRAPH_SOURCES),
            name="ck_graph_edge_source",
        ),
    )


class BroadcastOverride(Base):
    """A per-tenant override rule for the G6.1 broadcast classifier.

    G6.3-T1 (Task #378) schema substrate under Initiative #376.
    Tenant admins write rows here to downgrade normally-full-detail
    operations to ``aggregate``-only on the SSE feed (and, via G6.2,
    the Slack mirror) -- the durable, scope-aware counterpart to the
    per-call ``X-Broadcast-Detail`` header that T3 will add.

    Resolution precedence (implemented in T2's
    :func:`compute_effective_broadcast_detail`):
    per-call request override > matching :class:`BroadcastOverride`
    row > the static :func:`classify_op` default in
    :mod:`meho_backplane.broadcast.events`. T1 ships only the table;
    the resolver and its per-tenant cache land in T2 (#379).

    Schema decisions:

    * ``id`` -- UUID primary key. Same portable :class:`Uuid` shape
      every other model uses; PG gets ``gen_random_uuid()`` via the
      migration, the ORM falls back to ``default=uuid.uuid4`` on
      SQLite.
    * ``tenant_id`` -- UUID NOT NULL with a real ``REFERENCES
      tenant(id)`` FK. Same precedent as :class:`Document`: a
      brand-new table with no chassis-era rows and a clean downgrade
      that drops the whole table can enforce the FK at the substrate
      boundary without a backfill/cascade trade-off. Orphan rows for
      a typo'd / deleted / replayed tenant id surface as
      :class:`IntegrityError` at insert time, not as unreachable
      override rows at resolver time.
    * ``op_id_pattern`` -- Text NOT NULL. Glob (``*`` plus literal);
      regex is deliberately rejected at the API layer (T4) -- see
      Initiative #376 "Out of scope". A glob like ``vault.kv.*`` or
      ``k8s.configmap.info`` (exact match) is the operator-facing
      shape; the resolver in T2 walks the per-tenant rule set in
      Python, so no DB-side glob index is needed in v0.2.
    * ``scope_field`` -- Text, nullable. ``NULL`` means an op-wide
      rule; non-null is one of a small allowlist (``"namespace"``
      for Kubernetes-shaped scope, ``"target_name"`` for
      vSphere/Vault-shaped scope). The allowlist is enforced at the
      Pydantic layer in T4 rather than as a DB ``CHECK`` constraint
      so future scope fields land without a migration. The
      :class:`Tenant` / :class:`EndpointDescriptor` / :class:`Target`
      precedents use DB-side ``CHECK`` for bounded enums; the
      forward-compat argument is what flips the decision here.
    * ``scope_value`` -- Text, nullable. The matching value for
      ``scope_field`` (e.g. ``"kube-system"``); ``NULL`` when
      ``scope_field`` is ``NULL``. The resolver treats the
      ``(scope_field, scope_value)`` pair atomically -- both NULL is
      "op-wide", both non-null is "scoped".
    * ``detail`` -- Text NOT NULL. ``"full"`` or ``"aggregate"`` --
      Pydantic ``Literal`` at the API layer (T4) is the enforcement
      point, mirroring the ``scope_field`` argument. The op-class
      label is **not** stored on the override row; the override
      shapes the publish-time detail decision and the static
      classifier still owns op-class assignment.
    * ``created_by_sub`` -- Text NOT NULL. JWT ``sub`` of the
      tenant-admin who wrote the rule -- captures who flipped a
      sensitivity floor for audit-trail / forensics. T4's CRUD verbs
      stamp this from the bound :class:`~meho_backplane.auth.operator.Operator`.
    * ``created_at`` / ``updated_at`` -- ``timestamptz`` NOT NULL.
      PG-side ``now()`` server defaults via the migration; the ORM
      also declares ``default=lambda: datetime.now(UTC)`` plus
      ``onupdate=lambda: datetime.now(UTC)`` on ``updated_at`` so
      ORM-side row edits (T4 ``PATCH``) bump the timestamp. Raw-SQL
      UPDATEs against PG do **not** fire the ORM hook, which is
      acceptable in v0.2 because the substrate's only writer is the
      ORM-backed T4 layer.

    Composite uniqueness on
    ``(tenant_id, op_id_pattern, scope_field, scope_value)`` is
    enforced by the named ``broadcast_override_tenant_unique_idx``
    -- a tenant admin who races two CRUD calls against the same
    ``(pattern, scope)`` triple lands the second insert as an
    :class:`IntegrityError` rather than as a duplicate-rule shadow
    that the resolver would have to disambiguate. The named index
    pattern matches the :class:`Tenant` / :class:`Target` /
    :class:`Document` precedent (single source of uniqueness, no
    PG-side duplicate from ``unique=True`` on the column). SQL's
    ``NULL != NULL`` semantics technically let two rows with
    ``(NULL, NULL)`` for the scope pair coexist under a vanilla
    composite UNIQUE; that is acceptable here because the op-wide
    rule is fully described by ``(tenant_id, op_id_pattern)`` and
    a duplicate ``(NULL, NULL)`` differs from a duplicate
    ``(\"namespace\", \"kube-system\")`` only in resolver
    ambiguity, which T2's resolver handles via deterministic
    tie-break (first-match by ``created_at`` order). A partial-
    index split like :class:`OperationGroup` uses is therefore not
    warranted in v0.2; if duplicate op-wide rules become an
    operational problem the tightening can ship in v0.2.next.

    Indexes on :class:`BroadcastOverride`:

    * ``broadcast_override_tenant_unique_idx`` -- unique composite
      b-tree on ``(tenant_id, op_id_pattern, scope_field,
      scope_value)``. The natural-key target for T4's upsert; the
      composite shape pins the per-tenant rule set down to a single
      row.
    * ``broadcast_override_tenant_idx`` -- b-tree on ``tenant_id``.
      Drives the resolver's tenant-scoped rule pull at publish time
      (T2's per-tenant cache hydrates from
      ``SELECT * FROM broadcast_override WHERE tenant_id = :id``).

    The model deliberately ships with no helper methods -- read /
    write paths land in T2 (the resolver + per-tenant cache) and T4
    (the CRUD verbs). The ORM class is a pure data shape.
    """

    __tablename__ = "broadcast_override"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NOT NULL with a real REFERENCES tenant(id) FK -- see class
    # docstring for the Document-precedent rationale. Orphan-row
    # insertion (typo / deleted / replayed contextvar) becomes an
    # IntegrityError at insert time rather than a silently dangling
    # override row at resolver time.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    op_id_pattern: Mapped[str] = mapped_column(Text, nullable=False)
    # NULL -> op-wide rule; non-null is enforced against a small
    # allowlist by the Pydantic layer in T4 (no DB CHECK so future
    # scope fields land without a migration).
    scope_field: Mapped[str | None] = mapped_column(Text, nullable=True)
    scope_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    # "full" | "aggregate". Pydantic Literal at the API layer (T4).
    detail: Mapped[str] = mapped_column(Text, nullable=False)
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
        Index(
            "broadcast_override_tenant_unique_idx",
            "tenant_id",
            "op_id_pattern",
            "scope_field",
            "scope_value",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "broadcast_override_tenant_idx",
            "tenant_id",
            postgresql_using="btree",
        ),
    )


class GraphHistoryChangeKind(StrEnum):
    """Closed enum of :attr:`GraphNodeHistory.change_kind` /
    :attr:`GraphEdgeHistory.change_kind` values.

    Initiative #365 (G9.3) locks the temporal-change vocabulary at three
    members -- one per discoverable mutation shape against the live
    :class:`GraphNode` / :class:`GraphEdge` tables. The diff-on-write
    hook (T2 #857) chooses one of these three values per history-row
    emission; the closed enum + DB-layer ``CHECK`` constraint move in
    lock-step via migration ``0012``, mirroring the discipline
    :class:`GraphEdgeKind` follows (migration ``0010``).

    The vocabulary is intentionally **not** the union of every possible
    mutation -- a noisy ``soft_deleted`` / ``rediscovered`` /
    ``last_seen_advanced`` split would push the diff-on-write hook
    toward expressing field-level deltas in the row shape, when the
    structured ``snapshot`` JSONB already carries that information.
    Three coarse change kinds keep the history row shape stable across
    refresh / annotate / unannotate paths.

    Members:

    * :attr:`CREATED` -- the row did not exist before this mutation;
      ``snapshot.before`` is NULL-shaped, ``snapshot.after`` carries the
      full post-insert row JSON.
    * :attr:`UPDATED` -- the row existed and one or more columns
      changed in place; ``snapshot.before`` carries the pre-mutation
      row JSON, ``snapshot.after`` the post-mutation row JSON.
    * :attr:`REMOVED` -- the row was hard-deleted or soft-deleted
      (``last_seen`` reset to NULL by the refresh service);
      ``snapshot.before`` carries the final row JSON, ``snapshot.after``
      is NULL-shaped. Drives the partial tombstone-replay index on
      both history tables.
    """

    CREATED = "created"
    UPDATED = "updated"
    REMOVED = "removed"


#: Closed enum of ``change_kind`` values used by both history tables.
#: Derived from :class:`GraphHistoryChangeKind` so the enum and the
#: DB-layer ``CHECK`` constraint cannot drift; the drift guard at
#: :mod:`tests.test_topology_history_migration` enforces the equality
#: at unit-test time. (The graph ``kind`` columns dropped this
#: derived-tuple pattern when T1 #2534 opened their vocabularies;
#: ``change_kind`` remains a genuinely closed enum.)
_GRAPH_HISTORY_CHANGE_KINDS: tuple[str, ...] = tuple(k.value for k in GraphHistoryChangeKind)


#: Dialect-portable ``BIGSERIAL`` substitute -- :class:`BigInteger` on
#: PostgreSQL (compiles to ``BIGSERIAL`` when paired with
#: ``primary_key=True`` + ``autoincrement=True``), :class:`Integer` on
#: SQLite (``INTEGER PRIMARY KEY`` is the rowid alias, the only shape
#: SQLite auto-increments; ``BIGINT PRIMARY KEY`` would not). The
#: ``with_variant`` swap keeps the Python contract a 64-bit signed
#: integer on PG and the actual width SQLite can rowid-alias on the
#: dev/test path. Used by both history tables for ``history_id``.
_PORTABLE_BIG_SERIAL: TypeEngine[int] = BigInteger().with_variant(Integer(), "sqlite")


class GraphNodeHistory(Base):
    """An append-only history row for one :class:`GraphNode` mutation.

    Initiative #365 (G9.3) substrate, Task #856 (T1). Mirrors the
    :class:`AuditLog` append-only recipe (one row per
    discovery-driven mutation, indexed by tenant + time, JSONB
    snapshot) and is the storage half of the diff-on-write hook T2
    (#857) lands. T1 ships only the table + the ORM model; no write
    path exists yet.

    Append-only semantics: the application never issues an UPDATE or
    DELETE against this table. ``removed`` rows are tombstones, not
    deletions -- the row stays for the operator-visible "when was
    this node removed?" query. Retention is bounded by the prune
    task T6 (#858) at ``TOPOLOGY_HISTORY_RETENTION_DAYS`` (default
    90); rows older than the retention window are dropped in one
    audited batch per run.

    Schema decisions for :class:`GraphNodeHistory`:

    * ``history_id`` -- ``BIGSERIAL`` on PG, autoincrementing
      ``INTEGER`` on SQLite. Insert-ordered, monotonic, cheap. The
      append-only shape makes a 64-bit counter the right primary key
      -- UUIDs would force the diff-on-write hook to either generate
      one Python-side (extra entropy on a write-heavy path) or read
      back the server-default (extra round-trip). See migration
      ``0012`` docstring for the dialect-portability rationale.
    * ``node_id`` -- ``UUID`` with a real
      ``REFERENCES graph_node(id) ON DELETE SET NULL`` FK. Nullable in
      the ORM signature so the SET NULL transition compiles; the diff-
      on-write hook always populates it. ``SET NULL`` rather than
      ``CASCADE`` is the load-bearing decision: history rows must
      survive the deletion of the live node they reference. A hard
      cascade would drop the entire history of a removed node -- the
      data G9.3 exists to preserve.
    * ``tenant_id`` -- ``UUID`` NOT NULL with a real
      ``REFERENCES tenant(id)`` FK. Same brand-new-substrate rationale
      as :class:`GraphNode` / :class:`GraphEdge` / :class:`Document` /
      :class:`BroadcastOverride`.
    * ``change_kind`` -- ``TEXT`` NOT NULL with a DB-layer
      ``CHECK change_kind IN ('created', 'updated', 'removed')``
      constraint. Mirrored in :class:`GraphHistoryChangeKind`.
    * ``snapshot`` -- portable JSON -> JSONB NOT NULL DEFAULT ``{}``.
      ``{before, after}`` projection; semantics per change-kind member
      docstrings on :class:`GraphHistoryChangeKind`.
    * ``audit_id`` -- ``UUID`` nullable. Soft-FK to
      :class:`AuditLog.id` -- the request whose contextvar carried
      the operation that caused this mutation. Same soft-FK discipline
      as :attr:`AuditLog.tenant_id` / :attr:`AuditLog.target_id` /
      :attr:`AuditLog.parent_audit_id` -- see migration ``0012``
      docstring for the retention-coupling rationale.
    * ``valid_from`` -- ``timestamptz`` NOT NULL. PG-side ``now()``
      server default; the ORM also declares
      ``default=lambda: datetime.now(UTC)`` for SQLite dev/test.

    Indexes on :class:`GraphNodeHistory`:

    * ``graph_node_history_tenant_node_valid_from_idx`` -- composite
      b-tree on ``(tenant_id, node_id, valid_from DESC)``. Drives the
      per-resource history walk (T3 ``meho topology history``).
    * ``graph_node_history_tenant_valid_from_idx`` -- composite b-tree
      on ``(tenant_id, valid_from DESC)``. Drives the tenant-wide
      timeline scan (T5 ``meho topology timeline``).
    * ``graph_node_history_tenant_removed_idx`` -- **partial** b-tree
      on ``(tenant_id, valid_from DESC) WHERE change_kind = 'removed'``.
      Drives the tombstone-replay query. The partial keeps only the
      tombstone rows (typically << 5% of table volume on a healthy
      refresh cadence) so the query is a single indexed scan rather
      than a full timeline scan + post-filter.

    The model deliberately ships with no helper methods -- write paths
    land in T2's diff-on-write hook, read paths in T3 / T4 / T5's
    temporal-query verbs. Indexes are declared at the **migration**
    level (with DESC ordering on ``valid_from``) rather than via
    ``__table_args__`` because ``Index(... sa.text("col DESC") ...)``
    does not round-trip through Alembic's autogenerate detection; the
    migration is the single source of truth.
    """

    __tablename__ = "graph_node_history"

    history_id: Mapped[int] = mapped_column(
        _PORTABLE_BIG_SERIAL,
        primary_key=True,
        autoincrement=True,
        nullable=False,
    )
    # Nullable so the ON DELETE SET NULL transition compiles. The
    # diff-on-write hook in T2 always populates it on insert; the NULL
    # state only appears after the referenced node is hard-deleted.
    node_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        ForeignKey("graph_node.id", ondelete="SET NULL"),
        nullable=True,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    change_kind: Mapped[str] = mapped_column(Text, nullable=False)
    snapshot: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    # Soft-FK to audit_log.id -- see class / migration 0012 docstring.
    audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    valid_from: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    # CHECK constraint mirrors :class:`GraphHistoryChangeKind`. Indexes
    # are declared at the migration layer (not here) because their DESC
    # ordering on ``valid_from`` does not round-trip through Alembic's
    # autogenerate path; the migration is the single source of truth
    # for index DDL.
    __table_args__ = (
        sa.CheckConstraint(
            _ck_in("change_kind", _GRAPH_HISTORY_CHANGE_KINDS),
            name="ck_graph_node_history_change_kind",
        ),
    )


class GraphEdgeHistory(Base):
    """An append-only history row for one :class:`GraphEdge` mutation.

    Initiative #365 (G9.3) substrate, Task #856 (T1). Mirror of
    :class:`GraphNodeHistory` for the edge side of the topology graph;
    every refresh-driven or operator-annotated edge mutation produces
    one row in this table inside the same transaction as the live-row
    mutation (T2 #857).

    Schema decisions match :class:`GraphNodeHistory` exactly, with one
    column substitution: ``node_id`` becomes ``edge_id`` and points at
    :class:`GraphEdge.id` instead of :class:`GraphNode.id`. The
    ``ON DELETE SET NULL`` semantics, soft-FK to :class:`AuditLog.id`,
    closed-enum ``change_kind`` CHECK constraint, JSONB snapshot, and
    ``valid_from`` server defaults are all identical -- the two history
    tables are symmetric by design so the temporal-query verbs
    (T3 / T4 / T5) can compose against both with one query shape.

    Indexes on :class:`GraphEdgeHistory`:

    * ``graph_edge_history_tenant_edge_valid_from_idx`` -- composite
      b-tree on ``(tenant_id, edge_id, valid_from DESC)``. Drives the
      per-resource history walk for an edge (T3
      ``meho topology history --include-edges``).
    * ``graph_edge_history_tenant_valid_from_idx`` -- composite b-tree
      on ``(tenant_id, valid_from DESC)``. Drives the tenant-wide
      timeline scan (T5).
    * ``graph_edge_history_tenant_removed_idx`` -- **partial** b-tree
      on ``(tenant_id, valid_from DESC) WHERE change_kind = 'removed'``.
      Drives the edge-side tombstone-replay query.

    Same migration-layer-owned-DDL discipline as
    :class:`GraphNodeHistory`: indexes are declared in migration
    ``0012`` with explicit DESC ordering on ``valid_from``, not via
    ``__table_args__``.
    """

    __tablename__ = "graph_edge_history"

    history_id: Mapped[int] = mapped_column(
        _PORTABLE_BIG_SERIAL,
        primary_key=True,
        autoincrement=True,
        nullable=False,
    )
    # Nullable so the ON DELETE SET NULL transition compiles -- same
    # rationale as :attr:`GraphNodeHistory.node_id`.
    edge_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        ForeignKey("graph_edge.id", ondelete="SET NULL"),
        nullable=True,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    change_kind: Mapped[str] = mapped_column(Text, nullable=False)
    snapshot: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    valid_from: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        sa.CheckConstraint(
            _ck_in("change_kind", _GRAPH_HISTORY_CHANGE_KINDS),
            name="ck_graph_edge_history_change_kind",
        ),
    )


class AgentAnnouncement(Base):
    """An append-only durable record of one agent-authored announcement.

    Broadcast v2 Initiative #2543, Task #2547 (T2). The durable home for
    the coordination *intent* an agent publishes via
    ``meho_broadcast_announce``. Until this table, an announcement lived
    only on the count-trimmed per-tenant Valkey stream
    (``BROADCAST_MAXLEN`` = 10000) which the broadcast subchart runs with
    persistence disabled (``save ""`` / ``appendonly no``) -- so a Valkey
    restart wiped the whole coordination window and cross-shift
    coordination ("does this conflict with what agent A said yesterday?")
    had no substrate. This row is that substrate: the stream stays the
    hot real-time path, this table is the archive
    (``meho_broadcast_recent`` backfills from here when the requested
    window predates the stream's oldest surviving entry).

    Append-only by contract: the application never changes a stored
    step. The one UPDATE it issues sets ``stream_entry_id`` after the
    step reached the feed (#3736), and the only DELETE is the retention prune
    (:mod:`meho_backplane.broadcast.announcement_retention`) which drops
    rows older than ``broadcast_announcement_retention_days`` in one
    audited bounded batch per tick -- the same mold as
    :class:`GraphNodeHistory` / :class:`GraphEdgeHistory` (migration
    ``0012``, prune :mod:`meho_backplane.topology.history_retention`).

    Row identity is the real per-announcement UUID (#2479 / #2547): the
    ``id`` minted at publish time is written both here (as the PK) and
    onto the stream entry's JSON as ``event_id``, so a reader correlating
    the two surfaces sees one stable UUID. This finally makes the
    announce return's ``event_id`` (the UUID) genuinely distinct from
    ``cursor`` (the Valkey stream entry id) -- historically they were the
    same mislabelled cursor.

    Schema decisions:

    * ``id`` -- ``UUID`` PK, minted Python-side at publish
      (:class:`~meho_backplane.broadcast.agent_events.AgentAnnouncementEvent`'s
      ``event_id`` default). Not a ``BIGSERIAL`` like the history tables:
      the value must be known *before* the row is written so the same
      UUID can ride the stream entry, which a server-assigned counter
      cannot provide without a read-back round-trip.
    * ``tenant_id`` -- ``UUID`` NOT NULL with a real
      ``REFERENCES tenant(id)`` FK. Brand-new substrate, no chassis-era
      rows -- same rationale as :class:`GraphNodeHistory.tenant_id`.
    * ``principal_sub`` -- ``Text`` NOT NULL. The announcing operator's
      JWT ``sub`` claim, copied verbatim from the event.
    * ``activity`` -- ``Text`` NOT NULL. The free-text announcement body.
      Persisted raw; the untrusted-content envelope is applied on the
      read/serve boundary (:func:`dump_event_wire`), not in storage.
    * ``target`` -- ``Text`` nullable. The legacy single-target
      attribution (T1 #2544). Persisted alongside ``targets`` so a row
      is a faithful archive of the event even for pre-``targets``
      announcements.
    * ``scope`` -- ``Text`` nullable. Optional free-form scope hint.
    * ``targets`` -- portable ``JSON`` -> ``JSONB`` NOT NULL DEFAULT
      ``[]``. The typed multi-target claim list (T1 #2544).
    * ``phase`` -- ``Text`` NOT NULL. ``"start"`` / ``"update"`` /
      ``"completion"``; no DB-side CHECK (the pydantic ``Literal`` on the
      event is the boundary guard, and a future phase value should not
      require a migration to land on the archive).
    * ``planned_op_class`` -- ``Text`` nullable. The declared intent
      op-class (T1 #2544).
    * ``ttl_minutes`` -- ``Integer`` nullable. The claim lifetime;
      readers derive ``expires_at = created_at + ttl_minutes``.
    * ``work_ref`` -- ``Text`` nullable. Opaque change-ticket reference,
      same convention as :attr:`AgentRun.work_ref`.
    * ``run_id`` -- ``UUID`` nullable. The agent run the announcement
      belongs to (T1 #2544 / lineage #2545). Soft reference, no FK --
      the run may live in a different retention window than the archive.
    * ``created_at`` -- ``timestamptz`` NOT NULL. The event's server-side
      ``ts`` (handler entry wall clock), carried verbatim so the archive
      timeline matches the stream timeline. PG-side ``now()`` server
      default plus an ORM ``default`` for the SQLite dev/test path.

    Indexes (declared at the migration layer, not here, because the
    ``(tenant_id, created_at DESC)`` DESC ordering does not round-trip
    through Alembic autogenerate -- same discipline as the history
    tables):

    * ``agent_announcement_tenant_created_at_idx`` --
      ``(tenant_id, created_at DESC)``. Drives the recent-window archive
      backfill (newest-first tenant scan) and the retention prune's
      bounded ``created_at < cutoff`` delete.
    * ``agent_announcement_tenant_work_ref_idx`` --
      ``(tenant_id, work_ref)``. Drives the ``work_ref``
      filter, mirroring :class:`AgentRun`'s
      ``agent_run_tenant_work_ref_idx``.
    * ``agent_announcement_tenant_principal_created_at_idx`` --
      ``(tenant_id, principal_sub, created_at DESC)`` (migration
      ``0135``, #5005). Drives the caller's active-claim lookup
      (:mod:`meho_backplane.broadcast.announce_claim_lookup`), which
      reads only the caller's own rows, newest first.

    Trusted claim columns (#3736, migration ``0112``). All nullable; a
    row written before trusted admission keeps NULL in all six and is
    history only, never an active claim:

    * ``claim_id`` -- the logical claim UUID shared by a claim's
      ``start`` / ``update`` / ``completion`` rows.
    * ``owner_sub`` -- the trusted agent identity that owns the claim.
    * ``actor_sub`` -- the RFC 8693 actor of a delegated hosted run.
    * ``admission`` -- how the identity was checked (``hosted_run`` /
      ``agent_principal``).
    * ``idempotency_key`` -- the caller's retry key for this step.
    * ``stream_entry_id`` -- the Valkey stream entry id, set after the
      ``XADD`` succeeded. NULL on a row whose stream write failed; a
      retry with the same ``idempotency_key`` writes the stream entry
      then, without a second row.

    Three partial unique indexes enforce the claim rules in the database,
    so two racing requests cannot both win (declared here and in the
    migration):

    * ``agent_announcement_idempotency_uq`` --
      ``(tenant_id, owner_sub, idempotency_key)`` where the key is set.
    * ``agent_announcement_claim_start_uq`` -- ``(tenant_id, claim_id)``
      where ``phase = 'start'``: one start per claim.
    * ``agent_announcement_claim_completion_uq`` --
      ``(tenant_id, claim_id)`` where ``phase = 'completion'``: a claim
      completes once.

    Archive order (#3748, migration ``0114``):

    * ``seq`` -- the per-tenant archive sequence number. The publisher
      takes it from the tenant's :class:`AgentAnnouncementSequence` row
      in the same transaction as the INSERT, so ``seq`` follows commit
      order and has no holes from rolled-back writes. Readers page and
      watch by ``seq``. Nullable only so a pod running the older code
      during a rolling upgrade can still write; the next read gives such
      a row the next number (``archive_sequence.number_unnumbered_rows``).
    * ``agent_announcement_tenant_seq_uq`` -- ``(tenant_id, seq)``
      unique: one row per sequence number per tenant.
    """

    __tablename__ = "agent_announcement"
    __table_args__ = (
        Index(
            "agent_announcement_idempotency_uq",
            "tenant_id",
            "owner_sub",
            "idempotency_key",
            unique=True,
            postgresql_where=sa.text("idempotency_key IS NOT NULL"),
            sqlite_where=sa.text("idempotency_key IS NOT NULL"),
        ),
        Index(
            "agent_announcement_claim_start_uq",
            "tenant_id",
            "claim_id",
            unique=True,
            postgresql_where=sa.text("phase = 'start' AND claim_id IS NOT NULL"),
            sqlite_where=sa.text("phase = 'start' AND claim_id IS NOT NULL"),
        ),
        Index(
            "agent_announcement_claim_completion_uq",
            "tenant_id",
            "claim_id",
            unique=True,
            postgresql_where=sa.text("phase = 'completion' AND claim_id IS NOT NULL"),
            sqlite_where=sa.text("phase = 'completion' AND claim_id IS NOT NULL"),
        ),
        Index("agent_announcement_tenant_seq_uq", "tenant_id", "seq", unique=True),
    )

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
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    activity: Mapped[str] = mapped_column(Text, nullable=False)
    target: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    scope: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    targets: Mapped[list[str]] = mapped_column(
        _PORTABLE_ARRAY,
        nullable=False,
        default=list,
    )
    phase: Mapped[str] = mapped_column(Text, nullable=False)
    planned_op_class: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    ttl_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    work_ref: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    run_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    claim_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    owner_sub: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    actor_sub: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    admission: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    idempotency_key: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    stream_entry_id: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    seq: Mapped[int | None] = mapped_column(BigInteger, nullable=True, default=None)


class AgentAnnouncementSequence(Base):
    """The per-tenant counter behind :attr:`AgentAnnouncement.seq` (#3748).

    One row per tenant. ``last_seq`` is the sequence number of the
    newest committed announcement. The publisher raises it with
    ``UPDATE ... SET last_seq = last_seq + 1 RETURNING last_seq`` in the
    same transaction as the announcement INSERT. The UPDATE locks the row
    until commit, so a second writer in the same tenant waits and gets
    the next number only after the first one committed or rolled back.
    That makes ``seq`` follow commit order, which is what lets a reader
    use "the highest ``seq`` I have seen" as a safe resume point.

    The lock is held only for the INSERT and the commit. It orders
    writes; it is not a lease or a claim on any resource.

    The row is created on the first announcement of a tenant
    (``INSERT ... ON CONFLICT DO NOTHING``). The retention prune never
    touches it, so ``last_seq`` keeps counting after old rows are
    deleted, and a reader can tell how many events it missed.
    """

    __tablename__ = "agent_announcement_sequence"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        primary_key=True,
    )
    last_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=sa.text("0")
    )


class WebSession(Base):
    """One row per active BFF (Backend-for-Frontend) operator session.

    Initiative #337 (G10.0 Frontend chassis), Task #864 (T3). The
    operator-console is locked to the BFF custody shape per decision
    #11 (``docs/decisions/locked-decisions.md``): the browser holds an
    opaque session-cookie value (the row's ``id``), the real OAuth
    access + refresh tokens live encrypted in this row, and every
    authenticated ``/ui/*`` request resolves operator identity by
    looking up the row and decrypting the tokens server-side.

    This model is **storage-only** -- the encryption / rotation /
    replay-detection contract lives in
    :mod:`meho_backplane.ui.auth.session_store`. No helper methods on
    the model itself; the discipline ``AuditLog`` already follows
    (write-once + helper logic at the call site).

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. The cookie value the browser holds
      is the canonical 36-char form (``str(uuid)``). PG production
      gets ``gen_random_uuid()`` via migration ``0013``;
      :func:`uuid.uuid4` (CSPRNG-backed) is the ORM default for the
      SQLite dev/test path. ~122 bits of entropy makes session-id
      guessing computationally infeasible.

    * ``operator_sub`` -- Keycloak ``sub`` claim of the logged-in
      operator. Mirrors :attr:`AuditLog.operator_sub`; the chassis
      has no ``operator`` table, so the JWT ``sub`` is the operator's
      stable identifier end-to-end.

    * ``tenant_id`` -- The operator's active tenant at session-creation
      time, sourced from the JWT ``tenant_id`` claim. Soft-FK
      discipline: no FK to ``tenant.id``, matching the audit-log
      pattern (``audit_log.tenant_id``). Tenant deletion is a major
      ops operation that scrubs dependent sessions explicitly before
      removing the tenant row. Since #5240 it is the session's
      **current** tenant: a switch in the web interface changes it.

    * ``tenant_chosen`` -- ``False`` while a person with several
      tenants has not picked one yet after login (migration ``0130``).
      The web interface then shows only the tenant picker.

    * ``can_switch_tenant`` -- ``True`` when the person has more than
      one tenant or is a platform admin (migration ``0130``). Only a
      hint for the sidebar; the switch itself checks the token.

    * ``access_token`` / ``refresh_token`` -- Fernet-encrypted bytes.
      ``LargeBinary`` -> ``bytea`` on PG, ``BLOB`` on SQLite. The
      plaintext never lands in this column: every write passes
      through :mod:`meho_backplane.ui.auth.session_store` which
      :class:`cryptography.fernet.Fernet`-encrypts before insert and
      decrypts on read using the chassis-wide key resolved from
      :attr:`Settings.ui_session_encryption_key`. Storing bytes (not
      the URL-safe base64 string Fernet emits) avoids text-search
      tooling (``psql \\d``, future grep-the-audit-export flows)
      ever surfacing what looks like an OAuth token in stable
      storage.

    * ``display_name`` -- Fernet-encrypted bytes of the access token's
      ``name`` claim at login (migration ``0192``), for the console's
      user menu. Same key and envelope as the tokens: the name is
      already inside ``access_token``, so the column shows nothing a
      leaked row did not. ``NULL`` when the token had no name. A token
      refresh keeps it; a renamed person sees the new name after the
      next sign-in.

    * ``created_at`` / ``expires_at`` -- timestamptz. ``created_at``
      gets a PG ``now()`` server default + ORM
      ``datetime.now(UTC)`` for SQLite; ``expires_at`` is supplied
      by the session-creation caller (#865) from the access-token's
      ``exp`` claim. :func:`load_session` filters on
      ``expires_at > now()``.

    * ``last_seen_at`` -- timestamptz, refreshed on every successful
      :func:`load_session` call. Drives future idle-revocation
      sweeps; never accepts a client-controlled value.

    * ``revoked_at`` -- timestamptz, NULL means active.
      Soft-delete shape: a revoked session row stays queryable for
      forensics and so the audit row written on refresh-token
      replay (which references the session id) remains back-
      traceable. The read-side filter in :func:`load_session` is
      ``revoked_at IS NULL AND expires_at > now()``.

    Indexes
    -------

    * ``web_session_operator_sub_idx`` -- btree on ``operator_sub``,
      drives the future "list / revoke all sessions for operator X"
      surface.
    * ``web_session_expires_at_idx`` -- btree on ``expires_at``,
      drives the future background sweep of naturally-expired
      sessions. The hot-path ``load_session`` query is a PK probe
      and does not need this index.
    """

    __tablename__ = "web_session"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    operator_sub: Mapped[str] = mapped_column(Text, nullable=False)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    # Fernet ciphertext (bytes). Never plaintext -- the session_store
    # module is the only seam that reads or writes these columns.
    access_token: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    refresh_token: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # NULL = active; non-NULL = revoked (logout, replay, op-revoke).
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    tenant_chosen: Mapped[bool] = mapped_column(
        Boolean(),
        nullable=False,
        default=True,
        server_default=sa.true(),
    )
    can_switch_tenant: Mapped[bool] = mapped_column(
        Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Fernet ciphertext of the console approval sign-in's access token
    # (#6282, migration 0176). NULL = no approval sign-in on this session.
    approval_token: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, default=None)
    # Fernet ciphertext of the token's ``name`` claim at login
    # (migration 0192). NULL = the token had no name; the console then
    # shows a neutral label, never the ``sub``.
    display_name: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, default=None)

    __table_args__ = (
        Index(
            "web_session_operator_sub_idx",
            "operator_sub",
            postgresql_using="btree",
        ),
        Index(
            "web_session_expires_at_idx",
            "expires_at",
            postgresql_using="btree",
        ),
    )


class TenantConvention(Base):
    """A tenant-scoped operational / workflow / reference rule.

    Initiative #229 (G7.1 Tenant conventions + Layer 2 starter), Task
    #313 (T1). Schema foundation only -- T2 (#314) lands the API
    routes, T3 (#315) the CLI verbs, T4 (#316) the session-preamble
    assembler that reads the ``kind='operational'`` subset ordered by
    ``priority DESC, created_at ASC``, T5 (#317) seeds rows for the
    ``rdc-internal`` tenant.

    Every row carries a per-tenant ``slug`` (operator-visible
    identifier; ``rbac-canonical``, ``secret-handling``, etc.), a
    ``title`` (display label), a free-form Markdown ``body``, a
    ``kind`` discriminator (``operational`` | ``workflow`` |
    ``reference``, enforced at the Pydantic layer in T2 -- not at the
    DB layer per the issue's Out of scope), and a SMALLINT
    ``priority`` (T4's preamble-packing ranking key, ``DEFAULT 0``).
    The ``(tenant_id, slug)`` pair is unique within the table -- two
    tenants can declare the same slug independently, but one tenant
    cannot have two conventions with the same slug.

    Soft-FK discipline
    ------------------

    ``tenant_id`` is NOT NULL with no ``REFERENCES tenant(id)``
    clause per the issue body's explicit choice (#229 body: "Soft FKs
    everywhere matches the chassis convention -- column types match
    the referenced tables but no REFERENCES ... clauses. Simplifies
    migration reversibility; v0.2.next can tighten."). The application
    layer (T2's CRUD) enforces referential integrity at insert time
    until a v0.2.next tightening migration adds the FK clauses.

    Why ``priority`` is :class:`SmallInteger`
    -----------------------------------------

    T4's preamble assembler packs operational conventions
    **highest-priority-first** and drops lowest-priority entries
    whole when over the token budget (never mid-entry truncation of
    an operational rule). The column is fundamentally a ranking key,
    not a real-number similarity score, so SMALLINT (-32768..32767)
    is more than enough range -- mirrors MCP 2025-06-18's own
    resource ``priority`` annotation semantic, on the integer column
    instead of the floating-point annotation, to avoid wasting a
    real-number comparison on what is fundamentally an ordering
    decision. ``NOT NULL DEFAULT 0`` so T2's ``ConventionCreate``
    contract stays backward-compatible (priority optional).

    Indexes
    -------

    * ``tenant_conventions_tenant_slug_idx`` -- unique composite btree
      on ``(tenant_id, slug)``. Single source of uniqueness enforcement
      and the natural-key probe for T2's ``GET /{slug}`` / ``PATCH /{slug}``
      / ``DELETE /{slug}`` routes. Same single-named-index discipline
      :class:`Tenant.slug` follows -- we deliberately omit ``unique=True``
      on the ``slug`` column so PG does not auto-create a redundant
      duplicate index alongside the named one.

    The model deliberately ships with no helper methods; convention
    rows are CRUD-shaped (read-mostly via the preamble assembler,
    write-rarely via the API/CLI) and the query patterns are simple
    enough to live at the call site in T2's CRUD module.
    """

    __tablename__ = "tenant_conventions"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NOT NULL -- every convention belongs to exactly one tenant.
    # No FK clause in v0.2 per the issue body (soft-FK discipline);
    # the application layer enforces referential integrity at insert
    # time until a v0.2.next tightening migration adds the FK.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
    )
    # Uniqueness enforced by the named composite
    # ``tenant_conventions_tenant_slug_idx`` below (declared
    # ``unique=True``). The column itself omits ``unique=True`` -- PG
    # would otherwise auto-create a second unique index alongside the
    # named one for zero benefit (same discipline as
    # :class:`Tenant.slug`).
    slug: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    # Free-form text. Pydantic at the API layer (T2) bounds it to
    # ``operational`` | ``workflow`` | ``reference``; DB-level enum
    # deferred per the issue's Out of scope (Pydantic + application
    # validation is enough).
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    # ``priority`` -- T4's preamble-packing ranking key. SMALLINT
    # because the value is fundamentally an ordering key, not a
    # real-number score. NOT NULL DEFAULT 0 so T2's
    # ``ConventionCreate`` contract stays backward-compatible
    # (priority optional, defaults to 0).
    priority: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        default=0,
    )
    # ``created_by_sub`` -- JWT ``sub`` of the convention's creator.
    # Nullable for migration-seeded rows (T5's seed migration has no
    # operator context); T2's POST route populates it from the
    # authenticated principal.
    created_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True)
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
            "tenant_conventions_tenant_slug_idx",
            "tenant_id",
            "slug",
            unique=True,
            postgresql_using="btree",
        ),
    )


class ConventionHistoryChangeKind(StrEnum):
    """What one :class:`TenantConventionHistory` row records (#3747).

    Mirrored by the CHECK ``ck_tenant_convention_history_change_kind``
    (migration ``0109``). Rows written before ``0109`` have ``NULL``; the
    kind is never guessed for them.
    """

    CREATED = "created"
    UPDATED = "updated"
    DELETED = "deleted"


class TenantConventionHistory(Base):
    """One row per edit to a :class:`TenantConvention`.

    Initiative #229, Task #313. Companion table to
    :class:`TenantConvention`; T2's CRUD routes insert a history row
    in the same DB transaction as every convention write (CREATE,
    UPDATE, DELETE) so the diff trail stays causally consistent with
    the current state. T3's ``meho conventions history <slug>`` verb
    reads from this table chronologically and cross-references the
    audit log via the ``audit_id`` soft-FK.

    The ``body_before`` column is nullable -- the first history row
    (the CREATE event) has no prior state. Subsequent PATCHes shift
    the previous body into ``body_before`` and the new body into
    ``body_after``. DELETE events get ``body_after=<final body>`` (a
    legible last-known state for audit forensics) rather than a
    sentinel marker; the lifecycle distinction lives in the audit
    row, not in this table.

    Soft-FK discipline
    ------------------

    Both ``convention_id`` and ``audit_id`` are soft FKs (column
    types match the referenced tables, no ``REFERENCES`` clause) per
    the issue body's explicit choice. ``convention_id`` is NOT NULL
    because a history row without a parent convention has no semantic
    meaning; ``audit_id`` is nullable to allow migration-seeded rows
    (T5's seed migration has no audit_log row to point at). T2's
    CRUD writes pull ``audit_id`` from the audit middleware's
    contextvar so G8's audit-query path can join history back to the
    originating request.

    Indexes
    -------

    * ``tenant_convention_history_convention_idx`` -- composite btree
      on ``(convention_id, ts)``. Drives ``meho conventions history
      <slug>`` (per-convention chronological scan) and "last N edits
      for this convention" probes without an extra ORDER BY sort.

    The model deliberately ships with no helper methods; history rows
    are write-once + read-mostly (T3's CLI is the only consumer in
    v0.2) and the query patterns live at the call site.
    """

    __tablename__ = "tenant_convention_history"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NOT NULL -- every history row attaches to exactly one
    # convention. Soft FK (no REFERENCES clause) per the issue body's
    # explicit choice; T2's CRUD enforces referential integrity at
    # insert time.
    convention_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
    )
    # Nullable -- the first history row (CREATE) has no prior state.
    # T2's PATCH route copies the existing ``body`` into this column
    # before writing the new ``body_after``.
    body_before: Mapped[str | None] = mapped_column(Text, nullable=True)
    body_after: Mapped[str] = mapped_column(Text, nullable=False)
    # NOT NULL -- every history row must record who made the change.
    # T5's seed migration uses a synthetic sub (``"system:seed"``) for
    # the initial seed rows.
    actor_sub: Mapped[str] = mapped_column(Text, nullable=False)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # Nullable. Legacy link to the REST request wrapper row: rows written
    # before #3747 carry it; new rows leave it ``NULL`` because the
    # history row itself is the record of the edit (see ``change_kind``
    # and ``request_id``). Migration-seeded rows never had one.
    audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Nullable (#3747, migration ``0109``). ``created`` / ``updated`` /
    # ``deleted`` -- what this edit was. ``NULL`` on rows written before
    # ``0109``; never guessed.
    change_kind: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Nullable (#3747). The request correlation id of the call that made
    # the edit; links the row to the request usage event. ``NULL`` when
    # the call had no usable request id, and on rows before ``0109``.
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)

    __table_args__ = (
        sa.CheckConstraint(
            "change_kind IN ('created', 'updated', 'deleted')",
            name="ck_tenant_convention_history_change_kind",
        ),
        Index(
            "tenant_convention_history_convention_idx",
            "convention_id",
            "ts",
            postgresql_using="btree",
        ),
    )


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


class AgentPrincipal(Base):
    """A MEHO-managed agent principal — a Keycloak client tagged ``kind=agent``.

    G11.2-T1 (#815) under Initiative #803 (G11.2 Agent identity + RBAC +
    approval). Each row represents one agent identity registered by the
    ``meho agent-principal register`` lifecycle verb. The row's lifecycle
    mirrors the Keycloak client it shadows:

    * **register** creates the Keycloak client (confidential,
      service-accounts-enabled, ``kind=agent`` attribute) and inserts
      this row.
    * **revoke** sets ``enabled=false`` on the Keycloak client (kill
      switch; new token grants are refused immediately) and marks
      ``revoked=true`` on this row. The row is never hard-deleted so
      the audit trail stays intact.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key; PG ``gen_random_uuid()`` via migration
      ``0018``; ORM ``default=uuid.uuid4`` for SQLite / out-of-band inserts.

    * ``tenant_id`` -- UUID NOT NULL, FK to ``tenant.id``. An agent
      principal must belong to a real tenant — there is no out-of-band
      path that would create an orphan row, and the ``NO ACTION`` default
      FK prevents deleting a tenant that still has live agent principals.

    * ``name`` -- Text NOT NULL. The operator-facing handle (e.g.
      ``incident-triage``). Unique within a tenant (enforced by
      ``agent_principal_tenant_name_idx``). Mirrors the naming discipline
      for ``agent_definition.name`` (G11.1-T2).

    * ``keycloak_client_id`` -- Text NOT NULL UNIQUE. The OAuth
      ``clientId`` in Keycloak — conventionally ``agent:<name>`` to keep
      agent clients visually distinct in the Admin Console from user/
      service clients. Globally unique across all tenants (Keycloak has
      no per-realm per-tenant namespace for client ids).

    * ``keycloak_internal_id`` -- Text NOT NULL. Keycloak's internal UUID
      for the client (the ``id`` field in the admin representation,
      distinct from ``clientId``). Used by the revoke path to issue the
      ``PUT /clients/{id}`` call without first doing a lookup-by-clientId.

    * ``owner_sub`` -- Text NOT NULL. The ``sub`` of the operator who
      registered this principal. Never nullable: every agent must have an
      owner (the NHI governance kill-switch model; see Initiative #803).

    * ``revoked`` -- Boolean NOT NULL DEFAULT false. Set to ``true`` by
      the revoke path alongside the Keycloak ``enabled=false`` call.
      Revoked principals are excluded from list results by default but
      the row stays for audit traceability.

    * ``created_by_sub`` -- Text NOT NULL. Operator sub at insert time.
      Distinct from ``owner_sub``: the owner is the long-term responsible
      party; ``created_by_sub`` is the identity that pressed the button.
      For the initial register they are the same; a future reassignment
      path may differ.

    * ``created_at`` / ``updated_at`` -- ``timestamptz`` NOT NULL. PG
      server defaults; ORM ``lambda: datetime.now(UTC)`` for SQLite.

    Indexes
    -------

    * ``agent_principal_tenant_name_idx`` -- unique composite b-tree on
      ``(tenant_id, name)``. Enforces per-tenant name uniqueness and
      drives the tenant-scoped list query.
    * ``agent_principal_keycloak_client_id_idx`` -- unique b-tree on
      ``keycloak_client_id``. Required for the revoke-by-name path and
      for the Keycloak-side uniqueness invariant.
    """

    __tablename__ = "agent_principal"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK to tenant.id -- brand-new table, no chassis-era rows.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_client_id: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_internal_id: Mapped[str] = mapped_column(Text, nullable=False)
    owner_sub: Mapped[str] = mapped_column(Text, nullable=False)
    revoked: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
    )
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
    )

    __table_args__ = (
        Index(
            "agent_principal_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "agent_principal_keycloak_client_id_idx",
            "keycloak_client_id",
            unique=True,
            postgresql_using="btree",
        ),
    )


class RunnerPrincipal(Base):
    """A satellite runner's service principal — a Keycloak client tagged ``kind=runner``.

    Initiative #2415 (#2502) under Goal #221. Each row represents one
    satellite runner identity registered by ``meho runner-principal
    register``. It is the direct structural twin of
    :class:`AgentPrincipal` (same columns, same two-index shape,
    same register/revoke lifecycle contract) — the runner lifecycle is
    moulded on the agent lifecycle (#815) — but carves out a distinct
    identity kind with a **read-only** credential scope:

    * **register** creates a Keycloak client (confidential,
      service-accounts-enabled, ``kind=runner`` attribute) whose access
      token carries ``principal_kind=runner``, ``tenant_role=read_only``,
      and a hardcoded ``runner_id=<this row's id>`` mapper, then inserts
      this row with an explicit ``id`` equal to that ``runner_id``.
    * **revoke** sets ``enabled=false`` on the Keycloak client (kill
      switch) then marks ``revoked=true`` on this row. The row is never
      hard-deleted so the audit trail stays intact.

    Why a separate table rather than a ``kind`` column on
    ``agent_principal``: the negative route cage
    (:func:`~meho_backplane.middleware.verify_jwt_and_bind`) and the
    gateway guard (:mod:`~meho_backplane.auth.runner_guard`) reason about
    runners as a first-class identity with its own name→id binding; a
    dedicated table keeps the unique ``(tenant_id, name)`` runner
    namespace independent of the agent namespace and lets #2499/#2501
    reference a runner by ``runner_name`` soft-FK without colliding with
    agent names.

    Columns mirror :class:`AgentPrincipal`; see that class for the
    per-column rationale. The wire/route identity across the gateway set
    is the principal **name** (``{runner}`` path segment in #2498,
    ``?runner=`` in #2499), while the unforgeable token claim carries this
    row's ``id`` — :func:`~meho_backplane.auth.runner_guard.assert_runner_scope`
    is the single point that binds the two.
    """

    __tablename__ = "runner_principal"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK to tenant.id -- brand-new table, no chassis-era rows.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_client_id: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_internal_id: Mapped[str] = mapped_column(Text, nullable=False)
    owner_sub: Mapped[str] = mapped_column(Text, nullable=False)
    revoked: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
    )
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
    )
    # #2501 dead-man switch. Refreshed on every authenticated runner-plane
    # request (the single choke-point is
    # :func:`~meho_backplane.auth.runner_guard.assert_runner_scope`) on the
    # central clock, never a client-supplied value -- the exact discipline
    # ``web_session.last_seen_at`` follows (``models.py`` above). The central
    # dead-man sweeper flips a runner's workloads stale once this falls behind
    # ``gateway_runner_stale_after_multiplier x GATEWAY_LONGPOLL_MAX_WAIT_SECONDS``.
    # ``0061`` carries the ``NOT NULL`` server-default ``now()`` so pre-existing
    # and freshly-registered rows are initialised; the ORM ``default`` supplies
    # the tz-aware value on ORM inserts.
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # #5020: the wire version the runner sent on its last call (the runner
    # list shows it). Stored by
    # :func:`~meho_backplane.auth.runner_guard.assert_runner_scope` also when
    # the version does not match, so an operator can see which runner is on
    # another version. ``NULL`` until the runner calls after migration 0118.
    wire_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    # #5038: the digest of the runner's connector packages, sent with each
    # call (the runner list shows it). ``NULL`` until the runner calls after
    # migration 0124.
    package_set_digest: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The one-time enrollment code (migration 0188): only its SHA-256 is
    # stored, and the column is emptied when the runner is revoked. The id of
    # the enrolled public key marks the code as used: the code then answers
    # only a repeat with that same key.
    enrollment_code_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    enrollment_code_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    enrolled_key_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    key_enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index(
            "runner_principal_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "runner_principal_keycloak_client_id_idx",
            "keycloak_client_id",
            unique=True,
            postgresql_using="btree",
        ),
        # Backs the dead-man sweeper's ``last_seen_at < cutoff`` scan (#2501);
        # index-rationale mould: ``web_session_expires_at_idx``.
        Index(
            "runner_principal_last_seen_at_idx",
            "last_seen_at",
            postgresql_using="btree",
        ),
    )


class RunnerEnrollRefusal(Base):
    """The refusal audit rows of one runner and reason (migration 0195).

    The open enrollment route writes at most one refusal audit row per runner
    and reason each minute. ``last_row_at`` is when the newest such row was
    written. ``left_out`` counts the refusals since then that got no row of
    their own; the next row records the count and sets it back to zero. The
    count and the audit row change in one database transaction
    (:mod:`~meho_backplane.auth.runner_enrollment_limits`).
    """

    __tablename__ = "runner_enroll_refusal"

    runner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(), ForeignKey("runner_principal.id", ondelete="CASCADE"), primary_key=True
    )
    reason: Mapped[str] = mapped_column(Text, primary_key=True)
    last_row_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    left_out: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=sa.text("0")
    )


class MachineLogin(Base):
    """A login id that MEHO has seen as an agent, service or runner login.

    MEHO adds a row when such a login signs in
    (:func:`~meho_backplane.auth.machine_logins.note_machine_login`).
    The people-behind lookup reads it: a machine login never counts as a
    person behind another login, and a change by a machine login does not
    replace the person who last changed an agent definition or handed over
    a runbook run. ``tenant_id`` has no foreign key: an MCP call notes the
    login before any other write of the tenant.
    """

    __tablename__ = "machine_login"

    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True)
    sub: Mapped[str] = mapped_column(Text, primary_key=True)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class PrincipalBlock(Base):
    """One admin block of a person in MEHO.

    ``sub`` is the person's login id. ``scope`` is ``"*"`` for a block of a
    platform admin (every tenant) or the tenant id as text for a block of a
    tenant admin (that tenant only). MEHO reads the whole table with a cache
    of a few seconds (:mod:`meho_backplane.auth.principal_block`) and refuses
    every request of a blocked login. ``tenant_id`` has no foreign key: a
    block must still hold when the tenant row is gone.
    """

    __tablename__ = "principal_block"

    sub: Mapped[str] = mapped_column(Text, primary_key=True)
    scope: Mapped[str] = mapped_column(Text, primary_key=True)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    blocked_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    blocked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class RunnerWriteAllowlistEntry(Base):
    """One ``remote-write`` capability a runner principal is allowed to execute (#3190).

    Mechanism 2 of the satellite write-path composed gate (Initiative #2901,
    design ``docs/research/2901-satellite-write-path.md`` §3, decision
    ``docs/decisions/satellite-write-path.md``). Each row grants one
    ``(op_pattern, target_scope)`` capability to one runner principal; the set
    of rows for a runner **is** the definition of that runner's write blast
    radius (threats T1/T8). A ``remote-write`` (``caution``) op is minted to a
    runner **only** when its ``op_id`` + target matches one of these rows
    (checked at the central mint,
    :func:`~meho_backplane.operations.gateway_commands.mint_gateway_command`)
    **and** an approval binds it (#3189); the runner independently re-checks
    its own provisioning-config mirror at the edge
    (:func:`~meho_backplane.runner.executor._screen_item`), defence in depth.

    **Not granted at enrollment.** Registering a runner principal
    (:meth:`~meho_backplane.auth.runner_principals.RunnerPrincipalService.register`)
    writes **no** rows here: programmatic enrollment can never grant write
    capability at birth (decision recommendation 2, threat T7). A write
    capability requires a separate human step —
    :meth:`~meho_backplane.auth.runner_write_allowlist.RunnerWriteAllowlistService.grant`,
    reachable only over the operator-gated REST route — so the runner cannot
    widen its own allowlist (its read-only, route-caged token cannot reach the
    grant path). ``created_by_sub`` records the granting human for the audit
    trail, binding the capability at issuance.

    Additive-only (migration-compat contract): a fresh table plus its indexes,
    no ALTER of an existing object (migration ``0095``).
    """

    __tablename__ = "runner_write_allowlist"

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
    # The runner principal this capability is hung off. FK to the row's id
    # (the same value the token's unforgeable ``runner_id`` claim carries).
    runner_principal_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("runner_principal.id"),
        nullable=False,
    )
    # A glob over ``op_id`` (``fnmatch`` semantics): an exact op-class for a
    # minimal Stage-1 allowlist (``k8s.label``) or a prefix
    # (``k8s.secret.*``). Matched by the shared, DB-free gate
    # (:func:`~meho_backplane.runner.satellite_tier.evaluate_remote_write_gate`).
    op_pattern: Mapped[str] = mapped_column(Text, nullable=False)
    # A target-scope cap: ``*`` (any target in the tenant), or a concrete
    # ``str(target.id)`` binding the capability to one target. Matched by the
    # same gate against the work item's resolved target scope.
    target_scope: Mapped[str] = mapped_column(Text, nullable=False)
    # The human operator who granted this capability (never a runner) — the
    # issuance binding that makes the grant a deliberate, auditable human step.
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        # The mint reads "every allowlist row for runner R in tenant T"; the
        # edge never touches this table (it reads its own config mirror).
        Index(
            "runner_write_allowlist_lookup_idx",
            "tenant_id",
            "runner_principal_id",
            postgresql_using="btree",
        ),
        # At most one row per fully-scoped capability, so a re-grant of the
        # same ``(op_pattern, target_scope)`` is idempotent rather than
        # accumulating duplicates.
        Index(
            "uq_runner_write_allowlist_capability",
            "runner_principal_id",
            "op_pattern",
            "target_scope",
            unique=True,
            postgresql_using="btree",
        ),
    )


class AddonPairing(Base):
    """A paired add-on product — a Keycloak service principal + a versioned contract.

    Foundation of Initiative #2900 (#3025). Each row is one *active* pairing
    between the backplane and a sibling add-on product (first consumers:
    meho-automation and other add-ons). Pairing is deliberately **not** connector
    registration: an add-on is a peer control plane beside the narrow waist,
    integrated through the governance planes, not a managed vendor system
    below it.

    Lifecycle
    ---------

    * **pair** negotiates the integration-contract version (both-direction
      minimum-version pinning; see
      :mod:`meho_backplane.operations.addon_pairing_contract`), provisions a
      confidential Keycloak client-credentials client tagged
      ``kind=service`` (``principal_kind=service``; ``tenant_role`` is
      ``read_only``, or ``operator`` when the person chose operations
      access; never admin), and inserts this row.
    * **unpair** deletes the Keycloak client (the authoritative kill switch)
      then hard-deletes this row. The row is intentionally *not* soft-kept:
      an unpaired backplane is byte-identical to a never-paired one, so the
      table holds only live pairings. The append-only ``audit_log`` retains
      the full pair/unpair history.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key; PG ``gen_random_uuid()`` via the migration,
      ORM ``default=uuid.uuid4`` for SQLite / out-of-band inserts.
    * ``tenant_id`` -- UUID NOT NULL, FK to ``tenant.id``. A pairing belongs
      to a real tenant; the ``NO ACTION`` FK prevents deleting a tenant that
      still has live pairings.
    * ``name`` -- Text NOT NULL. The operator-facing add-on handle (e.g.
      ``automation``). Unique within a tenant
      (``addon_pairing_tenant_name_idx``).
    * ``keycloak_client_id`` -- Text NOT NULL UNIQUE. The OAuth ``clientId``
      in Keycloak — conventionally ``addon:<name>`` to keep add-on clients
      visually distinct from agent / runner / user clients. Globally unique
      (Keycloak has no per-tenant client-id namespace).
    * ``keycloak_internal_id`` -- Text NOT NULL. Keycloak's internal UUID for
      the client, used by the unpair path to issue the delete without a
      lookup-by-clientId.
    * ``owner_sub`` -- Text NOT NULL. The ``sub`` of the responsible party
      for this add-on (the NHI governance kill-switch model, as for agent
      principals).
    * ``contract_version`` -- Integer NOT NULL. The **negotiated** contract
      version both sides operate on.
    * ``addon_contract_version`` / ``addon_min_backplane_version`` -- Integer
      NOT NULL. What the add-on brought to the handshake — its advertised
      version and its backplane floor. Retained so the health surface can
      re-evaluate skew against the current backplane version without a
      re-handshake.
    * ``created_by_sub`` -- Text NOT NULL. Operator ``sub`` who paired.
    * ``operations_access`` -- Boolean NOT NULL, default false. Whether the
      add-on may use operations (the choice made at pairing).
    * ``paired_at`` / ``updated_at`` -- ``timestamptz`` NOT NULL. PG server
      defaults; ORM ``lambda: datetime.now(UTC)`` for SQLite.
    * ``last_seen_at`` -- ``timestamptz`` NULL. Stamped by the add-on's
      liveness heartbeat; ``NULL`` until the add-on first checks in.

    Indexes
    -------

    * ``addon_pairing_tenant_name_idx`` -- unique composite on
      ``(tenant_id, name)``. Enforces per-tenant name uniqueness and drives
      the tenant-scoped list / by-name lookup.
    * ``addon_pairing_keycloak_client_id_idx`` -- unique on
      ``keycloak_client_id``.
    """

    __tablename__ = "addon_pairing"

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
    name: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_client_id: Mapped[str] = mapped_column(Text, nullable=False)
    keycloak_internal_id: Mapped[str] = mapped_column(Text, nullable=False)
    # The Keycloak service-account user id (the OIDC ``sub`` the add-on's
    # ``client_credentials`` tokens carry). The join key that binds a
    # produced row (``approval_request.principal_sub`` /
    # ``agent_run.identity_sub``) and a subscription request
    # (``operator.sub``) back to this pairing (#3027 step-event push).
    # NULL for pairings created before migration 0082 -- a NULL never
    # matches a produced ``sub`` (fail-closed) until the add-on re-pairs.
    service_account_sub: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    owner_sub: Mapped[str] = mapped_column(Text, nullable=False)
    contract_version: Mapped[int] = mapped_column(Integer, nullable=False)
    addon_contract_version: Mapped[int] = mapped_column(Integer, nullable=False)
    addon_min_backplane_version: Mapped[int] = mapped_column(Integer, nullable=False)
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # The choice made at pairing: ``True`` gives the add-on login the
    # Operator role and the operations part of its short list of routes
    # (:mod:`meho_backplane.auth.addon_routes`). Migration ``0208``.
    operations_access: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    paired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "addon_pairing_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
        Index(
            "addon_pairing_keycloak_client_id_idx",
            "keycloak_client_id",
            unique=True,
            postgresql_using="btree",
        ),
        # Drives the #3027 produce-time attribution lookup
        # (``service_account_sub == owner_principal_sub``) and the
        # subscription bind (``service_account_sub == operator.sub``).
        Index(
            "addon_pairing_service_account_sub_idx",
            "service_account_sub",
            postgresql_using="btree",
        ),
    )


class AddonStepEvent(Base):
    """One durable step event delivered to a paired add-on (#3027).

    The step-event push contract's durable substrate (Initiative #2900,
    Task #3027): a paired add-on subscribes to a resumable stream of the
    step events that belong to **its own** work — approval outcomes
    (``approval.approved`` / ``approval.rejected`` / ``approval.expired``)
    and dispatch completions (``agent_run.completed``) — replacing the
    at-most-once, count-trimmed Valkey SSE feed a restart would silently
    lose events across.

    Attribution is by identity, enforced at write time: a step event is
    recorded only when the producing row's responsible principal
    (``approval_request.principal_sub`` / ``agent_run.identity_sub``, both
    the add-on's Keycloak service-account ``sub``) matches a pairing's
    :attr:`AddonPairing.service_account_sub`. The row is therefore stamped
    with that ``pairing_id``, and a subscription — bound to the caller's
    own pairing by its token ``sub`` — only ever reads its own rows. An
    event outside the paired principal's lineage is never written into
    another pairing's log, so it can never be delivered.

    Columns
    -------

    * ``seq`` -- ``BIGSERIAL`` primary key. The monotonic resume cursor:
      an add-on resumes with ``WHERE pairing_id = :p AND seq > :after
      ORDER BY seq`` and never misses a committed event across its own
      restarts. That "never misses" property needs commit order to equal
      ``seq`` order per pairing (``seq`` is drawn at INSERT but visible only
      at COMMIT); the recorder guarantees it with a per-pairing advisory
      lock across the assign→commit window
      (:meth:`~meho_backplane.operations.addon_step_events.AddonStepEventService._serialize_pairing_seq`).
      ``BIGSERIAL`` on PG; ``Integer`` autoincrement on SQLite via
      :data:`_PORTABLE_BIG_SERIAL` (same shape as
      :attr:`EventOutbox.event_id`).
    * ``id`` -- UUID. Stable, client-facing event id (distinct from the
      dialect-specific ``seq``) so an add-on can dedupe on reconnect.
    * ``tenant_id`` -- UUID NOT NULL, real ``REFERENCES tenant(id)`` FK.
    * ``pairing_id`` -- UUID NOT NULL, ``REFERENCES addon_pairing(id) ON
      DELETE CASCADE``. Unpair hard-deletes the pairing row, cascading the
      step-event log away so an unpaired backplane is byte-identical to a
      never-paired one.
    * ``event_kind`` -- Text NOT NULL. The step-event discriminator
      (``approval.<decision>``, ``agent_run.completed``). Free-text, same
      discipline as :attr:`EventOutbox.event_kind`.
    * ``work_ref`` -- Text nullable. The external change-ticket reference
      the add-on filters its own work on; ``None`` when the producing row
      carried none.
    * ``audit_id`` -- UUID nullable. Convention-only reference to
      ``audit_log.id`` (no enforced FK, mirroring
      :attr:`~meho_backplane.broadcast.events.BroadcastEvent.audit_id`):
      audit is the canonical record, this is the durable delivery view.
    * ``payload`` -- portable JSON -> JSONB NOT NULL default ``{}``. The
      event-specific body the add-on consumes.
    * ``created_at`` -- ``timestamptz`` NOT NULL DEFAULT ``now()``.

    Migration ``0082``.
    """

    __tablename__ = "addon_step_event"

    seq: Mapped[int] = mapped_column(
        _PORTABLE_BIG_SERIAL,
        primary_key=True,
        autoincrement=True,
    )
    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
        default=uuid.uuid4,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    pairing_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("addon_pairing.id", ondelete="CASCADE"),
        nullable=False,
    )
    event_kind: Mapped[str] = mapped_column(Text, nullable=False)
    work_ref: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    audit_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    payload: Mapped[dict[str, object]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "addon_step_event_pairing_seq_idx",
            "pairing_id",
            "seq",
            postgresql_using="btree",
        ),
        Index(
            "addon_step_event_id_idx",
            "id",
            unique=True,
            postgresql_using="btree",
        ),
    )


class AddonOrchestrationRun(Base):
    """One out-of-process orchestration run's audit-linkage anchor (#3028).

    Initiative #2900 scope item 4. #2086 gave *in-process* dispatches a single
    replay subtree by re-binding ``parent_audit_id`` / ``agent_session_id``
    before a resumed dispatch. A paired add-on orchestrating from *outside* the
    backplane has no in-process parent audit row to hang its per-step
    dispatches off, so this row synthesises one: a stable ``session_id`` (the
    replay anchor every dispatch of the run carries) and the ``anchor_audit_id``
    of the orchestration-root ``audit_log`` row written when the run is first
    opened. Each subsequent ``call_operation`` for the same ``work_ref`` binds
    those two values, so its DISPATCH row nests under the one subtree that
    ``/audit/sessions/{session_id}/replay`` reconstructs.

    The row is the out-of-process analogue of ``ApprovalRequest``'s
    ``{request_audit_id, agent_session_id}`` durable-linkage copies: resolve
    once (open + write the anchor), then re-bind on every later dispatch.

    Schema decisions
    ----------------

    * ``keycloak_client_id`` -- Text NOT NULL. The service principal's OAuth
      clientId (for a paired add-on, equal to
      :attr:`AddonPairing.keycloak_client_id`; unpaired client-credential
      principals open runs too since #3446). The linkage key: a run belongs to
      exactly one principal.
    * ``work_ref`` -- Text NOT NULL. The external change-ticket ref the run
      groups under. Together with ``keycloak_client_id`` it uniquely names a
      run (``addon_orchestration_run_client_work_ref_idx``), which is both the
      race-safe resolve-or-open key and the isolation boundary: a *different*
      paired principal presenting the same work_ref string resolves its own
      row, never another add-on's subtree.
    * ``session_id`` -- UUID NOT NULL. Synthesised replay anchor; the
      ``agent_session_id`` stamped on the anchor row and every dispatch of the
      run.
    * ``anchor_audit_id`` -- UUID NOT NULL. Id of the orchestration-root
      ``audit_log`` row; the ``parent_audit_id`` each dispatch back-links to.
    * ``opened_by_sub`` -- Text NOT NULL. The service-account ``sub`` that
      first opened the run (audit provenance; distinct from the pairing's
      human ``owner_sub``).
    * ``tenant_id`` -- UUID NOT NULL, FK to ``tenant.id`` (the ``NO ACTION``
      soft-FK discipline used across the chassis).

    Indexes
    -------

    * ``addon_orchestration_run_client_work_ref_idx`` -- unique on
      ``(keycloak_client_id, work_ref)``. Globally unique (a Keycloak clientId
      is not namespaced by tenant), so it is not a composite with
      ``tenant_id``.
    """

    __tablename__ = "addon_orchestration_run"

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
    keycloak_client_id: Mapped[str] = mapped_column(Text, nullable=False)
    work_ref: Mapped[str] = mapped_column(Text, nullable=False)
    session_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    anchor_audit_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    opened_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "addon_orchestration_run_client_work_ref_idx",
            "keycloak_client_id",
            "work_ref",
            unique=True,
            postgresql_using="btree",
        ),
    )


#: The capability-surface kinds a paired add-on may advertise under the v1
#: integration contract (#3026). Mirrors
#: :class:`meho_backplane.operations.addon_capability_schemas.CapabilityKind`
#: (the API-facing enum) and the ``addon_capability.kind`` CHECK below — the
#: three are a coordinated change, guarded by ``test_addon_capability_service``
#: so they cannot drift silently. ``models`` owns the tuple (not the enum) to
#: avoid importing the operations layer into the DB layer.
ADDON_CAPABILITY_KINDS: tuple[str, ...] = (
    "meta_tool_family",
    "cli_verb_family",
    "console_panel",
    "event_kind",
)


class AddonCapability(Base):
    """One surface a paired add-on advertises — its capability declaration (#3026).

    Foundation of Initiative #2900's capability-advertisement plane, built on
    the #3025 pairing. Each row is one declared surface (``kind`` + ``name``)
    owned by an :class:`AddonPairing`. The add-on declares its *complete*
    surface set at once (replace-all — a re-declaration deletes the pairing's
    prior rows and inserts the new set), so a dropped capability leaves no
    residue.

    Activation is **not** a column: a capability is *active* only while its
    pairing is present and contract-healthy, re-evaluated live from the
    pairing's negotiated-vs-current contract versions
    (:func:`~meho_backplane.operations.addon_pairing_contract.is_contract_compatible`).
    That keeps "activates surfaces only while paired and healthy" structural
    rather than a stored flag that can drift out of sync with the pairing.

    Schema decisions
    ----------------

    * ``pairing_id`` -- UUID NOT NULL, FK to ``addon_pairing.id`` with
      ``ON DELETE CASCADE``. Unpair hard-deletes the pairing row (#3025); the
      cascade removes the pairing's capability rows in the same operation, so
      deactivation leaves no dead surface. No separate ``tenant_id`` column —
      the tenant is the pairing's, reached through this FK.
    * ``kind`` -- Text NOT NULL, constrained by the ``ck_addon_capability_kind``
      CHECK to :data:`ADDON_CAPABILITY_KINDS`. The versioned capability
      vocabulary at rest; the API rejects unknown kinds earlier (422) via the
      Pydantic enum, so the CHECK is the at-rest guard against a direct insert.
    * ``name`` -- Text NOT NULL. The surface identifier within its kind (a
      meta-tool family, a CLI verb family, a console panel id, an event kind).
    * ``display_label`` -- Text NULL. Optional human label for the surface.
    * ``declared_contract_version`` -- Integer NOT NULL. The pairing's
      negotiated contract version this declaration was advertised against, so
      a declaration stays attributable to its contract after the backplane's
      version advances.
    * ``created_at`` -- ``timestamptz`` NOT NULL. Rows are immutable between
      replace-all declarations (deleted + reinserted, never updated), so one
      creation stamp is sufficient — no ``updated_at``.

    Indexes
    -------

    * ``addon_capability_pairing_kind_name_idx`` -- unique composite on
      ``(pairing_id, kind, name)``. Enforces one row per advertised surface
      per pairing and drives the per-pairing capability lookup.
    """

    __tablename__ = "addon_capability"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    pairing_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("addon_pairing.id", ondelete="CASCADE"),
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    display_label: Mapped[str | None] = mapped_column(Text, nullable=True)
    declared_contract_version: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        sa.CheckConstraint(
            "kind IN ('meta_tool_family', 'cli_verb_family', 'console_panel', 'event_kind')",
            name="ck_addon_capability_kind",
        ),
        Index(
            "addon_capability_pairing_kind_name_idx",
            "pairing_id",
            "kind",
            "name",
            unique=True,
            postgresql_using="btree",
        ),
    )


# ---------------------------------------------------------------------------
# Initiative #2415 (#2499) — gateway assignment + result-ingest storage
# ---------------------------------------------------------------------------


#: Closed set of runner-reported result statuses, mirrored in the
#: ``runner_check_results.status`` CHECK constraint. Tri-state to match
#: the ``runner/wire.py`` ``RunnerResult.status`` vocabulary (#2497): a
#: handler that ran (``ok``), a runner that declined an unsafe item
#: (``refused``), or a handler that raised (``error``). A bare
#: ``ok``/``error`` CHECK would reject the ``refused`` rows #2497's runner
#: legitimately posts.
_RUNNER_RESULT_STATUSES: tuple[str, ...] = ("ok", "refused", "error")


class RunnerAssignmentRow(Base):
    """One satellite runner's current check assignment (Initiative #2415, #2499).

    A single operator-authored document per ``(tenant_id, runner_name)``:
    the ``PUT /api/v1/checks/assignment/{runner}`` route replaces the row
    wholesale. ``items`` stores the *authored* checks
    (``check_ref`` / ``target_name`` / ``op`` / ``params`` /
    ``cadence_seconds``) as JSONB; the runner-facing ``GET`` materialises
    each authored item into a wire ``RunnerWorkItem`` at request time
    (resolving the live target descriptor + the op's ``handler_ref`` /
    ``safety_level``), so target-row drift is picked up on the next poll
    rather than frozen at authoring time.

    ``runner_name`` is a soft-FK to :attr:`RunnerPrincipal.name` (no DB
    FK — the same soft-reference discipline the gateway set uses so
    #2499/#2501 reference a runner by name without coupling to the
    principal table's lifecycle). ``tenant_id`` **is** a real
    ``REFERENCES tenant(id)`` FK: a brand-new clean-slate table, mould
    parity with :class:`RunnerPrincipal` (#2502).
    """

    __tablename__ = "runner_assignments"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK -- clean-slate table, mould parity with runner_principal.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # Soft-FK to runner_principal.name (no DB FK): the gateway set keys
    # runners by name and references them across #2499/#2501 by name.
    runner_name: Mapped[str] = mapped_column(Text, nullable=False)
    items: Mapped[list[dict[str, object]]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=list,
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
    )
    # #2501 dead-man flip marker. ``NULL`` = fresh; non-``NULL`` = the moment
    # the central sweeper declared this runner's workloads unknown (its
    # ``runner_principal.last_seen_at`` fell behind
    # ``multiplier x GATEWAY_LONGPOLL_MAX_WAIT_SECONDS`` on the central clock).
    # Per-runner granularity (one assignment row per ``(tenant_id,
    # runner_name)``); an accepted result ingestion clears it, the sweeper
    # only ever sets it. Timestamp-marker shape mirrors
    # ``web_session.revoked_at`` (NULL = active). ``stale_at IS NOT NULL``
    # maps to the ``UNKNOWN`` state in #2416's five-state rollup (#2506).
    stale_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # How many result batches the runner has set aside (batches MEHO refuses
    # on every try), as the runner last said, and when it set the newest one
    # aside. 0 / NULL until a runner says so.
    set_aside_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    set_aside_last_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        # One assignment document per runner within a tenant; the upsert
        # path keys on this pair.
        Index(
            "runner_assignments_tenant_runner_idx",
            "tenant_id",
            "runner_name",
            unique=True,
            postgresql_using="btree",
        ),
    )


class RunnerCheckResult(Base):
    """One ingested runner check-execution report (Initiative #2415, #2499).

    Persisted by ``POST /api/v1/checks/results`` — one row per accepted
    result in the runner's batch. ``received_at`` is stamped by the
    central clock at ingest (never accepted from the client), because the
    dead-man's switch (#2501) flips workloads stale on the central clock.

    Idempotency: ``(tenant_id, runner_name, result_uid)`` is unique, so a
    re-POST from the runner's on-disk retry spool (#2497) inserts nothing
    and is reported as a duplicate rather than double-counted.
    ``check_ref`` is an opaque per-item string (a soft reference — a
    Sensor UUID from #2416 may ride in it later, with no FK), and the
    ``(tenant_id, runner_name, check_ref, received_at)`` index serves
    #2501's per-check staleness reads.

    ``tenant_id`` is a real ``REFERENCES tenant(id)`` FK (clean-slate
    table, mould parity with :class:`RunnerPrincipal`).
    """

    __tablename__ = "runner_check_results"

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
    runner_name: Mapped[str] = mapped_column(Text, nullable=False)
    # Runner-generated uuid4 hex: the dedup key that makes spool re-posts
    # idempotent.
    result_uid: Mapped[str] = mapped_column(Text, nullable=False)
    check_ref: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    # Runner-level tri-state (ok / refused / error); see
    # ``_RUNNER_RESULT_STATUSES``.
    status: Mapped[str] = mapped_column(Text, nullable=False)
    # The handler's structured payload (a failed probe is still a result,
    # not a runner error); a list for an operation that answers with a list.
    # Nullable: refused/error rows carry none.
    result_payload: Mapped[dict[str, object] | list[object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Central-stamped at ingest -- NOT accepted from the client.
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        # Ingest idempotency: a re-posted spool batch collides here and is
        # counted as a duplicate.
        Index(
            "runner_check_results_uid_idx",
            "tenant_id",
            "runner_name",
            "result_uid",
            unique=True,
            postgresql_using="btree",
        ),
        # #2501 staleness reads: latest result per (runner, check).
        Index(
            "runner_check_results_staleness_idx",
            "tenant_id",
            "runner_name",
            "check_ref",
            "received_at",
            postgresql_using="btree",
        ),
        # The clean-up job deletes rows older than the retention window.
        Index(
            "runner_check_results_received_at_idx",
            "received_at",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            "status IN ('ok', 'refused', 'error')",
            name="ck_runner_check_results_status",
        ),
    )


class RunnerRefusedResult(Base):
    """A runner result that MEHO refused and counted once.

    MEHO refuses a result whose runner time is too far ahead of its clock
    and does not store it. This row says that the counter
    ``runner_check_results_total{outcome="future_time"}`` already rose for
    it, so every MEHO process on the database counts the result once,
    however often its batch is sent. The clean-up job of the runner results
    removes rows older than ``RUNNER_CHECK_RESULTS_RETENTION_DAYS``.
    """

    __tablename__ = "runner_refused_results"

    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True)
    runner_name: Mapped[str] = mapped_column(Text, primary_key=True)
    result_uid: Mapped[str] = mapped_column(Text, primary_key=True)
    refused_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "runner_refused_results_refused_at_idx",
            "refused_at",
            postgresql_using="btree",
        ),
    )


# ---------------------------------------------------------------------------
# G11.2-T3 — per-(principal, op, target) permission model
# ---------------------------------------------------------------------------


class PermissionVerdict(StrEnum):
    """Three-state verdict returned by the permission resolver.

    :attr:`AUTO_EXECUTE` — the op proceeds without human review.
    :attr:`NEEDS_APPROVAL` — the op is parked pending an operator
    decision; the approval queue (G11.2-T4) handles the resume path.
    :attr:`DENY` — the op is refused immediately with a structured,
    agent-reasonable error.

    The vocabulary is intentionally closed: a fourth verdict would
    require a code + migration change, which is the cheapest way to
    prevent drift between the DB layer and the policy engine.
    """

    AUTO_EXECUTE = "auto-execute"
    NEEDS_APPROVAL = "needs-approval"
    DENY = "deny"


#: Closed tuple mirrored in the migration's CHECK constraint.
_PERMISSION_VERDICTS: tuple[str, ...] = tuple(v.value for v in PermissionVerdict)


class AgentPermission(Base):
    """Per-(principal, op-pattern, target-scope) permission grant row.

    G11.2-T3 (#820) under Initiative #803 (the P3 agent identity +
    RBAC + approval gate). One row grants a *principal* (identified by
    their JWT ``sub``) a specific *verdict* for dispatches that match
    an *op_pattern* on a *target_scope*.

    Design decisions
    ----------------

    **Principal is ``sub``, not a dedicated table row.** T1 (#815) adds
    Keycloak-registered agent principals (:class:`AgentPrincipal`); this
    table keeps a *soft* reference on ``principal_sub`` (the JWT ``sub``)
    rather than an FK, consistent with the soft-FK discipline on
    :attr:`AgentDefinition.identity_ref`. The same stable ``sub`` claim
    keys grants for humans and agents alike; the resolver only consults
    agent grants for principals whose token carries
    ``principal_kind=agent`` (see :mod:`meho_backplane.auth.permissions`).

    **op_pattern is an fnmatch glob string.** Examples: ``"*"`` (every
    op), ``"GET:/repos/*"`` (all GitHub repo GET ops), ``"vault.kv.*"``
    (all vault kv ops). The resolver scores patterns by the literal
    prefix before the first glob metacharacter and prefers the most
    specific match; ties fold to the most-restrictive verdict
    (fail-closed).

    **target_scope is NOT NULL, defaulting to ``"*"``.** ``"*"`` means
    "any target"; any other value is a target UUID string the grant is
    scoped to. Storing ``"*"`` rather than ``NULL`` for the any-target
    case keeps the uniqueness key total — a ``NULL`` here would let
    Postgres treat two otherwise-identical any-target rows as distinct
    (``NULL != NULL``) and silently defeat
    ``uq_agent_permission_grant``.

    **verdict drives the policy engine.** The resolver returns the
    most-specific matching row's :class:`PermissionVerdict`. When no row
    matches, the default comes from the op's ``safety_level`` (``safe`` →
    ``auto-execute``; ``caution`` → ``needs-approval``; ``dangerous`` →
    ``deny``). The ``safety_level`` ceiling can *tighten* a grant but
    never loosen it past the per-level cap (``caution`` and ``dangerous``
    grants are capped at ``needs-approval`` — a destructive op is never
    auto-executed, but it *is* grantable up to human approval).

    **Tenant scoping.** Every row is owned by a tenant; the resolver
    only matches rows for the requesting operator's tenant.

    Schema decisions
    ----------------

    * ``id`` — UUID primary key. Same portable :class:`Uuid` shape.
    * ``tenant_id`` — UUID NOT NULL with a real ``REFERENCES tenant.id``
      FK. Clean-slate table; same rationale as :class:`AgentDefinition`.
    * ``principal_sub`` — Text NOT NULL. JWT ``sub`` of the principal.
    * ``op_pattern`` — Text NOT NULL. fnmatch glob; ``"*"`` is a valid
      catch-all grant.
    * ``target_scope`` — Text NOT NULL, default ``"*"``. ``"*"`` = any
      target; otherwise a target UUID string.
    * ``verdict`` — Text NOT NULL, DB-layer ``CHECK`` against the three
      closed values.
    * ``created_by_sub`` — Text NOT NULL. JWT ``sub`` of the
      tenant-admin who created the row.
    * ``created_at`` / ``updated_at`` — ``timestamptz`` NOT NULL.

    Indexes / constraints
    ---------------------

    * ``agent_permission_tenant_principal_idx`` — b-tree on
      ``(tenant_id, principal_sub)`` — the dominant query: "all grants
      for principal P in tenant T."
    * ``uq_agent_permission_grant`` — UNIQUE on ``(tenant_id,
      principal_sub, op_pattern, target_scope)`` — the row is *keyed*
      by this tuple; a duplicate would feed a nondeterministic verdict
      selection. The unique index prevents that at the DB layer.

    The model ships no helper methods — the resolver logic lives in
    :mod:`meho_backplane.auth.permissions`.
    """

    __tablename__ = "agent_permission"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real REFERENCES tenant(id) FK -- same rationale as AgentDefinition.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # JWT ``sub`` of the principal being granted the permission.
    # Soft reference -- no FK to the agent principal table (T1's scope).
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # fnmatch-compatible glob string. "*" = every op.
    op_pattern: Mapped[str] = mapped_column(Text, nullable=False)
    # "*" = any target; UUID string = exactly one target. NOT NULL so
    # the uniqueness key stays total (NULL would defeat the unique index).
    target_scope: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="*",
    )
    # Three-state verdict: "auto-execute" | "needs-approval" | "deny".
    verdict: Mapped[str] = mapped_column(Text, nullable=False)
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
    # G11.2-T6 (#819) time-bounded elevation. NULL = a permanent grant;
    # a non-null UTC timestamp makes the grant expire — the resolver
    # ignores rows past their ``expires_at`` (reverts automatically) and
    # the grant-expiry sweeper deletes them on its periodic tick.
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "agent_permission_tenant_principal_idx",
            "tenant_id",
            "principal_sub",
            postgresql_using="btree",
        ),
        # Drives the elevation-expiry sweeper's "what's expired" scan
        # (G11.2-T6 #819).
        Index(
            "agent_permission_expires_at_idx",
            "expires_at",
            postgresql_using="btree",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "principal_sub",
            "op_pattern",
            "target_scope",
            name="uq_agent_permission_grant",
        ),
        sa.CheckConstraint(
            _ck_in("verdict", _PERMISSION_VERDICTS),
            name="ck_agent_permission_verdict",
        ),
    )


class _StandingGrantColumns:
    """Columns shared by the two standing-grant tables (#4622).

    :class:`ServicePrincipalGrant` holds the standing grants.
    :class:`SandboxDeleteGrant` holds the delete grants of an older release;
    no code reads them. The two tables have one shape.
    """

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
    # JWT ``sub`` of the service principal the grant authorises. Soft
    # reference (no FK) -- same discipline as AgentPermission.principal_sub.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # Exactly one operation id (no glob). Raw HTTP ops are ``"POST:/path"``;
    # typed / composite ops are dotted (``"gh.composite.repo_create"``).
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    # The ``"<impl_id>-<version>"`` connector string the dispatcher resolves
    # (same shape as ApprovalRequest.connector_id).
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    # NULL keys a targetless / tenant-wide op; a UUID keys exactly one
    # target. Matched exactly at dispatch (no any-target wildcard).
    target_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    # Target *selector* (#3349), an alternative to a concrete ``target_id``:
    # a grant with a selector matches any dispatch whose target fingerprint
    # satisfies it, so an operator can authorise an op on targets that do
    # not yet exist (a blueprint that registers its own appliances mid-run).
    # ``target_product`` matches the target's ``product`` exactly;
    # ``target_name_pattern`` is an ``fnmatch`` glob over the target ``name``.
    # A selector grant keys ``target_id IS NULL`` with at least one of these
    # non-NULL; a pure targetless grant keys all three NULL. The wildcard is
    # requested explicitly here (never implied by a NULL ``target_id``), and
    # matching is still exact on ``(tenant, principal_sub, op_id,
    # connector_id)`` — deny-by-default is preserved.
    target_product: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_name_pattern: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Operator's upfront justification (the review flow requires it).
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # NULL = a standing (permanent) grant; a future UTC timestamp bounds it.
    # The dispatch lookup ignores rows past their ``expires_at``.
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Soft-delete marker: NULL = live, non-NULL = revoked at that time.
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    revoked_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Optional reason the operator gave when revoking (#3489). NULL when the
    # revoke carried no reason, and on every live row.
    revoked_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Set when a new grant with the same key was made after this one ended
    # (#5424). It takes the ended row out of the two unique indexes, so the
    # new grant needs no revoke first. The row stays in the history.
    replaced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )


def _standing_grant_table_args(table: str) -> tuple[Index, ...]:
    """The four indexes every standing-grant table carries, named per table.

    * ``<table>_lookup_idx`` -- b-tree on ``(tenant_id, principal_sub,
      op_id)`` -- the dispatch-time query.
    * ``uq_<table>_targeted`` / ``uq_<table>_targetless`` -- two **partial**
      unique indexes enforcing "at most one active grant per fully-scoped
      key". Split because the nullable ``target_id`` would otherwise defeat
      a single unique index on the targetless case (``NULL != NULL``), and
      scoped to ``revoked_at IS NULL AND replaced_at IS NULL`` so a revoked
      scope, or one whose grant ended (#5424), can be granted again.
      Since #3349 the ``…_targetless`` index is narrowed to *pure*
      targetless grants (``target_product`` and ``target_name_pattern`` both
      NULL); selector grants (#3349) also key ``target_id IS NULL`` but
      carry their own CRUD-layer uniqueness check.
    * ``<table>_expires_at_idx`` -- b-tree on ``expires_at``.
    """
    targetless_where = (
        "target_id IS NULL AND target_product IS NULL "
        "AND target_name_pattern IS NULL AND revoked_at IS NULL AND replaced_at IS NULL"
    )
    targeted_where = "target_id IS NOT NULL AND revoked_at IS NULL AND replaced_at IS NULL"
    return (
        Index(
            f"{table}_lookup_idx",
            "tenant_id",
            "principal_sub",
            "op_id",
            postgresql_using="btree",
        ),
        Index(
            f"uq_{table}_targeted",
            "tenant_id",
            "principal_sub",
            "op_id",
            "connector_id",
            "target_id",
            unique=True,
            postgresql_where=sa.text(targeted_where),
            sqlite_where=sa.text(targeted_where),
        ),
        Index(
            f"uq_{table}_targetless",
            "tenant_id",
            "principal_sub",
            "op_id",
            "connector_id",
            unique=True,
            postgresql_where=sa.text(targetless_where),
            sqlite_where=sa.text(targetless_where),
        ),
        Index(
            f"{table}_expires_at_idx",
            "expires_at",
            postgresql_using="btree",
        ),
    )


class ServicePrincipalGrant(_StandingGrantColumns, Base):
    """Standing scoped auto-approval grant for a service principal (#3151 / #3152).

    A paired consumer add-on drives long multi-step workflows through the
    backplane as a **service principal** (OAuth2 client-credentials,
    ``principal_kind = service``). Its own workflow model has a single
    deliberate human-approval gate near the end, but the run never reaches
    it unattended: the non-agent policy gate
    (:func:`meho_backplane.operations._validate._non_agent_verdict`) parks
    every ``requires_approval`` op — and, since #3152, every mutating
    ``caution`` / ``dangerous`` op — so a ~10-step build parks a dozen
    times before the modeled gate.

    One row authorises exactly one
    ``(principal_sub, op_id, connector_id, target_id)`` tuple in a tenant
    to run **unattended**. Creating the grant IS the operator's upfront
    review (deny-by-default absent a match), so every scope is explicit —
    **no wildcards** on ``principal_sub`` or ``op_id`` (contrast
    :class:`AgentPermission`, whose ``op_pattern`` is an fnmatch glob for
    the *agent* verdict model). The grant list is the **floor** of what
    runs unattended, never a bypass of a modeled gate: delete-shaped ops
    are refused at creation
    (:func:`meho_backplane.operations.service_grants.ServicePrincipalGrantService.create`).

    Design decisions
    ----------------

    **Principal is ``sub``, not an FK.** Same soft-reference discipline as
    :attr:`AgentPermission.principal_sub`. Unlike agent grants there is no
    server-side service-principal registry to validate against (a service
    principal is any Keycloak client-credentials client carrying
    ``principal_kind=service``), so an unenforceable-principal check is not
    possible; a grant whose ``principal_sub`` never authenticates simply
    sits inert.

    **Enforcement is SERVICE-only.** The gate consults these rows solely
    for ``principal_kind == service`` tokens. A human ``USER`` operator
    keeps the v0.2 default-allow + queue-on-``requires_approval`` contract
    (they are their own approver); agents use :class:`AgentPermission`.

    **Revocation is a soft-delete.** ``revoked_at`` (+ ``revoked_by_sub``)
    is stamped rather than the row deleted, so a revoked grant stays
    visible in the grant history — same forensic visibility as a human
    approval decision. Expiry (``expires_at``) and revocation are both
    honoured **at dispatch time** by the lookup filter; no sweeper is
    needed (an expired / revoked row simply stops matching).

    Indexes / constraints
    ---------------------

    * ``service_principal_grant_lookup_idx`` — b-tree on
      ``(tenant_id, principal_sub, op_id)`` — the dispatch-time query.
    * ``uq_service_principal_grant_targeted`` / ``…_targetless`` — two
      **partial** unique indexes enforcing "at most one active grant per
      fully-scoped key". Split because the nullable ``target_id`` would
      otherwise defeat a single unique index on the targetless case
      (``NULL != NULL``), and scoped to ``revoked_at IS NULL AND replaced_at
      IS NULL`` so a revoked scope, or one whose grant ended (#5424), can be
      granted again. Since #3349 the ``…_targetless`` index is
      narrowed to *pure* targetless grants (``target_product`` and
      ``target_name_pattern`` both NULL); selector grants (#3349) also key
      ``target_id IS NULL`` but carry their own CRUD-layer uniqueness check.
    """

    __tablename__ = "service_principal_grant"
    __table_args__ = _standing_grant_table_args("service_principal_grant")


class SandboxDeleteGrant(_StandingGrantColumns, Base):
    """A delete grant of an older release (#4622). The rows stay as data.

    Same shape as :class:`ServicePrincipalGrant`, in its own table. An
    older release let a tenant admin make such a grant for an operation
    with a delete sign. MEHO makes no delete grant any more, and no code
    reads this table for a call: every delete waits by its risk level.
    The table stays, because a database step only adds.
    """

    __tablename__ = "sandbox_delete_grant"
    __table_args__ = _standing_grant_table_args("sandbox_delete_grant")


class ServicePrincipalReadScope(Base):
    """The targets a service principal may read (#4992).

    A service principal runs every ``safe`` operation at once on every
    target of its tenant. A person can narrow that with a **read scope**:
    one row per ``(tenant, principal_sub)`` holding a list of entries. Each
    entry is one target id, one target selector (``target_product`` and/or
    ``target_name_pattern``, the same shapes a standing grant uses, so a
    target registered later can match), or ``no_target`` (allow calls that
    have no target). A ``safe`` call on a target outside the scope is
    refused (``read_scope_denied``,
    :func:`meho_backplane.operations.service_read_scopes.read_scope_denial`).
    A principal without a row is not limited.

    ``entries`` is a JSON list; the shape of one entry is
    :class:`~meho_backplane.operations.service_read_scope_schemas.ReadScopeEntry`.
    The scope is read as a whole on every service-principal read, so the
    entries live in one row instead of one row each. Setting the scope
    replaces the whole row; clearing deletes it. Only a person writes it
    (``api/v1/service_read_scopes.py``). Changes keep today's rules
    (grants or approval); the scope limits only calls that run at once.
    """

    __tablename__ = "service_principal_read_scope"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), ForeignKey("tenant.id"), nullable=False)
    # JWT ``sub`` of the service principal. Soft reference, no FK -- same
    # discipline as ServicePrincipalGrant.principal_sub.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    entries: Mapped[list[dict[str, object]]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False
    )
    set_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    set_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id", "principal_sub", name="uq_service_principal_read_scope_principal"
        ),
    )


class RunApproval(Base):
    """A person's approval of the operation list of one automation run (#4126).

    A service principal (the automation add-on) asks for it with its run
    reference (``work_ref``) and the list of operations the run may use.
    Each entry is a ``connector_id``, an ``op_id`` and one target, a target
    kind (``target_product``, only when the tenant setting
    :attr:`Tenant.run_approval_target_kinds_enabled` is on), or no target.
    A person approves the whole list once. Then a call of that principal
    with that ``Meho-Work-Ref`` that matches an entry runs without a new
    approval; the policy gate writes one ``approval.decision`` audit row
    that names this row
    (:func:`meho_backplane.operations.run_approvals.consult_and_record_run_approval`).

    The approval is keyed on the token subject (``principal_sub``), never
    on a client name. A row is live while it is approved, not revoked, not
    ended and before ``expires_at``. Rows are never deleted, so the history
    stays visible. Destructive operations are never covered.

    ``expired_at`` is written by the next request of the same run, when the
    row is past ``expires_at``. Until then the dead row still holds the
    run's slot in ``run_approval_open_run_idx``, the partial unique index
    that lets one run hold at most one open row (not revoked, not ended,
    not recorded as expired). Two requests for the same run that arrive at
    the same time both pass the check in the service; the index lets only
    one of them insert
    (:meth:`meho_backplane.operations.run_approvals.RunApprovalService.request`).
    """

    __tablename__ = "run_approval"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), ForeignKey("tenant.id"), nullable=False)
    # JWT ``sub`` of the service principal that asked. Soft reference, no FK
    # -- same discipline as ServicePrincipalGrant.principal_sub.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # OAuth client id of the login that asked. MEHO finds the add-on pairing
    # by it when a person approves the list (operations/people_behind.py).
    # NULL on a list from before migration 0178.
    principal_client_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    work_ref: Mapped[str] = mapped_column(Text, nullable=False)
    entries: Mapped[list[dict[str, object]]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The role and the relation that the one approve rule read for the
    # person who approved it (operations/run_approvals.py). A call asks the
    # rule again with them (operations/run_approval_gate.py). NULL on a row
    # approved before migration 0209: such a row covers no call.
    approver_role: Mapped[str | None] = mapped_column(Text, nullable=True)
    approver_relation: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_sub: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("run_approval_lookup_idx", "tenant_id", "principal_sub", "work_ref"),
        # Matches migration 0143: at most one open row per (tenant, token
        # subject, run reference).
        Index(
            "run_approval_open_run_idx",
            "tenant_id",
            "principal_sub",
            "work_ref",
            unique=True,
            postgresql_where=sa.text(
                "revoked_at IS NULL AND ended_at IS NULL AND expired_at IS NULL"
            ),
            sqlite_where=sa.text("revoked_at IS NULL AND ended_at IS NULL AND expired_at IS NULL"),
        ),
    )


class SandboxModeState(Base):
    """The stored sandbox mode: exactly one row, fixed for the database (#4622).

    An older release wrote the row at its first start and checked it at
    every start. MEHO no longer reads or writes it: sandbox mode is gone,
    and test mode (:mod:`meho_backplane.yolo_mode`) stores nothing. The
    table stays, because a database step only adds.
    """

    __tablename__ = "sandbox_mode_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    sandbox_mode: Mapped[bool] = mapped_column(Boolean, nullable=False)
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (sa.CheckConstraint("id = 1", name="ck_sandbox_mode_state_single_row"),)


class EmbeddingState(Base):
    """Which embedding model made the stored vectors: exactly one row.

    The migration writes the model the install runs at upgrade time. MEHO
    compares the row with ``RETRIEVAL_EMBEDDING_MODEL`` at every start and
    logs ``embedding_model_mismatch`` when they differ. The command
    ``python -m meho_backplane.retrieval.reembed`` updates the row after it
    has embedded every stored vector again.
    """

    __tablename__ = "embedding_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    model: Mapped[str] = mapped_column(Text, nullable=False)
    dimension: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (sa.CheckConstraint("id = 1", name="ck_embedding_state_single_row"),)


class OperationCatalogState(Base):
    """Which release last wrote the built-in operation rows: one row (#5019).

    Written by :func:`~meho_backplane.operations.typed_register.run_typed_op_registrars`
    in the same transaction as the typed and composite
    :class:`EndpointDescriptor` rows, so it changes only when those rows
    change. ``written_by_release`` is the commit hash of the build
    (``GIT_SHA``, as ``GET /version`` reports it). A pod compares it with
    its own release to notice rows written by another release.
    """

    __tablename__ = "operation_catalog_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    written_by_release: Mapped[str] = mapped_column(Text, nullable=False)
    written_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (sa.CheckConstraint("id = 1", name="ck_operation_catalog_state_single_row"),)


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
# Approval queue (G11.2-T4 / #817)
# ---------------------------------------------------------------------------


class ApprovalRequestStatus(StrEnum):
    """Closed lifecycle status of an :class:`ApprovalRequest`.

    Initiative #803 (G11.2 Agent permission model), Task #817 (T4). The
    approval queue parks a ``requires_approval`` dispatch durably; the
    row walks a simple five-state lifecycle enforced by the service
    (:mod:`meho_backplane.operations.approval_queue`).

    Members:

    * :attr:`PENDING` -- the request was written but no decision has
      been made (initial state on insert). The associated agent run (if
      any) is in ``awaiting_approval``.
    * :attr:`APPROVED` -- an authorized operator approved the request;
      the dispatcher has re-executed the original call. Terminal.
    * :attr:`REJECTED` -- an authorized operator rejected the request;
      the original call was not executed. Terminal.
    * :attr:`EXPIRED` -- the ``expires_at`` deadline passed without a
      decision; the expiry sweep transitioned the row and wrote the
      decision audit row. Terminal.
    * :attr:`WITHDRAWN` -- the sender took its own pending request back
      (#4987). Not a decision: ``reviewed_by`` stays NULL, and
      ``withdrawn_at`` / ``withdraw_reason`` say when and why. The
      original call was not executed. Terminal.

    The enum and the ``CHECK (status IN (...))`` constraint on the DB
    table move in lock-step (migration ``0023``, widened by ``0119``); the
    drift guard
    :func:`tests.migrations.test_migration_0119_approval_withdrawn.test_status_check_matches_enum`
    asserts equality at unit-test time.
    """

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    WITHDRAWN = "withdrawn"


#: Closed ``approval_request.status`` vocabulary derived from the enum --
#: kept in sync with migration ``0119``'s ``_STATUSES_WITH_WITHDRAWN``
#: literal. The drift guard asserts equality so the two never diverge.
_APPROVAL_REQUEST_STATUSES: tuple[str, ...] = tuple(s.value for s in ApprovalRequestStatus)

#: What an operator found when they checked the target of an approved run
#: whose outcome MEHO does not know (#5026). Kept equal to
#: ``OutcomeCheckVerdict`` in ``operations/approval_outcome_check.py``.
_APPROVAL_OUTCOME_CHECK_VERDICTS: tuple[str, ...] = ("happened", "did_not_happen")

#: Why a checked request was on the "outcome unknown" list (#5026). Kept
#: equal to ``OutcomeUnknownReason`` in ``operations/approval_outcome_check.py``.
_APPROVAL_OUTCOME_CHECK_REASONS: tuple[str, ...] = ("uncertain", "started_no_result")


class ApprovalRequest(Base):
    """One pending (or decided) approval request for a ``requires_approval`` op.

    Initiative #803 (G11.2 Agent permission model), Task #817 (T4). When
    the policy gate returns ``requires_approval=True`` for an agent
    principal, the dispatcher creates one of these rows instead of
    executing the op. The row parks the dispatch durably (process
    restarts cannot lose it), surfaces the pending request to human
    reviewers, and provides the resume hook: approve → re-dispatch with
    the original params; reject → abort cleanly.

    Two synchronous audit rows accompany every approval request:

    1. A **"request"** audit row written when the pending row is created
       (same transaction). ``method='APPROVAL'``, ``path='approval.request'``.
    2. A **"decision"** audit row written when the request transitions to
       ``approved`` / ``rejected`` / ``expired`` (same transaction). The
       decision row is **not** inserted until the row's status commits —
       mirroring the dispatcher's synchronous-audit invariant.

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. PG-side ``gen_random_uuid()``; ORM
      ``default=uuid.uuid4`` for SQLite.

    * ``tenant_id`` -- UUID NOT NULL, real FK to ``tenant.id``. Clean-
      slate table; hard FK enforced (no ondelete — tenant deletion must
      clear requests first). Same discipline as ``agent_run`` (0017).

    * ``run_id`` -- UUID nullable, soft-FK to ``agent_run.id``. Set when
      the request came from an in-flight agent run; NULL otherwise. Soft
      FK mirrors ``audit_log.agent_session_id`` (0014).

    * ``principal_sub`` / ``principal_act`` -- RFC 8693 ``sub`` / ``act``
      pair from the dispatching operator. ``sub`` NOT NULL (every request
      has a responsible principal); ``act`` nullable (NULL for direct human
      calls without delegation).

    * ``principal_name`` -- Text nullable. The requester's human display
      name, captured at park time from the JWT ``name`` claim
      (``Operator.name``) so approvals surfaces render a name alongside
      ``principal_sub`` without a second lookup (#3300). Same
      hoist-at-write pattern as ``audit_log.principal_name`` (#1212); NULL
      when the token carried no name (fail-open) and on pre-0097 rows.
      Display name only -- never email or other profile fields. Added by
      migration ``0097``. For a machine token without a ``name`` claim
      it is the registered agent name or the client id (#3885).

    * ``principal_kind`` -- Text nullable. The requester's
      ``principal_kind`` (``user`` / ``agent`` / ``service`` / ``runner``),
      saved at park time so the console and the CLI can mark a machine
      requester as not a person (#3885). NULL on rows parked before
      migration ``0149``.

    * ``op_id`` / ``connector_id`` -- the operation + connector the
      dispatcher was asked to call. Stored verbatim for resume.

    * ``target_id`` -- UUID nullable, soft-FK (no clause). The target the
      dispatch was scoped to; NULL for tenant-wide ops. Same discipline as
      ``audit_log.target_id`` (0004).

    * ``params_hash`` -- keyed hash (HMAC-SHA256, 64 hex characters) of the
      canonicalised params, every value included
      (from :func:`~meho_backplane.operations._validate.compute_params_hash`).
      The swap-defence value: a caller-supplied params dict on the REST
      ``/approve`` path is re-hashed against this to detect substitution
      between request and approval. A request parked before the keyed hash
      holds the plain SHA-256;
      :func:`~meho_backplane.operations._validate.params_hash_matches`
      accepts both.

    * ``preview_hash`` -- Text nullable. The preview-result-hash binding
      for the ``destructive`` tier (#3197, decision requirement 2). SHA-256
      hex over the canonicalised *resolved preview envelope* of the
      identical ``(connector_id, op_id, target, params)``
      (:func:`~meho_backplane.operations._request_preview.compute_preview_hash`),
      recorded at park time and re-verified when the request is approved.
      Distinct from ``params_hash``: that hashes the request *params*; this
      hashes the *preview result* the approver was shown ("exactly what
      dies"). NULL for every non-``destructive`` request (the binding is a
      destructive-tier requirement only) and for pre-0086 rows. Added by
      migration ``0086``.

    * ``params`` -- JSON nullable (JSONB on PG). The original dispatch
      params, stored verbatim (#1503) so a parked **direct** operator op
      approved via ``/decide`` or MCP by-id — surfaces that hold only the
      request id, not the params — can re-dispatch with the stored params
      rather than only recording the decision. Nullable so pre-0036 rows
      remain valid. Internal re-dispatch input; never serialised onto a
      read view or broadcast frame. Each secret-named value in it (a
      password or a licence key inside a deployment spec) is replaced by a
      marker as soon as the run claim is won or the request ends without a
      run (``approval_queue.claim_resume`` / ``end_run_input``); migration
      ``0132`` did the same for the rows that were already decided.

    * ``proposed_effect`` -- JSON (JSONB on PG). Human-readable summary of
      what the op would do if approved; populated at queue time; JSONB for
      GIN filtering. NOT NULL, DEFAULT ``{}``.

    * ``status`` -- Closed enum, DB ``CHECK``, default ``'pending'``.

    * ``reviewed_by`` -- Text nullable. ``sub`` of the approver / rejecter.

    * ``reviewed_by_name`` -- Text nullable. The reviewer's human display
      name, captured at decision time from the deciding operator's JWT
      ``name`` claim -- the peer of ``principal_name`` for ``reviewed_by``
      (#3300). NULL before a decision, when the reviewer's token carried
      no name (fail-open), and on pre-0097 rows. Added by migration
      ``0097``.

    * ``decided_at`` -- ``timestamptz`` nullable. Stamped on decision.

    * ``created_at`` -- ``timestamptz`` NOT NULL.

    * ``expires_at`` -- ``timestamptz`` nullable. Expiry deadline; NULL
      means no deadline.

    * ``work_ref`` -- Text nullable. The external change-ticket reference
      that authorised the dispatch (work_ref I2-T1 #1659) -- an opaque
      string such as ``"gh:evoila/meho#1"``, captured at creation from
      :data:`meho_backplane.operations._audit.work_ref_var` (the same
      ContextVar that carries the value onto ``audit_log.work_ref``, 0039
      / #1655). Re-bound from this row on re-dispatch so the approved
      op's audit rows inherit the ref. NULL when no work_ref was bound.
      No FK -- same soft-reference discipline as ``run_id`` / ``target_id``.
      Added by migration ``0040``.

    * ``agent_session_id`` -- UUID nullable, soft-FK into the G8.2 session
      graph (mirrors ``audit_log.agent_session_id``, 0014). The session
      the parking dispatch belonged to, captured at creation via
      :func:`~meho_backplane.operations._audit.resolve_agent_session_id`
      (the agent run id inside an agent loop; the ``Mcp-Session-Id`` for
      a direct MCP operator dispatch). Re-bound from this row on
      re-dispatch so the approved op's audit row anchors in the
      originating session's replay tree (#2086). NULL when the park
      happened outside any session. Added by migration ``0053``.

    * ``request_audit_id`` -- UUID nullable, soft-FK to ``audit_log.id``.
      The primary key of the ``approval.request`` audit row written in
      the same transaction as this row (the durable audit record of the
      parking call). The decision audit rows and the resumed dispatch's
      audit row set their ``parent_audit_id`` to this value, which links
      the park → decide → execute chain into one replay subtree (#2086).
      NULL only on pre-0053 rows. Added by migration ``0053``.

    * ``resumed_at`` -- ``timestamptz`` nullable. The exactly-one-resumer
      claim (#2293): the UTC time the winning resumer claimed the single
      post-approval execution, or NULL while unclaimed. Every dispatcher
      of an approved op (the in-process agent waiter, the shared
      :func:`resume_dispatch_after_approval` operator path, any future
      resumer) must win the atomic claim
      (:func:`~meho_backplane.operations.approval_queue.claim_resume` --
      ``UPDATE ... SET resumed_at = now WHERE resumed_at IS NULL``) before
      it re-dispatches ``_approved=True``; the winner (one row touched)
      executes, a loser (zero rows) no-ops. Set exactly once, never
      cleared (a one-way latch). NULL on pre-0055 rows means "never
      resumed" -- the same claimable starting state a freshly-parked
      request has. No FK, no index. Added by migration ``0055``.

    * ``resume_result`` -- JSON nullable (JSONB on PG). The reduced /
      handle-shaped :class:`~meho_backplane.connectors.schemas.OperationResult`
      envelope of the approved re-dispatch (#3209), captured on the
      exactly-one-resumer winning path
      (:func:`resume_dispatch_after_approval`). The paired consumer that
      parked a **non-idempotent** op (VCF ``bringup.start``) reads it back —
      principal-scoped to the request owner — via
      ``GET /api/v1/approvals/{id}/result`` to resume by poll instead of a
      second submit. It is the same reduced envelope the approver already
      sees inline: a set-shaped response rides a JSONFlux ``handle``
      (v0.1-spec §4), never a raw body, plus the ``extras.approval_guidance``
      stamp the store adds for the run summary (#5377). NULL until captured — a pending /
      rejected / expired row, an agent-run request resumed in-process (which
      does not route through the shared operator resume path), and every
      pre-0096 row keep NULL. Internal to the ``/result`` surface only; like
      ``params`` it is never projected onto the default read view or a
      broadcast frame. Added by migration ``0096``.

    * ``resume_parent`` -- JSON nullable (JSONB on PG). The parent composite
      to re-enter when this row is a parked composite **sub-op** (#3351):
      ``{"op_id": <composite op_id>, "params": <composite params>}``, captured
      at park time from
      :data:`~meho_backplane.operations.composite.composite_dispatch_var`,
      plus two optional keys (#4217): ``"state"``, the JSON the composite
      saved for the re-entry (read back with
      :func:`~meho_backplane.operations.composite.composite_resume_state`),
      and ``"after_main_effect": true`` when the parked step runs after the
      composite's main change exists. Such a re-entry continues at the
      parked step instead of running the composite from the start, and may
      wait for approval again.
      A composite's governed sub-op parks under its sub-op governance key +
      identity-only gate params, which is not a dispatchable descriptor call,
      so the shared resume path re-dispatches this parent composite
      ``_approved=True`` with the approved sub-op pre-cleared
      (:data:`~meho_backplane.operations.composite.composite_resume_var`) —
      reproducing the whole governed step through the normal dispatch path
      instead of the un-executable raw key. The resume runs under the
      approving reviewer, who auto-executes every governed sub-op (all
      ``dangerous`` + ``requires_approval=False``), so the composite completes
      in that single pass; a later step that needs its own approval waits
      again. The optional key ``"steps"`` lists the steps the composite's run
      already went through, with their results, so a re-entry does not send
      them again (:mod:`~meho_backplane.operations.composite_steps`). NULL for
      every non-composite (direct-op) park — those keep
      the unchanged generic re-dispatch of ``op_id`` — and on pre-0099 rows.
      Internal resume input only; like ``params`` it is never projected onto a
      read view or a broadcast frame. Added by migration ``0099``.

    * ``resume_parent_params_hash`` -- Text nullable. The keyed check value
      of the whole ``resume_parent`` (its ``op_id``, ``params``, ``state``,
      ``after_main_effect``, ``steps`` and ``request_sent``), made when the
      step's request is stored
      (:func:`~meho_backplane.operations.approval_parent_check.parent_check_value`).
      Made from the full parent also when its inputs are kept only in the
      encrypted one-time store. Before the step runs after approval, MEHO
      checks the parent it is about to re-enter against it, on both resume
      paths
      (:func:`~meho_backplane.operations.approval_queue.refuse_resume_if_parent_changed`).
      A step request with no such value, or with a value made by an earlier
      version over the params only, never runs. NULL for a request that is
      not a step. Added by migration ``0197``.

    * ``release_id`` -- Text nullable. The MEHO release the request was
      made under (#5030): the full ``GIT_SHA`` plus the ``CHART_VERSION``
      when set (:func:`~meho_backplane.version.running_release_id`). A
      person approves one exact release. At start-up a ``pending`` request
      from another release expires, and an approved request from another
      release is refused before it runs. NULL on rows saved before this
      column (they count as an older release) and on rows made by a build
      with no release identity (local development). Added by migration
      ``0120``.

    * ``target_hash`` -- Text nullable. A SHA-256 over the target's
      connection settings (host, port, credentials path, TLS settings,
      extras and the other fields that decide where and how MEHO
      connects) when the request was made
      (:func:`~meho_backplane.operations.approval_queue.compute_target_hash`).
      An approved run checks it against the target as it is now and
      refuses to run when it differs. NULL for a request with no target
      and on rows saved before this column. Added by migration ``0130``.

    * ``rights_change`` -- Boolean nullable. The rights-change mark: ``True``
      when the request changes who has rights (groups, roles, categories,
      labels, the policy file). Then only an admin approves it, with a click
      in the web console; the admin may be the requester
      (:func:`~meho_backplane.operations.grant_approval.check_rights_change_approval`).
      NULL on every other request. Added by migration ``0153``.

    * ``approver_roles``, ``approver_rule``, ``approver_category`` and
      ``approver_install_category`` -- nullable. An older release stored
      here the login group kinds that the ``routing`` section of a policy
      file let approve the request, the routing entries that set them, and
      the categories it matched on. MEHO stamps none of them on a new
      request and reads none at the click: the one approve rule decides
      who may approve. The columns stay, because a database step only
      adds (migrations ``0167`` and ``0173``).

    * ``reveal_secret`` -- Boolean NOT NULL DEFAULT ``false``. The requester
      asked for the hidden values of the answer (``reveal_secret: true``;
      an agent is refused before the call waits). It is not a parameter of
      the operation: it is not in ``params``, not in the encrypted payload
      of a credential write, and not part of ``params_hash``. Every
      approved run reads it here, also the re-run of a failed credential
      write, whose encrypted input the first run deleted. ``false`` on rows
      saved before this column. Added by migration ``0131``.

    * ``allowed_connectors`` -- JSON nullable. The connector ids a hosted
      agent with a connector list could use when its call started to wait
      (:mod:`~meho_backplane.operations._target_connector_limit`). The run
      after the approval binds the list again, so the call and every step
      of a multi-step operation stay on targets of those connectors. NULL
      for a caller without a connector list and on rows saved before this
      column. Added by migration ``0175``.

    Indexes
    -------

    * ``approval_request_tenant_created_at_idx`` -- ``(tenant_id, created_at)``.
    * ``approval_request_status_idx`` -- ``status``.
    * ``approval_request_run_id_idx`` -- ``run_id``.
    * ``approval_request_work_ref_idx`` -- ``work_ref``.
    """

    __tablename__ = "approval_request"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK -- clean-slate substrate (see class docstring).
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # Soft-FK to agent_run.id -- NULL for non-agent-run requests.
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # RFC 8693 delegation pair -- mirrors agent_run.identity_sub / _act.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    principal_act: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Requester display name, captured at park time from the JWT ``name``
    # claim (``Operator.name``) so every approvals surface can render a
    # human name alongside ``principal_sub`` without a second identity
    # lookup (#3300). The same hoist-at-write pattern ``audit_log`` uses for
    # ``principal_name`` (#1212): there is no ``sub`` -> name join table, so
    # the name is cached on the row at the moment the requester's credential
    # parked the op. NULL when the token carried no name (fail-open: the
    # surface degrades to the raw sub it shows today) and for pre-0097 rows.
    # Display name only -- no email / groups / other profile fields. Added
    # by migration ``0097``.
    principal_name: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The requester's principal kind (#3885), so the approval surfaces can
    # mark an agent requester as not a person. NULL before migration 0149.
    principal_kind: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Dispatch coordinates for resume.
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    target_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    params_hash: Mapped[str] = mapped_column(Text, nullable=False)
    # Original dispatch params, stored verbatim so any approval surface
    # (REST /decide, MCP by-id approve) can re-dispatch a parked *direct*
    # operator op without the approver re-supplying them (#1503). REST
    # /approve still supplies them in-band and verifies them against
    # params_hash; the in-process agent-run resume uses its own in-memory
    # params and ignores this column. Nullable so pre-0036 rows (which
    # have no stored params) stay valid; a row written on or after 0036
    # always carries the params. Internal re-dispatch input only -- never
    # surfaced on a read view or broadcast frame (the swap-defence hash
    # and the redacted proposed_effect remain the reviewer-facing fields).
    params: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    execution_handle: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, unique=True)
    # Preview-result-hash binding for the ``destructive`` tier (#3197).
    # SHA-256 hex over the canonicalised resolved preview envelope of the
    # identical (connector_id, op_id, target, params); stamped at park time
    # and re-verified at approve time. Distinct from ``params_hash`` (which
    # hashes params, not the preview result). NULL for every non-destructive
    # request and for pre-0086 rows.
    preview_hash: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Proposed effect -- human-readable summary for the reviewer.
    proposed_effect: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=ApprovalRequestStatus.PENDING.value,
    )
    reviewed_by: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Reviewer display name, captured at decision time from the deciding
    # operator's JWT ``name`` claim (``Operator.name``), the peer of
    # ``principal_name`` for the ``reviewed_by`` sub (#3300). NULL until a
    # decision lands, when the reviewer's token carried no name (fail-open
    # to the raw ``reviewed_by`` sub), and on pre-0097 rows. Display name
    # only. Added by migration ``0097``.
    reviewed_by_name: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    decided_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # When and why the sender withdrew its own pending request (#4987).
    # Set only on a ``withdrawn`` row; NULL on every other row and on
    # pre-0119 rows. A withdrawal is not a decision, so ``decided_at`` and
    # ``reviewed_by`` stay NULL. Added by migration ``0119``.
    withdrawn_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    withdraw_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # External change-ticket reference (work_ref I2-T1 #1659). Set at
    # creation from the request-time work_ref_var binding (same ContextVar
    # mechanism as run_id / audit_log.work_ref); re-bound from this row on
    # re-dispatch so the approved op's audit rows inherit the ref. NULL
    # when no work_ref is bound. No FK -- opaque cross-system string.
    # Added by migration 0040.
    work_ref: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # Session-replay lineage (#2086). The session the parking dispatch
    # belonged to (agent run id, or the MCP session id for a direct
    # operator dispatch), captured at creation via
    # resolve_agent_session_id(); re-bound onto agent_session_id_var on
    # re-dispatch. Soft-FK into the G8.2 session graph -- same
    # discipline as audit_log.agent_session_id (0014). Added by
    # migration 0053.
    agent_session_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # True when agent_session_id is the login session id the ``meho`` CLI
    # sent (client_session_id_var), not an agent run or MCP session. The
    # re-dispatch then binds it onto client_session_id_var, so it labels
    # the audit rows only. NULL on older rows reads as False. Added by
    # migration 0180.
    session_from_client: Mapped[bool | None] = mapped_column(
        sa.Boolean(), nullable=True, default=None
    )
    # True when a step of a multi-step operation made the request: a call
    # that the operation sent through ``dispatch_child``. False for any other
    # new request. NULL on a row made before migration 0183, when it was not
    # known. With ``APPROVAL_SAME_CALL_REUSE`` on, a direct call gets only a
    # request where this is False.
    composite_step: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True, default=None)
    # The ``approval.request`` audit row written alongside this row (the
    # durable audit record of the parking call). Decision audit rows and
    # the resumed dispatch's audit row parent-link to it, stitching the
    # park -> decide -> execute chain into one replay subtree (#2086).
    # Soft-FK to audit_log.id. Added by migration 0053.
    request_audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Exactly-one-resumer claim (#2293). UTC time the winning resumer
    # claimed the single post-approval execution, or NULL while unclaimed.
    # Every dispatcher of an approved op (the in-process agent waiter, the
    # shared resume_dispatch_after_approval operator path, any future
    # resumer) must win the atomic claim
    # (claim_resume: UPDATE ... SET resumed_at = now WHERE resumed_at IS
    # NULL) before it re-dispatches _approved=True: one row touched wins
    # and executes; zero rows touched loses and no-ops. Set exactly once,
    # never cleared -- a one-way latch, so a failed dispatch is not
    # silently retried into a possible double write. NULL on pre-0055 rows
    # means "never resumed", the same claimable starting state a
    # freshly-parked request has. No FK, no index (read/written only by the
    # primary-key-scoped conditional UPDATE). Added by migration 0055.
    resumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Result of the approved re-dispatch (#3209). The reduced / handle-shaped
    # OperationResult envelope (OperationResult.model_dump(mode="json")) the
    # backplane produced when it re-executed the approved op, captured on the
    # exactly-one-resumer winning path (resume_dispatch_after_approval). It is
    # the same reduced envelope the approver sees inline -- a set-shaped
    # response rides a JSONFlux handle (v0.1-spec §4), never a raw body -- so
    # this is not a new raw-payload surface. NULL until the winning resumer
    # captures it: pending / rejected / expired rows, an agent-run request
    # resumed in-process (which does not route through the shared operator
    # resume path), and every pre-0096 row keep NULL. Read only by the
    # principal-scoped GET /api/v1/approvals/{id}/result surface -- like
    # ``params`` it is never projected onto the default read view or a
    # broadcast frame. Added by migration 0096.
    resume_result: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Client-chosen retry key (#3486). Sent as ``idempotency_key`` on
    # ``call_operation``. While this row is ``pending`` or ``approved``, the
    # same principal sending the same key gets this row back instead of a
    # new one. The partial unique index below enforces it, so two racing
    # requests cannot both insert. NULL when no key was sent and on pre-0105
    # rows. Added by migration ``0105``.
    idempotency_key: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # Parent composite to re-enter on resume when this row parks a composite
    # sub-op (#3351). ``{"op_id": ..., "params": ...}`` captured at park time;
    # NULL for direct-op parks (generic re-dispatch of ``op_id``) and pre-0099
    # rows. See the class docstring.
    resume_parent: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    # Keyed check value of the whole ``resume_parent``, made at park time.
    # See the class docstring. Added by migration ``0197``.
    resume_parent_params_hash: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The MEHO release the request was made under (#5030). See the class
    # docstring. Added by migration ``0120``.
    release_id: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # How many times the requester ran this approved request again after
    # its run failed (#5417). ``0`` until the first re-run. The re-run claim
    # adds one in the same conditional UPDATE that clears ``resume_result``,
    # so two re-runs sent at the same time cannot both run, and the audit
    # row names the attempt (``rerun_count + 1``; the first run is attempt
    # 1). ``resumed_at`` stays a one-way latch for the first run. Added by
    # migration ``0129``.
    rerun_count: Mapped[int] = mapped_column(
        sa.Integer(), nullable=False, default=0, server_default=sa.text("0")
    )
    # When the latest re-run started (#5026). NULL until the first re-run.
    # Until then, the latest run is the first run, which started at
    # ``resumed_at``. The re-run claim sets it
    # in the same UPDATE that adds one to ``rerun_count``. The "outcome
    # unknown" list counts its minutes from the start of the latest run.
    # Added by migration ``0142``.
    rerun_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    # The target's connection settings when the request was made. See the
    # class docstring. Added by migration ``0130``.
    target_hash: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The requester asked for the hidden values of the answer. See the class
    # docstring. Added by migration ``0131``.
    reveal_secret: Mapped[bool] = mapped_column(
        sa.Boolean(), nullable=False, default=False, server_default=sa.false()
    )
    # The request changes who has rights: only an admin approves it, in the console.
    # See the class docstring. Added by migration ``0153``.
    rights_change: Mapped[bool | None] = mapped_column(sa.Boolean(), nullable=True, default=None)
    # The policy rule that matched the call when it was made, and the
    # version of the policy file (#6044): ``{"source", "rule_id", "text",
    # "decided"}``. ``decided`` is ``false`` on an older request, stored
    # while the old policy evaluator ran in shadow mode: it names the rule,
    # but the checks of that time decided. NULL on rows from
    # before migration ``0168``.
    policy_rule: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON, nullable=True, default=None
    )
    policy_version: Mapped[int | None] = mapped_column(sa.Integer(), nullable=True, default=None)
    # The login group kinds that may approve the request, and the routing
    # entry that set them. See the class docstring. Added by migration ``0167``.
    approver_roles: Mapped[list[str] | None] = mapped_column(JSON, nullable=True, default=None)
    approver_rule: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The people behind a request of an agent, service or runner login:
    # ``[{"sub", "name", "why"}]``, set at park time by
    # :mod:`meho_backplane.operations.people_behind`. NULL for a person's
    # request. An empty list: MEHO knows nobody behind the login. Added by
    # migration ``0178``.
    people_behind: Mapped[list[dict[str, object]] | None] = mapped_column(
        JSON, nullable=True, default=None
    )
    # The categories the tenant's and the install's routing used. Added by
    # migration ``0173``.
    approver_category: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    approver_install_category: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    # The connector list of the hosted agent that asked. See the class
    # docstring. Added by migration ``0175``.
    allowed_connectors: Mapped[list[str] | None] = mapped_column(JSON, nullable=True, default=None)
    # An operator checked the target of an approved run whose outcome MEHO
    # does not know, and wrote down what they found (#5026): the verdict
    # (``happened`` / ``did_not_happen``), a note, who and when. NULL until
    # someone marks the request as checked. ``outcome_check_reason`` is why
    # the request was on the list at that time (``uncertain`` /
    # ``started_no_result``). A check covers only that reason and the run that
    # was the latest at that time, so a later re-run or a later ``uncertain``
    # result puts the request back on the list. The stored result is never
    # changed, and nothing runs. Added by migration ``0142``.
    outcome_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    outcome_checked_by: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    outcome_checked_by_name: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    outcome_check_verdict: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    outcome_check_note: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    outcome_check_reason: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)

    __table_args__ = (
        Index(
            "approval_request_tenant_created_at_idx",
            "tenant_id",
            "created_at",
            postgresql_using="btree",
        ),
        Index(
            "approval_request_status_idx",
            "status",
            postgresql_using="btree",
        ),
        Index(
            "approval_request_run_id_idx",
            "run_id",
            postgresql_using="btree",
        ),
        Index(
            "approval_request_work_ref_idx",
            "work_ref",
            postgresql_using="btree",
        ),
        # Matches migration 0105 (#3486): at most one live (pending or
        # approved) row per (tenant, principal, idempotency_key).
        Index(
            "approval_request_idempotency_key_idx",
            "tenant_id",
            "principal_sub",
            "idempotency_key",
            unique=True,
            postgresql_using="btree",
            postgresql_where=sa.text(
                "idempotency_key IS NOT NULL AND status IN ('pending', 'approved')"
            ),
            sqlite_where=sa.text(
                "idempotency_key IS NOT NULL AND status IN ('pending', 'approved')"
            ),
        ),
        sa.CheckConstraint(
            _ck_in("status", _APPROVAL_REQUEST_STATUSES),
            name="ck_approval_request_status",
        ),
        sa.CheckConstraint(
            _ck_in("outcome_check_verdict", _APPROVAL_OUTCOME_CHECK_VERDICTS),
            name="ck_approval_request_outcome_check_verdict",
        ),
        sa.CheckConstraint(
            _ck_in("outcome_check_reason", _APPROVAL_OUTCOME_CHECK_REASONS),
            name="ck_approval_request_outcome_check_reason",
        ),
        # Matches migration 0184: a request that ended without a run is
        # never started, under any release.
        sa.CheckConstraint(
            "status NOT IN ('rejected', 'expired', 'withdrawn') OR resumed_at IS NULL",
            name="ck_approval_request_ended_not_started",
        ),
    )


class ApprovalRequestKey(Base):
    """One more retry key that gets an approval request back.

    With ``APPROVAL_SAME_CALL_REUSE`` on, a call with retry key B can get
    the waiting request of the same call that was made with key A. That
    request row holds only key A in ``idempotency_key``. This row keeps key
    B, so a later retry with key B gets the same request, also after it was
    approved. A call that gets its own request while a request of another
    kind of login, other people behind the login or another choice to reveal
    secret values holds its key keeps that key here too. Read by the key
    lookup in
    :mod:`meho_backplane.operations.approval_queue`. Added by migration
    ``0183``.

    Columns
    -------

    * ``approval_request_id`` -- the request the key gets back (no foreign
      key, like the other approval side tables; MEHO never deletes an
      approval request, and the lookup joins on it).
    * ``idempotency_key`` -- the retry key.
    * ``created_at`` -- when the key was linked.

    The tenant and the login come from the request row, so a key never
    matches the request of another tenant or another login.
    """

    __tablename__ = "approval_request_key"

    approval_request_id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True)
    idempotency_key: Mapped[str] = mapped_column(Text, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (Index("approval_request_key_key_idx", "idempotency_key"),)


#: Where a passkey touch for an approval was started (#6214): the web
#: console, a link the command line prints, or a link a REST answer carries.
APPROVAL_PRESENCE_CHANNELS: tuple[str, ...] = ("web", "cli_link", "rest_link")


class ApprovalPresenceChallenge(Base):
    """One started passkey touch for an approval (#6214).

    When a person clicks Approve on a request that needs a passkey touch,
    MEHO makes this row. It names exactly what the approval will run, and
    it can be used once, until ``expires_at``. Made and checked by
    :mod:`meho_backplane.operations.approval_presence`. Nothing writes it
    while the ``APPROVAL_PRESENCE_TOUCH`` switch is off.

    Columns
    -------

    * ``tenant_id`` -- the tenant of the requests (no foreign key).
    * ``approver_sub`` -- the person who started the touch. Only they can
      use the row.
    * ``request_ids`` -- the ids of the approval requests the touch
      approves, in the order the person saw them (a JSON list of strings).
    * ``binding_hash`` -- SHA-256 over the tenant, each request's stored
      hashes and release, the ``card_hash`` and ``server_random``. MEHO
      sends it to Keycloak as the ``nonce``.
    * ``server_random`` -- 32 random bytes (hex) that MEHO made for this
      row. Part of the binding hash, so the hash cannot be guessed and can
      be built again to see if a request changed.
    * ``card_hash`` -- SHA-256 over the approval card text the person saw.
    * ``match_code`` -- 6 characters from the binding hash. The person sees
      the same code in MEHO and next to the touch.
    * ``created_at`` / ``expires_at`` -- when the row was made, and when it
      ends (``created_at`` + ``APPROVAL_PRESENCE_TOUCH_VALID_SECONDS``).
    * ``used_at`` -- when an approval used the row. NULL until then. Set
      once.
    * ``channel`` -- ``web``, ``cli_link`` or ``rest_link``.
    * ``session_kind`` -- what kind of session started the touch.

    A daily clean-up deletes rows that were never used and are older than
    14 days. Added by migration ``0157``.
    """

    __tablename__ = "approval_presence_challenge"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    approver_sub: Mapped[str] = mapped_column(Text, nullable=False)
    request_ids: Mapped[list[str]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False
    )
    binding_hash: Mapped[str] = mapped_column(Text, nullable=False)
    server_random: Mapped[str] = mapped_column(Text, nullable=False)
    card_hash: Mapped[str] = mapped_column(Text, nullable=False)
    match_code: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    channel: Mapped[str] = mapped_column(Text, nullable=False)
    session_kind: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("approval_presence_challenge_created_at_idx", "created_at"),
        sa.CheckConstraint(
            _ck_in("channel", APPROVAL_PRESENCE_CHANNELS),
            name="ck_approval_presence_challenge_channel",
        ),
    )


#: Why a passkey touch could not start
#: (``approval_presence_failed_start.reason``).
APPROVAL_PRESENCE_NOT_STARTED_REASONS: tuple[str, ...] = (
    "not_started_keycloak_unavailable",
    "not_started_not_configured",
    "not_started_counter_unavailable",
    "not_started_rate_limited",
)


class ApprovalPresenceFailedStart(Base):
    """A passkey touch of a console approve that could not start (#7979).

    When the console cannot send a person to Keycloak for the touch, or
    does not start the touch because of the limit on started touches,
    MEHO makes this row. An approve without a passkey, in the same console
    session, then says on its audit row that a touch was tried and why it
    did not start. The row is in the database, so a restart of MEHO does
    not lose it. Written and read by
    :mod:`meho_backplane.ui.routes.approvals.touch_attempts`. Nothing
    writes it while the ``APPROVAL_PRESENCE_TOUCH`` switch is off.

    Columns
    -------

    * ``tenant_id`` -- the tenant of the request (no foreign key).
    * ``request_id`` -- the approval request (no foreign key).
    * ``session_mark`` -- a keyed hash (HMAC-SHA256, hex) of the id of the
      console session. The id itself is the value of the session cookie,
      so it is never stored here.
    * ``challenge_id`` -- the touch challenge that could not start. NULL
      when there was none.
    * ``reason`` -- one of :data:`APPROVAL_PRESENCE_NOT_STARTED_REASONS`.
      The CHECK keeps any other text out of the column.
    * ``created_at`` -- when the start failed.

    An approve in the console deletes the rows of its request. While the
    switch is not off, the daily clean-up of the touch rows deletes the
    rows of every request that no longer waits. Added by migration
    ``0207``; migration ``0210`` added the two reasons of the limit on
    started touches to the CHECK.
    """

    __tablename__ = "approval_presence_failed_start"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    request_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    session_mark: Mapped[str] = mapped_column(Text, nullable=False)
    challenge_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True, default=None)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index("approval_presence_failed_start_request_idx", "request_id", "session_mark"),
        sa.CheckConstraint(
            _ck_in("reason", APPROVAL_PRESENCE_NOT_STARTED_REASONS),
            name="ck_approval_presence_failed_start_reason",
        ),
    )


# ---------------------------------------------------------------------------
# Gateway command queue (Initiative #2415 / #2498)
# ---------------------------------------------------------------------------


class GatewayCommandStatus(StrEnum):
    """Closed lifecycle status of a :class:`GatewayCommand`.

    Initiative #2415 (Remote execution gateway), Task #2498. The gateway
    command plane parks a centrally-enqueued, pre-authorized operation
    durably; the row walks a simple four-state lifecycle enforced by the
    service (:mod:`meho_backplane.gateway.queue`).

    Members:

    * :attr:`PENDING` -- enqueued centrally, awaiting a runner claim
      (initial state on insert).
    * :attr:`DELIVERED` -- claimed by the runner's long-poll
      (``pending`` flips to ``delivered`` under ``SELECT ... FOR UPDATE
      SKIP LOCKED`` on PG / a conditional ``UPDATE`` on the SQLite test
      path); ``delivered_at`` is stamped. A row that is claimed but never
      reported stays here (lost, not redelivered -- the v1 at-most-once
      failure mode).
    * :attr:`SUCCEEDED` -- the runner reported a successful outcome via
      ``POST .../result``; ``result`` + ``completed_at`` stamped. Terminal.
    * :attr:`FAILED` -- the runner reported a failure; ``error`` +
      ``completed_at`` stamped. Terminal.

    The enum and the ``CHECK (status IN (...))`` constraint on the DB
    table move in lock-step (migration ``0059``); the drift guard
    :func:`tests.migrations.test_migration_0059_create_gateway_command.test_status_check_matches_enum`
    asserts equality at unit-test time.
    """

    PENDING = "pending"
    DELIVERED = "delivered"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


#: Closed ``gateway_command.status`` vocabulary derived from the enum --
#: kept in sync with migration ``0059``'s ``_GATEWAY_COMMAND_STATUSES``
#: literal. The drift guard asserts equality so the two never diverge.
_GATEWAY_COMMAND_STATUSES: tuple[str, ...] = tuple(s.value for s in GatewayCommandStatus)


class GatewayCommand(Base):
    """One centrally-enqueued operation queued for a satellite runner.

    Initiative #2415 (Remote execution gateway), Task #2498. Central code
    enqueues a pre-authorized operation (via
    :func:`meho_backplane.gateway.queue.enqueue_command`); the runner
    claims it over the outbound long-poll
    (``GET /api/v1/gateway/{runner}/next``) and reports the outcome back
    (``POST /api/v1/gateway/{runner}/result``). The row is the durable
    transport state that lets a central instance relay an operation to a
    runner it cannot dial directly, without holding the request across a
    process restart. Moulded on the ``approval_request`` durable-queue row
    (#817): closed status enum + DB CHECK + drift guard, real tenant FK,
    caller-owns-commit service functions.

    Capability binding (#2500) layers on top of the #2498 transport row:
    ``params_hash`` / ``expires_at`` / ``consumed_at`` / ``mint_audit_id``
    are added by migration ``0061`` so a delivered command is bound to
    ``(runner, op, target, args-hash, expiry)`` and consumed at most once.
    The row *is* the capability token — an opaque UUID PK, verified by DB
    lookup and revoked/consumed by a conditional UPDATE, never a signed
    stateless artifact (at-most-once inherently needs central state).

    Schema decisions
    ----------------

    * ``id`` -- UUID primary key. PG-side ``gen_random_uuid()``; ORM
      ``default=uuid.uuid4`` for SQLite.

    * ``tenant_id`` -- UUID NOT NULL, real FK to ``tenant.id``. Clean-slate
      table; hard FK enforced (no ondelete). Same discipline as
      ``approval_request`` (0023) and ``runner_principal`` (0058).

    * ``runner_id`` -- Text NOT NULL. The runner principal **name** (the
      wire identity: #2498's ``{runner}`` path segment, ``MEHO_RUNNER_ID``
      on the runner, ``RunnerResultBatch.runner_id`` on the wire). Named
      ``runner_id`` to match that wire field; the guard binds the token's
      ``runner_id`` UUID claim to the named ``runner_principal`` row before
      any queue access, so filtering by name is correctly scoped.

    * ``op_id`` -- Text NOT NULL. The operation the runner executes.

    * ``params`` -- portable JSON NOT NULL DEFAULT ``{}`` (JSONB on PG).
      The validated op params.

    * ``target_descriptor`` -- portable JSON **nullable** (JSONB on PG).
      The centrally-resolved target descriptor a connector handler
      duck-reads (the runner has no local target table). Nullable because
      targetless synthetic ops (``net.*``) carry no descriptor, which the
      wire model encodes as ``RunnerWorkItem.target_descriptor:
      ResolvedTargetDescriptor | None`` (#2497) -- NULL is the
      wire-compatible encoding of "targetless".

    * ``status`` -- Closed enum, DB ``CHECK``, default ``'pending'``.

    * ``result`` -- portable JSON nullable (JSONB on PG). The runner's
      success payload; NULL until reported.

    * ``error`` -- Text nullable. The runner's failure summary; NULL until
      a failure is reported.

    * ``enqueued_by_sub`` -- Text NOT NULL. The ``sub`` of the principal
      whose central dispatch enqueued the command (audit provenance).

    * ``enqueued_at`` -- ``timestamptz`` NOT NULL. Drives the FIFO claim
      order.

    * ``delivered_at`` / ``completed_at`` -- ``timestamptz`` nullable.
      Stamped on the ``pending -> delivered`` claim and the
      ``delivered -> terminal`` report respectively.

    Capability binding (#2500, migration ``0061``)
    ----------------------------------------------

    * ``params_hash`` -- Text NOT NULL.
      :func:`~meho_backplane.runner.work_item_signing.params_digest` of the
      params at mint (a plain SHA-256: the runner checks it again and holds
      no server key). The delivery path re-hashes the stored ``params`` against it
      and refuses delivery on mismatch (post-mint substitution defence,
      moulded on ``approve_request``). The migration sentinel default
      ``''`` only satisfies the NOT NULL ADD COLUMN on the empty
      clean-slate table; every real row is stamped by ``enqueue_command``.

    * ``expires_at`` -- ``timestamptz`` NOT NULL. Bounded at mint against a
      module-constant default TTL (caller may only shorten). The claim
      predicate requires ``expires_at > now``, so an expired capability is
      never delivered. The sentinel default (epoch) is fail-closed
      (already expired) for the same ADD COLUMN reason as ``params_hash``.

    * ``consumed_at`` -- ``timestamptz`` nullable one-way latch. Won by a
      single conditional ``UPDATE ... SET consumed_at = now WHERE
      consumed_at IS NULL AND status = 'delivered'`` (``consume_command``,
      moulded on ``claim_resume``): the loser of a replayed result is
      refused (``command_already_consumed``), so a result is accepted at
      most once. A consumed row is also excluded from claiming.

    * ``mint_audit_id`` -- UUID nullable **soft** FK to ``audit_log.id``
      (no DB FK, same discipline as ``audit_log.parent_audit_id``). The id
      of the synchronous ``gateway.command.mint`` audit row; the accepted
      result's audit row stamps ``parent_audit_id = mint_audit_id`` so a
      remote execution forms one audit subtree.

    Revocation hardening (#3192, migration ``0091``)
    ------------------------------------------------

    * ``safety_level`` -- Text NOT NULL. The op's ``safety_level``
      denormalised at mint so the delivery path can tier-scope the
      write-capable-runner revocation refusal without a second descriptor
      lookup: a revoked runner's ``claim_next_command`` narrows to
      ``safety_level NOT IN`` the remote-write set, so an already-minted
      ``remote-write`` capability is never delivered post-revocation while a
      ``safe`` (read) capability is unaffected. The constant ``'safe'``
      server_default is the read-tier fail-safe for the ADD COLUMN on the
      empty clean-slate table; every minted row is stamped by
      ``enqueue_command``.

    Index
    -----

    * ``gateway_command_claim_idx`` -- composite ``(tenant_id, runner_id,
      status, enqueued_at)``. Serves the hot claim query (oldest
      ``pending`` row for a runner in a tenant) and the tenant/runner-scoped
      result lookup.
    """

    __tablename__ = "gateway_command"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK -- clean-slate substrate (see class docstring).
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # The runner principal NAME (wire identity), not the UUID row id.
    runner_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    params: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
    # Nullable -- NULL is the wire-compatible "targetless" encoding.
    target_descriptor: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=GatewayCommandStatus.PENDING.value,
    )
    result: Mapped[dict[str, object] | None] = mapped_column(
        _PORTABLE_JSON,
        nullable=True,
        default=None,
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    enqueued_by_sub: Mapped[str] = mapped_column(Text, nullable=False)
    enqueued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    delivered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # --- Capability binding (#2500, migration 0061) --------------------
    # NOT NULL with a sentinel server_default: the ADD COLUMN lands on the
    # empty clean-slate table across PG + SQLite (SQLite forbids a
    # CURRENT_TIMESTAMP / expression default on ADD COLUMN, so the default
    # is a constant), and both sentinels are fail-closed. ``enqueue_command``
    # stamps the real values on every minted row.
    params_hash: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        server_default=sa.text("''"),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("'1970-01-01 00:00:00+00:00'"),
    )
    # One-way consumption latch (NULL until the result is accepted once).
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    # Soft FK to audit_log.id -- the mint audit row's id (mint lineage).
    mint_audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(),
        nullable=True,
        default=None,
    )
    # Signed remote-write capability (#3189, migration 0092). Base64 Ed25519
    # signature over the canonical work-item payload (op_id + params_hash +
    # target_scope + expires_at), stamped by ``mint_gateway_command`` for a
    # ``remote-write`` (caution) mint only and verified offline at the edge
    # (``runner.executor._screen_item``). NULL for every ``safe`` row -- the
    # read path keeps the opaque-UUID PK + consume latch as its authorization
    # (#2500), reversed only for the write tier.
    signature: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # --- Revocation hardening (#3192, migration 0091) ------------------
    # The op's ``safety_level`` denormalised onto the row at mint, so the
    # DB-side delivery path can tier-scope the write-capable-runner
    # revocation refusal (``claim_next_command``) without a second
    # descriptor lookup -- the same "bind at mint, check at delivery"
    # discipline ``params_hash`` / ``expires_at`` follow. NOT NULL with a
    # constant ``'safe'`` server_default: the ADD COLUMN lands on the empty
    # clean-slate table (SQLite forbids an expression default here), and
    # ``'safe'`` is the read-tier default so a legacy / direct-enqueue row
    # is never mis-classified as a remote-write. ``enqueue_command`` stamps
    # the descriptor's real level on every minted row.
    safety_level: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        server_default=sa.text("'safe'"),
    )
    # --- Un-reported-mint security alarm (#3193, migration 0094) --------
    # The one-way latch the un-reported-mint sweeper
    # (``gateway/unreported_mint.py``, the ``deadman.py`` mould) flips when a
    # minted ``remote-write`` capability passes ``expires_at`` still
    # ``consumed_at IS NULL`` -- its effect was never reported (threat T4). The
    # ``unreported_alarm_at IS NULL`` predicate + the conditional-``UPDATE``
    # rowcount gate keep "exactly one security audit row per unreported mint"
    # true across ticks / replicas, the same discipline as
    # ``runner_assignments.stale_at``. NULL for every reported, unexpired, or
    # ``safe`` capability. This is the security alarm, distinct from the
    # liveness ``stale_at`` dead-man flip.
    unreported_alarm_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "gateway_command_claim_idx",
            "tenant_id",
            "runner_id",
            "status",
            "enqueued_at",
            postgresql_using="btree",
        ),
        sa.CheckConstraint(
            _ck_in("status", _GATEWAY_COMMAND_STATUSES),
            name="ck_gateway_command_status",
        ),
    )


class RunnerEffectChain(Base):
    """Per-runner head of the store-and-forward effect-audit hash chain (#3193).

    Initiative #2901 (satellite write path), Task #3193 — mechanism 4 of the
    composed write-tier gate. A satellite runner keeps a local, hash-chained
    record of every remote **write** effect it attempts
    (:mod:`meho_backplane.runner.effect_audit`) and forwards it on next contact.
    The centre ingests each record into ``audit_log`` and **verifies the chain**
    (:mod:`meho_backplane.gateway.effect_ingest`); to verify continuity *across*
    forwards it must remember, per runner, the last sequence number and hash it
    accepted. This row is that head.

    A ``seq`` that is not exactly ``last_seq + 1`` (a gap — a dropped or
    suppressed record) or a ``prev_hash`` that is not ``last_hash`` (a broken
    link — transit tampering) is detected against this row and refused /
    quarantined. The head is keyed on ``(tenant_id, runner_id)`` where
    ``runner_id`` is the runner principal **name** (the wire identity, matching
    ``gateway_command.runner_id``); the centre binds ingest to the authenticated
    runner, so one runner cannot advance another's chain.

    Schema decisions
    ----------------

    * ``id`` — UUID primary key (PG ``gen_random_uuid()`` / ORM ``uuid.uuid4``).
    * ``tenant_id`` — UUID NOT NULL, real FK to ``tenant.id`` (the newer
      clean-slate discipline, as ``gateway_command`` / ``runner_principal``).
    * ``runner_id`` — Text NOT NULL. The runner principal **name**.
    * ``last_seq`` — BigInteger NOT NULL. The highest sequence number ingested
      for this runner. Seeded on first ingest.
    * ``last_hash`` — Text NOT NULL. That record's ``record_hash`` — the
      ``prev_hash`` the next forwarded record must carry.
    * ``updated_at`` — ``timestamptz`` NOT NULL, advanced on each accepted
      forward.

    A partial-free composite unique index ``(tenant_id, runner_id)`` enforces one
    head per runner and serves the ingest lookup.
    """

    __tablename__ = "runner_effect_chain"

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
    runner_id: Mapped[str] = mapped_column(Text, nullable=False)
    last_seq: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    last_hash: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )

    __table_args__ = (
        Index(
            "runner_effect_chain_runner_uq",
            "tenant_id",
            "runner_id",
            unique=True,
        ),
    )


# ---------------------------------------------------------------------------
# Event outbox (G11.3-T3 / #824)
# ---------------------------------------------------------------------------


class EventSource(Base):
    """A registered external event producer authorised to publish into a tenant.

    Initiative #2877 (G11.3 inbound ingest), Task #2880 (T3). The
    tenant-scoped registry the inbound webhook path
    (``POST /api/v1/events/ingest/{source_slug}``, #2881 -- out of scope
    here) resolves a sender against. Webhook senders (Alertmanager,
    Grafana, VCF Operations, Harbor, generic JSON) carry no JWT, so this
    row is the request's whole trust context: it supplies the
    tenant attribution ``events.publish()`` needs a real tenant FK for,
    and its Vault-custodied secret is what the ingest endpoint verifies
    the sender's signature/token against.

    Moulded on :class:`Target` (the per-tenant registry mould #2880 cites):
    ``name`` unique-per-tenant via a partial unique index, ``secret_ref``
    a nullable Vault path, ``extras`` the forward-compat escape hatch,
    ``deleted_at`` soft-delete. It differs from :class:`Target` in three
    deliberate ways:

    * ``tenant_id`` carries a **real** ``REFERENCES tenant(id)`` FK (the
      newer :class:`Sensor` / :class:`EventOutbox` discipline) rather than
      the v0.2 soft-FK :class:`Target` kept -- #2880's rationale states
      ``events.publish()`` requires a real tenant FK.
    * ``slug`` is unique **globally**, not per-tenant. It is the sole
      routing key in the JWT-less ingest URL, so slug -> tenant resolution
      must be unambiguous across every tenant; a per-tenant slug could not
      be resolved without the tenant the sender cannot supply.
    * The admin surface **writes** the auth secret to Vault at
      ``secret_ref`` (:class:`Target` only ever references an externally
      provisioned path). The row still stores only the path, never the
      value (secret-broker custody discipline,
      ``docs/codebase/connectors-secret-broker.md``).

    Column notes
    ------------

    * ``kind`` -- Text NOT NULL. The producer family, a closed set
      (``ck_event_source_kind``): ``alertmanager``, ``grafana``,
      ``vcf-operations``, ``harbor``, ``generic-json``. Selects the
      payload normaliser #2882 applies. A closed enum (unlike
      :attr:`EventOutbox.event_kind`'s free text) because each kind needs
      hand-written normaliser code, so adding one is a code change anyway.
    * ``auth_strategy`` -- Text NOT NULL. How the ingest endpoint
      authenticates the sender, a closed set
      (``ck_event_source_auth_strategy``): ``hmac-sha256`` (signed body),
      ``static-header`` (fixed bearer/API-key header), ``basic`` (HTTP
      Basic). All three verify against the Vault secret; #2881 owns the
      verification.
    * ``secret_ref`` -- Text, nullable. Logical Vault KV-v2 path the auth
      secret lives at (``tenants/<tenant_id>/event-sources/<slug>``,
      derived, not operator-supplied). NULL only transiently before the
      first secret write.
    * ``status`` -- Text NOT NULL DEFAULT ``'active'``, a closed set
      (``ck_event_source_status``): ``active`` | ``paused``. ``paused``
      makes the ingest path reject the sender; because nothing caches the
      row, a PATCH to ``paused`` takes effect on the ingest path's very
      next lookup.
    * ``extras`` -- portable JSON NOT NULL DEFAULT ``{}``. Per-source
      tuning the ingest reads: body-size cap, rate limit, replay window,
      dedupe config, and (for ``basic``) the non-secret username. First-
      class columns stay minimal per #2880's explicit column list.
    * ``created_by_sub`` -- Text NOT NULL. JWT ``sub`` of the operator who
      registered the source (:class:`Sensor` provenance discipline).

    Indexes
    -------

    * ``event_source_tenant_name_idx`` -- partial **unique** b-tree on
      ``(tenant_id, name)`` ``WHERE deleted_at IS NULL`` (live rows only,
      so a soft-deleted tombstone frees the name for re-use, mirroring
      ``targets_tenant_name_idx`` / #2874). Also serves the tenant-scoped
      list query's ``WHERE tenant_id = ?`` prefix.
    * ``event_source_slug_idx`` -- partial **unique** b-tree on ``(slug)``
      ``WHERE deleted_at IS NULL``. Global slug uniqueness for JWT-less
      ingest resolution; a tombstone frees the slug for re-use.
    """

    __tablename__ = "event_source"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real REFERENCES tenant(id) FK (#2880): tenant attribution for a
    # JWT-less webhook is taken from this row, and events.publish()
    # requires a valid tenant, so the integrity is DB-enforced rather
    # than left to the application layer as Target's soft-FK does.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    # Globally unique URL token (not per-tenant): the sole routing key in
    # the JWT-less ingest URL, so slug -> tenant must resolve unambiguously
    # across all tenants. See event_source_slug_idx.
    slug: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    auth_strategy: Mapped[str] = mapped_column(Text, nullable=False)
    # Logical Vault KV-v2 path (no mount, no ``/data/`` segment) the auth
    # secret is written to; never the secret value itself. Derived as
    # ``tenants/<tenant_id>/event-sources/<slug>`` at create time.
    secret_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="active",
        server_default=sa.text("'active'"),
    )
    extras: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )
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
    )
    # Soft-delete timestamp. NULL -> live row; non-NULL -> wall-clock time
    # of the DELETE call. Every read path filters ``deleted_at IS NULL``
    # so a soft-deleted source is invisible to the resolver while the
    # tombstone keeps the name/slug slot free for re-use (partial indexes).
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )

    __table_args__ = (
        # Partial unique index on live rows only -- mirrors
        # targets_tenant_name_idx (migration 0072 / #2874): a soft-deleted
        # tombstone no longer occupies the name slot, so DELETE + POST of
        # the same name succeeds while a live duplicate still collides.
        # The postgresql_where / sqlite_where pair keeps the predicate
        # matched on both dialects so Alembic autogenerate stays clean.
        Index(
            "event_source_tenant_name_idx",
            "tenant_id",
            "name",
            unique=True,
            postgresql_using="btree",
            postgresql_where=sa.text("deleted_at IS NULL"),
            sqlite_where=sa.text("deleted_at IS NULL"),
        ),
        Index(
            "event_source_slug_idx",
            "slug",
            unique=True,
            postgresql_using="btree",
            postgresql_where=sa.text("deleted_at IS NULL"),
            sqlite_where=sa.text("deleted_at IS NULL"),
        ),
        sa.CheckConstraint(
            "kind IN ('alertmanager', 'grafana', 'vcf-operations', 'harbor', 'generic-json')",
            name="ck_event_source_kind",
        ),
        sa.CheckConstraint(
            "auth_strategy IN ('hmac-sha256', 'static-header', 'basic')",
            name="ck_event_source_auth_strategy",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'paused')",
            name="ck_event_source_status",
        ),
    )


class EventOutbox(Base):
    """One durable internal event ready for subscription dispatch.

    Initiative #804 (G11.3 Scheduler P2), Task #824 (T3). The
    transactional outbox: producers insert one of these rows in the
    same DB transaction that writes the event-producing state change
    (an :class:`AgentRun` transitioning to ``succeeded`` / ``failed`` /
    ``cancelled``; future kinds: audit predicates, connector alerts).
    A separate drain loop (:mod:`meho_backplane.events.drain`) scans the
    outbox via ``SELECT ... FOR UPDATE SKIP LOCKED``, claims unprocessed
    rows, and dispatches them through the subscription matcher
    (:mod:`meho_backplane.events.matcher`, #2878), which fires every
    subscribed :class:`ScheduledTrigger` row of kind ``'event'`` whose
    ``event_filter`` the payload contains.

    Why a transactional outbox (not raw ``LISTEN/NOTIFY``)
    ------------------------------------------------------

    Plain PG ``LISTEN/NOTIFY`` loses notifications sent while no
    listener is connected. For an event-driven agent trigger that must
    survive process restarts that loss is unacceptable. The
    transactional outbox is the durable, replica-safe alternative; the
    drain loop's ``SELECT ... FOR UPDATE SKIP LOCKED`` makes it
    multi-replica safe (no double-dispatch). ``LISTEN/NOTIFY`` is
    layered on top as a sub-second wake hint; the drain still ticks
    on a 5-10s timer so a dropped notification is benign.

    Append-only discipline
    ----------------------

    Producers only ever ``INSERT`` into this table; the drain loop
    is the only mutator (stamps ``claimed_at`` / ``claimed_by`` and
    eventually ``processed_at``). The :class:`AuditLog` append-only
    recipe (one row per event, indexed by tenant + sequence) shapes
    this table; the model carries no transition helpers because the
    drain is the only mutator and lives in its own service module.

    Schema decisions
    ----------------

    * ``event_id`` -- ``BIGSERIAL`` primary key on PG; ``Integer``
      autoincrement on SQLite via :data:`_PORTABLE_BIG_SERIAL`. Monotonic
      so the drain's "scan unprocessed events" query has a natural
      ordering key without timestamp ties; the drain queries
      ``WHERE processed_at IS NULL ORDER BY event_id``.

    * ``tenant_id`` -- UUID NOT NULL with a real ``REFERENCES tenant(id)``
      FK (migration 0027). Same discipline as :attr:`AgentRun.tenant_id`
      / :attr:`ScheduledTrigger.tenant_id`.

    * ``event_kind`` -- Text NOT NULL. The discriminator the matcher
      keys a subscriber's filter against. Free-text (not a
      closed enum) because event kinds are added per-Initiative
      without coordinated DB migrations; the matching policy lives in
      the subscriber. v0.2 values shipped: ``agent_run.completed``.

    * ``payload`` -- portable JSON -> JSONB NOT NULL DEFAULT ``'{}'``.
      The event-specific payload the subscriber's filter matches
      against. Not-null with a default keeps a payload-less event
      insertable without ambiguity at the SQL layer.

    * ``claimed_at`` / ``claimed_by`` -- ``timestamptz`` + Text, both
      nullable. Stamped by the drain on a successful claim;
      ``claimed_by`` records a process identifier so an operator can
      observe which replica is handling a stuck claim.

    * ``processed_at`` -- ``timestamptz`` nullable. Stamped after the
      event has been dispatched to the matcher (an event that matches
      no subscriber is still stamped, with no fire). NULL means "not
      yet processed"; the partial index keys on this column.

    * ``created_at`` -- ``timestamptz`` NOT NULL DEFAULT ``now()``.

    * ``dedupe_key`` -- Text, nullable (migration 0073). Producer-
      supplied idempotency token for at-least-once external ingest.
      NULL for internal producers; when set it is unique per tenant
      (see ``event_outbox_tenant_dedupe_idx``) so a retried delivery
      collides at insert instead of double-firing a subscriber. The
      ingest path that populates it lands in #2881.

    * ``origin`` -- Text, nullable (migration 0073). Event provenance:
      NULL = internal MEHO producer, else the external event-source id.
      Gives audit / policy surfaces a column to key "external input" on
      instead of parsing the free-text ``event_kind``.

    Indexes
    -------

    * ``event_outbox_tenant_unprocessed_idx`` -- b-tree on
      ``(tenant_id, processed_at, event_id)``. Reserved for a future
      tenant-scoped drain scan; the drain scans globally today.
    * ``event_outbox_unprocessed_idx`` -- partial b-tree on
      ``event_id`` ``WHERE processed_at IS NULL`` on PG (plain b-tree
      on SQLite). Drives the global drain scan; partial keeps the
      index size flat as processed rows are tombstoned.
    * ``event_outbox_tenant_dedupe_idx`` -- partial **unique** b-tree
      on ``(tenant_id, dedupe_key)`` ``WHERE dedupe_key IS NOT NULL``
      (migration 0073, emitted on both dialects). DB-enforced
      idempotency for external ingest; NULL-``dedupe_key`` internal
      rows stay out of the index and are unconstrained.
    """

    __tablename__ = "event_outbox"

    event_id: Mapped[int] = mapped_column(
        _PORTABLE_BIG_SERIAL,
        primary_key=True,
        autoincrement=True,
    )
    # Real REFERENCES tenant(id) FK -- migration 0027 enforces it at
    # the DB layer (same discipline AgentRun / ScheduledTrigger follow).
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    event_kind: Mapped[str] = mapped_column(Text, nullable=False)
    # NOT NULL with a default of ``{}`` (see class docstring); the
    # ``none_as_null`` flag stays off because a producer-side ``None``
    # is a bug, not a NULL-storing intent.
    payload: Mapped[dict[str, object]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    claimed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    claimed_by: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    processed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    # Producer-supplied idempotency token (#2879). NULL for internal
    # producers (agent-run completion, ...); a non-NULL value is unique
    # per tenant via ``event_outbox_tenant_dedupe_idx`` below, so a
    # retried at-least-once delivery (webhook ingest, #2881) collides at
    # insert instead of double-firing a subscriber.
    dedupe_key: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )
    # Event provenance (#2879). NULL means an internal MEHO producer; a
    # non-NULL value is the external event-source id, so audit / policy
    # surfaces key "external input" on this column instead of parsing the
    # free-text ``event_kind``.
    origin: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        default=None,
    )

    __table_args__ = (
        Index(
            "event_outbox_tenant_unprocessed_idx",
            "tenant_id",
            "processed_at",
            "event_id",
            postgresql_using="btree",
        ),
        Index(
            "event_outbox_unprocessed_idx",
            "event_id",
            postgresql_using="btree",
            postgresql_where=sa.text("processed_at IS NULL"),
        ),
        # DB-enforced idempotency for external at-least-once ingest
        # (#2879): a duplicate ``(tenant_id, dedupe_key)`` collides at
        # insert. Partial (``WHERE dedupe_key IS NOT NULL``) so internal
        # producers -- which leave ``dedupe_key`` NULL -- never enter the
        # index and stay unconstrained. Emitted on both dialects
        # (``sqlite_where`` alongside ``postgresql_where``) so the SQLite
        # unit-test path enforces the same partial-unique shape PG does;
        # SQLite has supported partial indexes since 3.8.0.
        Index(
            "event_outbox_tenant_dedupe_idx",
            "tenant_id",
            "dedupe_key",
            unique=True,
            postgresql_using="btree",
            postgresql_where=sa.text("dedupe_key IS NOT NULL"),
            sqlite_where=sa.text("dedupe_key IS NOT NULL"),
        ),
    )


# ---------------------------------------------------------------------------
# G11.5-T5 — per-identity token budget model (C3-a)
# ---------------------------------------------------------------------------


class BudgetWindowKind(StrEnum):
    """Closed vocabulary of budget-window granularities.

    Each :class:`IdentityBudget` row is keyed in part on a
    :class:`BudgetWindowKind` — the budget answers "what's the cap for
    this principal *per day / per week / per month*". The runtime
    increments one row per active window-kind on every successful run
    (one daily bucket, one weekly bucket, one monthly bucket).

    The vocabulary is intentionally closed (three values). A fourth
    granularity would require both a code change and an Alembic
    migration (the
    :class:`~meho_backplane.db.models.IdentityBudget.window_kind`
    column carries a DB-level CHECK constraint backed by this enum),
    which is the cheapest way to prevent drift between the DB row, the
    consumption service, and the enforcement gate (G11.5-C3-b, #1080).

    Members:

    * :attr:`DAILY` — buckets start at 00:00 UTC and last 24 hours.
    * :attr:`WEEKLY` — ISO-week buckets, starting Monday 00:00 UTC.
    * :attr:`MONTHLY` — calendar-month buckets, starting the 1st at
      00:00 UTC.
    """

    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"


class IdentityBudget(Base):
    """One per-(tenant, principal, window-kind, window-start) budget bucket.

    Initiative #806 (G11.5 Portability + cost), Task #1079 (G11.5-T5 /
    C3-a). The table is the data substrate for per-identity LLM token /
    cost / request budgets attached to *any* MEHO principal (human,
    service account, or agent — see :class:`AgentPrincipal` for the
    agent-only registry). Each row carries:

    * **Limits** (``token_limit`` / ``cost_limit`` / ``request_limit``)
      — nullable; ``NULL`` means *"no cap on this dimension"*. Limits
      are set by an operator / seed once and are static within a
      window bucket; rotating to the next bucket carries over the
      limits via a service-side helper, not a DB constraint.
    * **Consumption** (``tokens_consumed`` / ``cost_consumed`` /
      ``requests_consumed``) — NOT NULL with default 0; incremented by
      the runtime's
      :func:`~meho_backplane.operations.identity_budget.apply_consumption`
      after every successful agent run. ``cost_consumed`` is
      :class:`~decimal.Decimal` to keep arithmetic precision tight on
      the money-shaped quantity; ``tokens_consumed`` is
      :class:`~decimal.Decimal` rather than ``int`` because some
      providers emit per-window aggregates that exceed 64-bit
      ``Integer`` range when the prompt cache is hot (cache reads
      count as a separate token stream).

    The row is **keyed** by
    ``(tenant_id, principal_sub, window_kind, window_start)`` —
    enforced both at the DB layer (``uq_identity_budget_window``) and
    by every upsert in the consumption service. A duplicate would feed
    nondeterministic increments (*"which bucket do we charge?"*).

    Schema decisions
    ----------------

    * ``id`` — UUID primary key. PG ``gen_random_uuid()`` server
      default via the migration; SQLite via ORM
      ``default=uuid.uuid4``. The unique key is the
      ``(tenant_id, principal_sub, window_kind, window_start)`` tuple
      — the ``id`` exists only to give the row a stable handle for
      cross-table references (none in v0.2).

    * ``tenant_id`` — UUID NOT NULL, ``REFERENCES tenant(id)``. Brand-
      new table, no chassis-era rows — same FK discipline as
      :class:`AgentPermission` (0022).

    * ``principal_sub`` — Text NOT NULL. The JWT ``sub`` claim of the
      principal whose budget this is. Same soft-FK discipline as
      :attr:`AgentPermission.principal_sub`: the principal can be a
      human (no row in any principal table), a service account, or an
      agent, and the JWT ``sub`` is the stable Keycloak-issued
      identifier across all three.

    * ``window_kind`` — Text NOT NULL with a portable
      ``CHECK window_kind IN ('daily', 'weekly', 'monthly')``
      constraint enforcing the closed :class:`BudgetWindowKind`
      vocabulary. The enum and the constraint move in lock-step; a
      drift guard in :mod:`tests.test_db_identity_budget` asserts
      equality.

    * ``window_start`` / ``window_end`` — ``timestamptz`` NOT NULL.
      Inclusive lower / exclusive upper bound of the bucket. The
      consumption service truncates *"now"* to the window-kind
      boundary (00:00 UTC for daily / Monday 00:00 UTC for weekly /
      1st of the month at 00:00 UTC for monthly) at upsert time, so
      every row's pair is canonical and reproducible from
      ``(window_kind, window_start)`` alone. ``window_end`` is
      persisted so an audit / dashboard reader does not have to
      re-derive the boundary.

    * ``token_limit`` — ``Numeric(20, 0)`` nullable. NULL = no cap.
      Wider than ``Integer`` for the same hot-prompt-cache reason
      ``tokens_consumed`` is widened.

    * ``cost_limit`` — ``Numeric(14, 6)`` nullable. NULL = no cap.
      Eight integer digits hold "ten million USD per window"; six
      fractional digits keep micro-cent precision for cache-read
      rates.

    * ``request_limit`` — ``Integer`` nullable. NULL = no cap. The
      request count per principal per window is comfortably bounded
      by a 32-bit signed range (≤2.1B), so a plain :class:`Integer`
      suffices.

    * ``tokens_consumed`` — ``Numeric(20, 0)`` NOT NULL DEFAULT 0.
      Same precision rationale as ``token_limit``.

    * ``cost_consumed`` — ``Numeric(14, 6)`` NOT NULL DEFAULT 0.
      Same precision rationale as ``cost_limit``.

    * ``requests_consumed`` — ``Integer`` NOT NULL DEFAULT 0.

    * ``created_at`` / ``updated_at`` — ``timestamptz`` NOT NULL. PG
      server defaults ``now()``; ORM ``default=lambda:
      datetime.now(UTC)`` for SQLite.

    Indexes / constraints
    ---------------------

    * ``uq_identity_budget_window`` — unique on
      ``(tenant_id, principal_sub, window_kind, window_start)``.
      Drives the upsert path and prevents duplicate buckets.
    * ``ck_identity_budget_window_kind`` — CHECK on ``window_kind``.
    * ``identity_budget_tenant_principal_idx`` — b-tree on
      ``(tenant_id, principal_sub)``. Drives the post-run consumption
      walk (find the active buckets for this principal in this
      tenant) and the dashboard / enforcement read.
    """

    __tablename__ = "identity_budget"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Real FK to tenant.id -- brand-new table, no chassis-era rows.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    # Soft reference -- principal can be human / service / agent.
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    # Closed CHECK-backed vocabulary (BudgetWindowKind).
    window_kind: Mapped[str] = mapped_column(Text, nullable=False)
    # Inclusive lower bound of the bucket; truncated to window boundary.
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    # Exclusive upper bound; persisted for audit reads.
    window_end: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    # Limits: nullable = "no cap on this dimension".
    token_limit: Mapped[Decimal | None] = mapped_column(
        Numeric(20, 0),
        nullable=True,
        default=None,
    )
    cost_limit: Mapped[Decimal | None] = mapped_column(
        Numeric(14, 6),
        nullable=True,
        default=None,
    )
    request_limit: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )
    # Consumption: NOT NULL DEFAULT 0; incremented by apply_consumption.
    tokens_consumed: Mapped[Decimal] = mapped_column(
        Numeric(20, 0),
        nullable=False,
        default=lambda: Decimal(0),
    )
    cost_consumed: Mapped[Decimal] = mapped_column(
        Numeric(14, 6),
        nullable=False,
        default=lambda: Decimal(0),
    )
    requests_consumed: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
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
    )

    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id",
            "principal_sub",
            "window_kind",
            "window_start",
            name="uq_identity_budget_window",
        ),
        sa.CheckConstraint(
            "window_kind IN ('daily', 'weekly', 'monthly')",
            name="ck_identity_budget_window_kind",
        ),
        Index(
            "identity_budget_tenant_principal_idx",
            "tenant_id",
            "principal_sub",
            postgresql_using="btree",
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


class DispatchTrace(Base):
    """Per-dispatch flight-recorder trace header (#3212, F6).

    The durable-but-short-lived debugging exhaust for one governed
    dispatch: a header row here plus its ordered :class:`DispatchTraceSpan`
    children capture the vendor call(s) a connector made, the composite
    sub-steps, and the JSONFlux reduction. Decision of record:
    ``docs/decisions/dispatch-flight-recorder.md``.

    The trace is **referenced from** the dispatch's ``audit_log`` row, never
    embedded in it: :attr:`AuditLog` stays slim and append-only (the
    permanent record of account), and the trace is a side channel the
    retention reaper (:mod:`meho_backplane.flight_recorder.reaper`) deletes
    on its own cadence without ever touching the audit row. The linkage
    points from the trace to the audit row via :attr:`audit_id` -- the same
    downstream-of-audit direction as :attr:`BroadcastEvent.audit_id` /
    :attr:`AddonStepEvent.audit_id` / :attr:`GraphNodeHistory.audit_id`.

    Schema decisions for :class:`DispatchTrace`:

    * ``id`` -- UUID primary key. Portable :class:`Uuid` (``UUID`` on PG,
      ``CHAR(32)`` on SQLite). No ``gen_random_uuid()`` server default -- the
      write API (:func:`meho_backplane.flight_recorder.store.record_trace`)
      always supplies ``id`` via ``default=uuid.uuid4`` on insert, matching the
      ``addon_step_event`` (``0083``) precedent.
    * ``audit_id`` -- UUID NOT NULL. **Soft-FK** to :attr:`AuditLog.id`
      (no DB-level ``REFERENCES``): the trace is downstream of the audit
      write, and the audit row's own retention is independent of the
      trace's, so a real FK would couple the two lifecycles the decision
      deliberately keeps separate. Unique index
      ``dispatch_trace_audit_id_idx`` -- one trace header per dispatch.
    * ``tenant_id`` -- UUID NOT NULL with a real ``REFERENCES tenant(id)``
      FK. Same brand-new-substrate rationale as :class:`Document` /
      :class:`BroadcastOverride` / :class:`AddonStepEvent`: a trace is only
      ever written for a tenant that opted capture in, so the id always
      resolves and the FK makes the ownership invariant unbreakable.
    * ``created_at`` -- ``timestamptz`` NOT NULL. Capture time. PG-side
      ``now()`` server default; the ORM also declares
      ``default=lambda: datetime.now(UTC)`` for the SQLite dev/test path.
    * ``expires_at`` -- ``timestamptz`` NOT NULL. The retention deadline,
      stamped at write time as ``created_at + resolved_retention_days`` (F4;
      the per-tenant window resolved by
      :mod:`meho_backplane.flight_recorder.config`). The reaper is a
      portable ``WHERE expires_at < now()`` sweep, so the per-tenant window
      math lives in the resolver (unit-tested) and the reaper stays a plain
      bounded delete. Indexed (``dispatch_trace_expires_at_idx``) so the
      sweep rides a btree scan.
    * ``redaction_uncertain`` -- Boolean NOT NULL DEFAULT ``false``. The F5
      redaction-uncertainty degrade flag: set by the capture/redaction seam
      (#3213 / #3214) when a header, body path, or op family could not be
      proven fully redacted. The agent-read surface (a sibling task)
      withholds any trace with this flag set from the agent handle, keeping
      it operator-only. Stored here (a header-level attribute) so the seam
      that writes it needs no further migration.

    The model deliberately ships with no helper methods: the write path is
    :func:`meho_backplane.flight_recorder.store.record_trace`, the retention
    path is the reaper, and the read paths are sibling tasks.
    """

    __tablename__ = "dispatch_trace"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Soft-FK to audit_log.id -- see class docstring. No DB REFERENCES.
    audit_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        nullable=False,
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("tenant.id"),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    redaction_uncertain: Mapped[bool] = mapped_column(
        sa.Boolean(),
        nullable=False,
        default=False,
        server_default=sa.false(),
    )
    # Request id and caller of the call (migration 0169). They let a trace be
    # found without its audit row. NULL on a trace stored before the change.
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    operator_sub: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        # One trace header per dispatch: unique on the soft-FK to audit_log.
        Index(
            "dispatch_trace_audit_id_idx",
            "audit_id",
            unique=True,
            postgresql_using="btree",
        ),
        # Drives the retention reaper's ``WHERE expires_at < now()`` sweep.
        Index(
            "dispatch_trace_expires_at_idx",
            "expires_at",
            postgresql_using="btree",
        ),
        Index("dispatch_trace_request_id_idx", "request_id", postgresql_using="btree"),
        Index(
            "dispatch_trace_operator_created_idx",
            "tenant_id",
            "operator_sub",
            "created_at",
            postgresql_using="btree",
        ),
    )


class DispatchTraceSpan(Base):
    """One ordered span within a :class:`DispatchTrace` (#3212, F6).

    A span is a single captured step of a dispatch -- a vendor HTTP call, a
    composite sub-step, the JSONFlux reduction, or a typed-handler
    interaction. Spans are ordered within their trace by :attr:`seq` and
    hang off the header via a real ``REFERENCES dispatch_trace(id)
    ON DELETE CASCADE`` FK, so the retention reaper deletes a header's spans
    with it (and an explicit span-first delete in the reaper keeps the sweep
    correct even where the SQLite ``foreign_keys`` pragma is off).

    The span's redacted, capped payload -- method, URL, redacted headers,
    the redacted/capped body, the JSONFlux input/kept/output sizes, the
    result-handle id -- lives in the free-form :attr:`attributes` JSON. This
    task (#3212) owns the container shape; the capture seam (#3214) and the
    redaction engine (#3213) own what goes into it. The frequently-queried
    axes (:attr:`status`, :attr:`duration_ms`) are hoisted to typed columns.

    Schema decisions for :class:`DispatchTraceSpan`:

    * ``id`` -- UUID primary key (portable :class:`Uuid`, ORM-supplied
      ``default=uuid.uuid4``; no ``gen_random_uuid()`` server default, matching
      the ``0083`` precedent).
    * ``trace_id`` -- UUID NOT NULL, real ``REFERENCES dispatch_trace(id)
      ON DELETE CASCADE`` FK. Cascade so header retention takes the spans.
    * ``seq`` -- Integer NOT NULL. 0-based ordering within the trace.
      Composite index ``dispatch_trace_span_trace_seq_idx`` on
      ``(trace_id, seq)`` drives the ordered read and the index PG wants
      behind the ``trace_id`` FK's cascade.
    * ``span_kind`` -- Text NOT NULL. One of ``vendor_call`` /
      ``composite_step`` / ``jsonflux_reduction`` / ``typed`` / ``opaque``
      (the decision's enumerated span kinds). Text (no DB ``CHECK``) so a
      new kind lands without a migration; the seam validates.
    * ``name`` -- Text NOT NULL. Human label (``"GET /repos/{owner}/{repo}"``,
      ``"jsonflux.reduce"``, a composite sub-step name).
    * ``started_at`` -- ``timestamptz`` NOT NULL. Span start time.
    * ``duration_ms`` -- ``numeric(10,2)`` nullable. Same shape as
      :attr:`AuditLog.duration_ms`.
    * ``status`` -- Text nullable. HTTP status code (as text) or
      ``"ok"``/``"error"`` for non-HTTP spans.
    * ``attributes`` -- portable JSON (JSONB on PG) NOT NULL DEFAULT ``{}``.
      The redacted, capped span detail; inner shape owned by the seam.
    """

    __tablename__ = "dispatch_trace_span"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        primary_key=True,
        default=uuid.uuid4,
    )
    trace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(),
        ForeignKey("dispatch_trace.id", ondelete="CASCADE"),
        nullable=False,
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    span_kind: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    duration_ms: Mapped[Decimal | None] = mapped_column(
        Numeric(10, 2),
        nullable=True,
    )
    status: Mapped[str | None] = mapped_column(Text, nullable=True)
    attributes: Mapped[dict[str, object]] = mapped_column(
        _PORTABLE_JSON,
        nullable=False,
        default=dict,
    )

    __table_args__ = (
        # Ordered read within a trace + the index PG wants behind the
        # ``trace_id`` FK's cascade.
        Index(
            "dispatch_trace_span_trace_seq_idx",
            "trace_id",
            "seq",
            postgresql_using="btree",
        ),
    )


class RequestUsageEvent(Base):
    """One privacy-bounded usage event at the REST or MCP boundary (#3734).

    Routine activity (a list, a search, a resource read) is usage, not an
    accountable action. This table keeps it apart from ``audit_log``. It is
    written by :mod:`meho_backplane.request_usage.collector` and only when
    ``REQUEST_USAGE_RETENTION_DAYS`` is set; the retention job deletes rows
    older than that window. During the dual-write phase the wrapper
    ``audit_log`` rows are still written too.

    The row holds only opaque ids and bounded labels. It never holds a
    request body, a query string, tool arguments, a prompt, a token, or a
    target name. ``route`` is a route template or a registered MCP tool /
    resource template / method name, never a concrete path.

    * ``kind`` -- ``request_finished`` (one per boundary) or
      ``context_selected`` (optional; says context was picked, never that
      it was followed).
    * ``tenant_id`` -- soft reference, same as ``audit_log.tenant_id``.
    * ``outcome`` -- bounded code (``ok`` / ``client_error`` / ``denied``
      / ``not_found`` / ``rate_limited`` / ``server_error``); ``NULL`` on
      ``context_selected``.
    * ``correlation_id`` -- opaque id that links a ``context_selected``
      event to later evaluation data; ``NULL`` on ``request_finished``.
    * ``tool_texts`` -- ``short`` when the MCP session asked for the short
      tool texts with ``?texts=short``; ``NULL`` otherwise (migration
      ``0158``).

    Indexes are declared in migrations ``0107`` and ``0113``:
    ``(tenant_id, occurred_at)`` for tenant-scoped window reads,
    ``occurred_at`` for the retention delete, and ``session_id`` for the
    reflex advisory's "did this session read the feed" check (#3757).
    """

    __tablename__ = "request_usage_event"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    correlation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    transport: Mapped[str] = mapped_column(Text, nullable=False)
    route: Mapped[str] = mapped_column(Text, nullable=False)
    outcome: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[Decimal | None] = mapped_column(Numeric(12, 2), nullable=True)
    tool_texts: Mapped[str | None] = mapped_column(Text, nullable=True)


class OperationSearchRecord(Base):
    """One ``search_operations`` call: what it was asked and what it returned.

    Written by :mod:`meho_backplane.operation_picks.recorder`, only when
    ``REQUEST_USAGE_RETENTION_DAYS`` is set. The request usage retention job
    deletes rows older than that window. Migration ``0147`` makes the table.

    * ``transport`` -- ``mcp``, ``rest`` or ``agent`` (a hosted agent run).
    * ``mode`` -- ``ranked`` (a query) or ``exact`` (one ``op_id``).
    * ``op_ids`` -- the returned operation ids, in rank order.
    * ``query_hash`` -- SHA-256 of the query text; ``NULL`` in exact mode.
    * ``query_text`` -- the query itself, only when
      ``OPERATION_SEARCH_STORE_QUERY_TEXT`` is on. Otherwise ``NULL``.
    """

    __tablename__ = "operation_search_record"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    transport: Mapped[str] = mapped_column(Text, nullable=False)
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(Text, nullable=False)
    group_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    search_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False)
    op_ids: Mapped[list[str]] = mapped_column(JSON().with_variant(JSONB(), "postgresql"))
    query_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    query_text: Mapped[str | None] = mapped_column(Text, nullable=True)


class OperationCallRecord(Base):
    """One ``call_operation`` call, linked to the search it followed.

    Written next to :class:`OperationSearchRecord`, under the same switch
    and retention. ``search_id`` is the newest search of the same caller,
    session and connector within five minutes, or ``NULL`` when there was
    none. ``rank`` is the 1-based place of ``op_id`` in that search's
    results, or ``NULL`` when it was not there. ``outcome`` is the call's
    status (``ok``, ``error``, ``denied``, ...) or ``unknown_op``.
    """

    __tablename__ = "operation_call_record"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    principal_sub: Mapped[str] = mapped_column(Text, nullable=False)
    session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    transport: Mapped[str] = mapped_column(Text, nullable=False)
    connector_id: Mapped[str] = mapped_column(Text, nullable=False)
    op_id: Mapped[str] = mapped_column(Text, nullable=False)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    search_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    rank: Mapped[int | None] = mapped_column(Integer, nullable=True)


class InstanceSettingsRevision(Base):
    """One applied settings-file import (``POST /api/v1/settings/import``).

    Append-only: the service only INSERTs, and on PostgreSQL migration
    ``0136`` installs a ``BEFORE UPDATE OR DELETE`` trigger that refuses any
    mutation (a copy of the ``audit_log`` trigger from ``0100``). An import
    that changes nothing writes no row.

    ``spec_before`` / ``spec_after`` hold the ``spec`` of the tenants the
    import touched, in the export's shape; the diff is worked out on read
    (see :mod:`meho_backplane.instance_settings.diff`). ``audit_id`` is the
    import request's ``audit_log`` id; the ``tenant_convention_history``
    rows the import wrote link to it by ``request_id``. ``actor_sub`` is
    always the human operator (machine principals cannot import).
    """

    __tablename__ = "instance_settings_revision"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    actor_sub: Mapped[str] = mapped_column(Text, nullable=False)
    audit_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    file_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    api_version: Mapped[str] = mapped_column(Text, nullable=False)
    exported_from: Mapped[dict[str, object] | None] = mapped_column(_PORTABLE_JSON, nullable=True)
    spec_before: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)
    spec_after: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)
    summary: Mapped[dict[str, object]] = mapped_column(_PORTABLE_JSON, nullable=False)

    __table_args__ = (Index("instance_settings_revision_ts_idx", "ts"),)
