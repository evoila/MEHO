# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Per-tenant rules: operation policy overrides, tenant policy and its
revisions, per-tenant operation settings, and tenant conventions with
their history.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

import sqlalchemy as sa
from sqlalchemy import (
    DateTime,
    Index,
    SmallInteger,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_JSON, Base

__all__ = [
    "ConventionHistoryChangeKind",
    "OperationPolicyOverride",
    "PolicyRevision",
    "TenantConvention",
    "TenantConventionHistory",
    "TenantOperationSetting",
    "TenantPolicy",
]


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
