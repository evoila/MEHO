# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""Broadcast and events: broadcast detail rules, agent announcements, the
event source registry, and the event outbox.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import (
    _PORTABLE_ARRAY,
    _PORTABLE_BIG_SERIAL,
    _PORTABLE_JSON,
    Base,
)

__all__ = [
    "EVENT_OUTBOX_NOTIFY_CHANNEL",
    "AgentAnnouncement",
    "AgentAnnouncementSequence",
    "BroadcastOverride",
    "EventOutbox",
    "EventSource",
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
