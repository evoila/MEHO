# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Stored knowledge: documents, knowledge-base and memory revisions,
lesson retrievals, and document collections.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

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

from meho_backplane.db.models._base import (
    _PORTABLE_ARRAY,
    _PORTABLE_JSON,
    _PORTABLE_VECTOR_384,
    Base,
)

__all__ = [
    "KB_REVISION_ORIGINS",
    "DocCollection",
    "Document",
    "KbRevision",
    "LessonRetrieval",
    "MemoryRevision",
]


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
