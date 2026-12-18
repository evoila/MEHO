# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: one domain of the ORM model package; the long column
# docstrings are the schema record, so the module stays whole.

"""The operation catalog: operation groups, endpoint descriptors, and the
records of where an ingested spec and its sign-in profile came from.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import cast

import sqlalchemy as sa
from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Index,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from meho_backplane.db.models._base import _PORTABLE_JSON, _PORTABLE_VECTOR_384, Base

__all__ = ["EndpointDescriptor", "IngestedAuthProfile", "OperationGroup", "SpecProvenance"]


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
