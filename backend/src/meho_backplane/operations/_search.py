# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Hybrid BM25 + cosine RRF search internals for the operation meta-tools.

G0.6-T8 (#399) internals. Split out of
:mod:`meho_backplane.operations.meta_tools` to keep the public surface
focused on handler shape; the SQL + RRF math lives here.

The algorithm is the same Reciprocal Rank Fusion shape G0.4 ships for
the ``documents`` table -- pull the top
:data:`~meho_backplane.retrieval.retriever.CANDIDATE_LIMIT` rows from
each per-signal candidate query, fuse the two ranked lists via
RRF (``1 / (RRF_K + rank)``), and return the top ``limit``. The
divergence is the source table (``endpoint_descriptor``) and the
SQL (the expression-FTS index built on :data:`BM25_ORIGINAL_DOCUMENT_SQL`
instead of the documents ``body`` column).

The text the agent reads
========================

An admin can replace an operation's ``description`` with
``custom_description`` (``meho_connector_edit_op``). The switch
``AGENT_READS_CUSTOM_DESCRIPTION`` (off by default,
:attr:`~meho_backplane.settings.Settings.agent_reads_custom_description`)
decides whether the agent reads it. Off: the agent reads the original
``description`` everywhere, as before the switch existed. On: when the
admin's text is set (and not empty), it takes the place of ``description``
everywhere the agent looks: the keyword half of search, the ``description``
of each hit, and the exact-op contract. The meaning half (the embedding)
includes it in both states
(:func:`~meho_backplane.operations.embed.build_embedding_text`). Clearing it
brings the original ``description`` back.

Each state has its own keyword expression and its own index:
:data:`BM25_ORIGINAL_DOCUMENT_SQL` with ``endpoint_descriptor_bm25_idx``
(migration ``0005``) and :data:`BM25_CUSTOM_DOCUMENT_SQL` with
``endpoint_descriptor_bm25_custom_idx`` (migration ``0148``). PostgreSQL
uses an expression index only for a query with the same expression, so the
switch picks the candidate query, and both states keep their index.

Dialect-aware
=============

PostgreSQL routes the keyword half through the FTS GIN index that
migration ``0005`` installed. The meaning half is an exact search: it
orders by ``1 - distance DESC``, an expression, so pgvector does not use
the approximate IVFFlat index. That index reads 1 of its 100 lists by
default and was built on an empty table, so it lost most of the real
nearest operations (#7642). The search is limited to one connector, so
the exact scan stays small. SQLite (used by unit tests) falls
back to a deterministic application-layer ranking (substring match
on the summary + description blob, plus Python cosine math against
each row's stored embedding). The fallback path is what the unit tests
exercise; production never hits it.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from sqlalchemy import TextClause, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.connector_packages import installed_connector_package_names
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.operations._left_out import left_out_sql_keys
from meho_backplane.operations._lookup import (
    enabled_for_tenant_clause,
    group_visible_for_tenant_clause,
    installed_owner_clause,
    visible_scope_clause,
)
from meho_backplane.operations._search_call_hints import (
    required_param_names,
    search_hit_call_hints,
)
from meho_backplane.operations._search_typed_first import TYPED_KINDS
from meho_backplane.operations.op_policy import OpKey, effective_policy_map
from meho_backplane.operations.switch_params import visible_parameter_schema
from meho_backplane.retrieval.embedding import get_embedding_service
from meho_backplane.retrieval.retriever import CANDIDATE_LIMIT, RRF_K
from meho_backplane.settings import get_settings

if TYPE_CHECKING:
    from meho_backplane.operations.meta_tools import OperationSearchHit

__all__ = [
    "BM25_CUSTOM_DOCUMENT_SQL",
    "BM25_ORIGINAL_DOCUMENT_SQL",
    "agent_description",
    "agent_reads_custom_description",
    "hybrid_search",
    "resolve_group_id",
]

# Raw-SQL twin of :func:`~meho_backplane.operations._lookup.visible_scope_clause`
# for the PostgreSQL candidate queries below: the tenant's own rows when it
# has any row for the connector, the built-in rows otherwise (#3870).
_VISIBLE_SCOPE_SQL = """
          (tenant_id = :tenant_id
           OR (tenant_id IS NULL AND NOT EXISTS (
               SELECT 1 FROM endpoint_descriptor owned
               WHERE owned.tenant_id = :tenant_id
                 AND owned.product = :product
                 AND owned.version = :version
                 AND owned.impl_id = :impl_id)))"""

# Raw-SQL twin of :func:`~meho_backplane.operations._lookup.installed_owner_clause`:
# a row written by a connector package that is not installed is hidden (#5037),
# and so is the row of an operation that registration left out
# (:func:`~meho_backplane.operations._left_out.left_out_sql_keys`).
_INSTALLED_OWNER_SQL = """
          AND (owner_package IS NULL
               OR owner_package = ANY(CAST(:installed_packages AS text[])))
          AND NOT (tenant_id IS NULL
               AND source_kind IN ('typed', 'composite')
               AND concat_ws(chr(31), product, version, impl_id, op_id)
                   = ANY(CAST(:left_out_keys AS text[])))"""

# Raw-SQL twin of :func:`~meho_backplane.operations._lookup.enabled_for_tenant_clause`
# for the same queries: on a built-in row the tenant's own on/off setting wins
# over the install default ``is_enabled`` (#5029); a tenant's own row uses its
# own flag. The queries are already pinned to one connector, so the setting is
# matched on the bound triple plus the row's ``op_id``.
_ENABLED_FOR_TENANT_SQL = """
          AND (CASE WHEN tenant_id IS NULL THEN COALESCE((
               SELECT setting.enabled FROM tenant_operation_setting setting
               WHERE setting.tenant_id = :tenant_id
                 AND setting.product = :product
                 AND setting.version = :version
                 AND setting.impl_id = :impl_id
                 AND setting.op_id = endpoint_descriptor.op_id), is_enabled)
               ELSE is_enabled END)"""

# Raw-SQL twin of the ``typed_only`` filter (switch ``SEARCH_TYPED_FIRST``,
# #4712): when set, only typed and multi-step rows are candidates. The
# kinds are :data:`~meho_backplane.operations._search_typed_first.TYPED_KINDS`.
_TYPED_ONLY_SQL = """
          AND (NOT CAST(:typed_only AS boolean)
               OR source_kind IN ('typed', 'composite'))"""

#: The text the keyword (BM25) half searches while the switch is off: the
#: summary and the original ``description``. ``endpoint_descriptor_bm25_idx``
#: (migration ``0005``) is built on exactly this expression.
BM25_ORIGINAL_DOCUMENT_SQL = (
    "to_tsvector('english', coalesce(summary, '') || ' ' || coalesce(description, ''))"
)

#: The text the keyword (BM25) half searches while the switch is on: the
#: summary, then the admin's ``custom_description`` in place of
#: ``description`` when it is set and not empty.
#: ``endpoint_descriptor_bm25_custom_idx`` (migration ``0148``) is built on
#: exactly this expression. Change an expression and its index together,
#: with a migration; ``_assert_scope_inlined`` checks the queries.
BM25_CUSTOM_DOCUMENT_SQL = (
    "to_tsvector('english', coalesce(summary, '') || ' ' "
    "|| coalesce(nullif(custom_description, ''), description, ''))"
)

# The candidate queries spell the visible-scope, enabled and installed
# predicates out in full, so each ``text()`` argument is a plain string literal (the
# ``avoid-sqlalchemy-text`` rule rejects f-strings). ``_VISIBLE_SCOPE_SQL``,
# ``_ENABLED_FOR_TENANT_SQL`` and ``_INSTALLED_OWNER_SQL`` stay the canonical
# copies; ``_assert_scope_inlined`` below fails at import if a query drifts.
# The two BM25 queries differ only in the keyword expression; the switch
# ``AGENT_READS_CUSTOM_DESCRIPTION`` picks one (``_bm25_candidates_sql``).
_BM25_CANDIDATES_SQL = text(
    """
        SELECT id, ts_rank_cd(
            to_tsvector('english', coalesce(summary, '') || ' ' || coalesce(description, '')),
            plainto_tsquery('english', :query)
        ) AS score
        FROM endpoint_descriptor
        WHERE
          (tenant_id = :tenant_id
           OR (tenant_id IS NULL AND NOT EXISTS (
               SELECT 1 FROM endpoint_descriptor owned
               WHERE owned.tenant_id = :tenant_id
                 AND owned.product = :product
                 AND owned.version = :version
                 AND owned.impl_id = :impl_id)))
          AND product = :product
          AND version = :version
          AND impl_id = :impl_id
          AND (CASE WHEN tenant_id IS NULL THEN COALESCE((
               SELECT setting.enabled FROM tenant_operation_setting setting
               WHERE setting.tenant_id = :tenant_id
                 AND setting.product = :product
                 AND setting.version = :version
                 AND setting.impl_id = :impl_id
                 AND setting.op_id = endpoint_descriptor.op_id), is_enabled)
               ELSE is_enabled END)
          AND (owner_package IS NULL
               OR owner_package = ANY(CAST(:installed_packages AS text[])))
          AND NOT (tenant_id IS NULL
               AND source_kind IN ('typed', 'composite')
               AND concat_ws(chr(31), product, version, impl_id, op_id)
                   = ANY(CAST(:left_out_keys AS text[])))
          AND (CAST(:group_id AS uuid) IS NULL OR group_id = :group_id)
          AND (NOT CAST(:typed_only AS boolean)
               OR source_kind IN ('typed', 'composite'))
          AND to_tsvector('english', coalesce(summary, '') || ' ' || coalesce(description, ''))
              @@ plainto_tsquery('english', :query)
        ORDER BY score DESC
        LIMIT :limit
        """
)

_BM25_CUSTOM_CANDIDATES_SQL = text(
    """
        SELECT id, ts_rank_cd(
            to_tsvector('english', coalesce(summary, '') || ' '
                || coalesce(nullif(custom_description, ''), description, '')),
            plainto_tsquery('english', :query)
        ) AS score
        FROM endpoint_descriptor
        WHERE
          (tenant_id = :tenant_id
           OR (tenant_id IS NULL AND NOT EXISTS (
               SELECT 1 FROM endpoint_descriptor owned
               WHERE owned.tenant_id = :tenant_id
                 AND owned.product = :product
                 AND owned.version = :version
                 AND owned.impl_id = :impl_id)))
          AND product = :product
          AND version = :version
          AND impl_id = :impl_id
          AND (CASE WHEN tenant_id IS NULL THEN COALESCE((
               SELECT setting.enabled FROM tenant_operation_setting setting
               WHERE setting.tenant_id = :tenant_id
                 AND setting.product = :product
                 AND setting.version = :version
                 AND setting.impl_id = :impl_id
                 AND setting.op_id = endpoint_descriptor.op_id), is_enabled)
               ELSE is_enabled END)
          AND (owner_package IS NULL
               OR owner_package = ANY(CAST(:installed_packages AS text[])))
          AND NOT (tenant_id IS NULL
               AND source_kind IN ('typed', 'composite')
               AND concat_ws(chr(31), product, version, impl_id, op_id)
                   = ANY(CAST(:left_out_keys AS text[])))
          AND (CAST(:group_id AS uuid) IS NULL OR group_id = :group_id)
          AND (NOT CAST(:typed_only AS boolean)
               OR source_kind IN ('typed', 'composite'))
          AND to_tsvector('english', coalesce(summary, '') || ' '
                || coalesce(nullif(custom_description, ''), description, ''))
              @@ plainto_tsquery('english', :query)
        ORDER BY score DESC
        LIMIT :limit
        """
)

# An all-zero vector has no cosine distance: pgvector returns NaN, which
# PostgreSQL sorts first under DESC. Such a row is not a meaning candidate.
_COSINE_CANDIDATES_SQL = text(
    """
        SELECT id, 1 - (embedding <=> CAST(:emb AS vector)) AS score
        FROM endpoint_descriptor
        WHERE
          (tenant_id = :tenant_id
           OR (tenant_id IS NULL AND NOT EXISTS (
               SELECT 1 FROM endpoint_descriptor owned
               WHERE owned.tenant_id = :tenant_id
                 AND owned.product = :product
                 AND owned.version = :version
                 AND owned.impl_id = :impl_id)))
          AND product = :product
          AND version = :version
          AND impl_id = :impl_id
          AND (CASE WHEN tenant_id IS NULL THEN COALESCE((
               SELECT setting.enabled FROM tenant_operation_setting setting
               WHERE setting.tenant_id = :tenant_id
                 AND setting.product = :product
                 AND setting.version = :version
                 AND setting.impl_id = :impl_id
                 AND setting.op_id = endpoint_descriptor.op_id), is_enabled)
               ELSE is_enabled END)
          AND (owner_package IS NULL
               OR owner_package = ANY(CAST(:installed_packages AS text[])))
          AND NOT (tenant_id IS NULL
               AND source_kind IN ('typed', 'composite')
               AND concat_ws(chr(31), product, version, impl_id, op_id)
                   = ANY(CAST(:left_out_keys AS text[])))
          AND embedding IS NOT NULL
          AND (embedding <=> CAST(:emb AS vector)) <> 'NaN'::float8
          AND (CAST(:group_id AS uuid) IS NULL OR group_id = :group_id)
          AND (NOT CAST(:typed_only AS boolean)
               OR source_kind IN ('typed', 'composite'))
        ORDER BY 1 - (embedding <=> CAST(:emb AS vector)) DESC, id
        LIMIT :limit
        """
)


def _assert_scope_inlined() -> None:
    """Fail at import if a candidate query no longer holds the scope predicates.

    Each BM25 query must also hold its keyword expression twice (the score
    and the ``@@`` filter), so its text matches its index expression.

    Whitespace is normalised, then each query must contain
    :data:`_VISIBLE_SCOPE_SQL`, :data:`_ENABLED_FOR_TENANT_SQL`,
    :data:`_INSTALLED_OWNER_SQL` and :data:`_TYPED_ONLY_SQL` word for word.
    An edit to one copy that is not made to the others is a loud
    ``AssertionError`` at import, not a silent change in which rows a
    tenant can see.
    """
    for canonical_name, canonical in (
        ("_VISIBLE_SCOPE_SQL", _VISIBLE_SCOPE_SQL),
        ("_ENABLED_FOR_TENANT_SQL", _ENABLED_FOR_TENANT_SQL),
        ("_INSTALLED_OWNER_SQL", _INSTALLED_OWNER_SQL),
        ("_TYPED_ONLY_SQL", _TYPED_ONLY_SQL),
    ):
        predicate = " ".join(canonical.split())
        for name, statement in (
            ("_BM25_CANDIDATES_SQL", _BM25_CANDIDATES_SQL),
            ("_BM25_CUSTOM_CANDIDATES_SQL", _BM25_CUSTOM_CANDIDATES_SQL),
            ("_COSINE_CANDIDATES_SQL", _COSINE_CANDIDATES_SQL),
        ):
            if predicate not in " ".join(str(statement.text).split()):
                raise AssertionError(
                    f"{name} no longer contains {canonical_name} word for word; "
                    "keep the inlined predicate identical to it."
                )
    for statement, document in (
        (_BM25_CANDIDATES_SQL, BM25_ORIGINAL_DOCUMENT_SQL),
        (_BM25_CUSTOM_CANDIDATES_SQL, BM25_CUSTOM_DOCUMENT_SQL),
    ):
        squashed = " ".join(document.split())
        if " ".join(str(statement.text).split()).count(squashed) != 2:
            raise AssertionError(
                "a BM25 candidate query must use its keyword expression word for word, "
                f"for the score and the filter; not found twice: {document}"
            )


_assert_scope_inlined()


def agent_reads_custom_description() -> bool:
    """Return the state of the ``AGENT_READS_CUSTOM_DESCRIPTION`` switch."""
    return get_settings().agent_reads_custom_description


def agent_description(descriptor: EndpointDescriptor) -> str | None:
    """Return the description the agent reads for *descriptor*.

    With the switch off (the default), the original ``description``. With
    it on, the admin's ``custom_description`` when it is set and not empty,
    else the original. Same rule as :data:`BM25_CUSTOM_DOCUMENT_SQL`.
    """
    if agent_reads_custom_description():
        return descriptor.custom_description or descriptor.description
    return descriptor.description


def _bm25_candidates_sql() -> TextClause:
    """Return the keyword candidate query of the current switch state."""
    if agent_reads_custom_description():
        return _BM25_CUSTOM_CANDIDATES_SQL
    return _BM25_CANDIDATES_SQL


async def resolve_group_id(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    product: str,
    version: str,
    impl_id: str,
    group_key: str,
) -> uuid.UUID | None:
    """Look up an ``operation_group.id`` by natural key + group_key, tenant-scoped.

    Tenant scoping is
    :func:`~meho_backplane.operations._lookup.visible_scope_clause`, the
    same predicate dispatch uses: the tenant's own groups when it has a
    row for the connector, the built-in groups otherwise (#3870). Returns
    ``None`` when the visible bucket has no match.

    Visibility predicate: a group resolves
    when it is fully enabled (``review_status='enabled'``) **or** still
    ``staged``/``disabled`` at the group level yet holding ≥1 per-op-
    enabled descriptor. This mirrors the ``list_operation_groups``
    visibility branch (:func:`~meho_backplane.operations.meta_tools._build_operation_groups_query`)
    so a group-scoped ``search_operations(group=<key>)`` on a ``partial``
    group narrows to its live ops instead of short-circuiting to empty
    hits — :func:`hybrid_search` already filters per-op ``is_enabled``,
    so the resolved staged-group id then yields exactly its enabled ops.
    """
    visible = group_visible_for_tenant_clause(tenant_id=tenant_id)
    result = await session.execute(
        select(OperationGroup.id).where(
            visible_scope_clause(
                OperationGroup,
                tenant_id=tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
            ),
            OperationGroup.product == product,
            OperationGroup.version == version,
            OperationGroup.impl_id == impl_id,
            OperationGroup.group_key == group_key,
            visible,
        )
    )
    return result.scalar_one_or_none()


async def hybrid_search(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    product: str,
    version: str,
    impl_id: str,
    group_id: uuid.UUID | None,
    query: str,
    limit: int,
    keep_best_meaning: bool = False,
    typed_only: bool = False,
) -> list[OperationSearchHit]:
    """BM25 + cosine RRF over ``endpoint_descriptor`` rows.

    Dialect-aware: PostgreSQL routes through the FTS + pgvector
    operators the migration installed indexes for; SQLite falls back to
    a deterministic application-layer ranking. The PG path is what
    production hits; the SQLite path keeps the unit tests deterministic
    without a Postgres container.

    *keep_best_meaning* (switch ``SEARCH_CLEAR_LEAD``, #6014) adds the
    candidate with the best meaning score after the top *limit* hits when
    the cut left it out. The top *limit* hits and their order stay the same.

    *typed_only* (switch ``SEARCH_TYPED_FIRST``, #4712) keeps only typed and
    multi-step rows as candidates, so raw rows cannot push them out.
    """
    conn = await session.connection()
    if conn.dialect.name == "postgresql":
        return await _hybrid_search_pg(
            session,
            tenant_id=tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
            group_id=group_id,
            query=query,
            limit=limit,
            keep_best_meaning=keep_best_meaning,
            typed_only=typed_only,
        )
    return await _hybrid_search_fallback(
        session,
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        group_id=group_id,
        query=query,
        limit=limit,
        keep_best_meaning=keep_best_meaning,
        typed_only=typed_only,
    )


async def _hybrid_search_pg(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    product: str,
    version: str,
    impl_id: str,
    group_id: uuid.UUID | None,
    query: str,
    limit: int,
    keep_best_meaning: bool,
    typed_only: bool,
) -> list[OperationSearchHit]:
    """PostgreSQL path -- FTS GIN + exact pgvector distance + RRF fusion.

    The BM25 candidate query matches against the keyword expression of the
    current switch state (:func:`_bm25_candidates_sql`), the expression its
    index is built on.
    """
    installed = sorted(installed_connector_package_names())
    left_out_keys = left_out_sql_keys()
    query_embedding = await get_embedding_service().encode_one(query)
    embedding_literal = "[" + ", ".join(f"{x:.7f}" for x in query_embedding) + "]"

    bm25_result = await session.execute(
        _bm25_candidates_sql(),
        {
            "query": query,
            "tenant_id": str(tenant_id),
            "product": product,
            "version": version,
            "impl_id": impl_id,
            "group_id": str(group_id) if group_id is not None else None,
            "installed_packages": installed,
            "left_out_keys": left_out_keys,
            "typed_only": typed_only,
            "limit": CANDIDATE_LIMIT,
        },
    )
    bm25_rows = bm25_result.all()

    cosine_result = await session.execute(
        _COSINE_CANDIDATES_SQL,
        {
            "emb": embedding_literal,
            "tenant_id": str(tenant_id),
            "product": product,
            "version": version,
            "impl_id": impl_id,
            "group_id": str(group_id) if group_id is not None else None,
            "installed_packages": installed,
            "left_out_keys": left_out_keys,
            "typed_only": typed_only,
            "limit": CANDIDATE_LIMIT,
        },
    )
    cosine_rows = cosine_result.all()

    fused = _rrf_fuse(bm25_rows, cosine_rows, limit=limit, keep_best_meaning=keep_best_meaning)
    if not fused:
        return []
    return await _hydrate_hits(session, fused, tenant_id=tenant_id)


async def _hybrid_search_fallback(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    product: str,
    version: str,
    impl_id: str,
    group_id: uuid.UUID | None,
    query: str,
    limit: int,
    keep_best_meaning: bool,
    typed_only: bool,
) -> list[OperationSearchHit]:
    """SQLite (test-only) path -- substring + Python cosine ranking.

    Deterministic, doesn't require pgvector or PG FTS, and tracks the
    PG path's behaviour close enough that the unit test asserting
    "search returns the typed op whose summary matches the query"
    holds across both dialects. Production never hits this branch.
    """
    stmt = (
        select(EndpointDescriptor)
        .where(
            visible_scope_clause(
                EndpointDescriptor,
                tenant_id=tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
            ),
            EndpointDescriptor.product == product,
            EndpointDescriptor.version == version,
            EndpointDescriptor.impl_id == impl_id,
            enabled_for_tenant_clause(tenant_id=tenant_id),
            installed_owner_clause(),
        )
        .order_by(EndpointDescriptor.op_id)
        .limit(CANDIDATE_LIMIT)
    )
    if group_id is not None:
        stmt = stmt.where(EndpointDescriptor.group_id == group_id)
    if typed_only:
        stmt = stmt.where(EndpointDescriptor.source_kind.in_(TYPED_KINDS))
    rows = (await session.execute(stmt)).scalars().all()
    if not rows:
        return []
    try:
        query_embedding: list[float] | None = await get_embedding_service().encode_one(query)
    except Exception:
        # Embedding service unavailable in this test context. Fall back
        # to substring-only ranking; test fixtures supply summaries that
        # overlap the query so the candidate the test cares about ranks first.
        query_embedding = None
    query_lower = query.lower()
    bm25_rows: list[_FallbackRow] = []
    cosine_rows: list[_FallbackRow] = []
    for row in rows:
        text_blob = ((row.summary or "") + " " + (agent_description(row) or "")).lower()
        terms = [t for t in query_lower.split() if t]
        # Substring score: count of query terms present in the text blob.
        # Zero-score rows are dropped from the BM25 candidate list (mirrors
        # the PG `@@` filter behaviour).
        score = sum(1 for t in terms if t in text_blob)
        if score > 0:
            bm25_rows.append(_FallbackRow(row.id, float(score)))
        if query_embedding is not None and row.embedding is not None:
            cosine = _cosine_similarity(query_embedding, row.embedding)
            cosine_rows.append(_FallbackRow(row.id, cosine))
    bm25_rows.sort(key=lambda r: r.score, reverse=True)
    cosine_rows.sort(key=lambda r: r.score, reverse=True)
    fused = _rrf_fuse(bm25_rows, cosine_rows, limit=limit, keep_best_meaning=keep_best_meaning)
    if not fused:
        return []
    return await _hydrate_hits(session, fused, tenant_id=tenant_id)


class _FallbackRow:
    """SQLite-fallback candidate row -- duck-types the asyncpg row shape."""

    __slots__ = ("id", "score")

    def __init__(self, descriptor_id: uuid.UUID, score: float) -> None:
        self.id = descriptor_id
        self.score = score


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    """Cosine similarity for two equal-length float vectors. Python-only."""
    if len(a) != len(b):
        return 0.0
    dot: float = sum(x * y for x, y in zip(a, b, strict=True))
    norm_a: float = sum(x * x for x in a) ** 0.5
    norm_b: float = sum(y * y for y in b) ** 0.5
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return float(dot / (norm_a * norm_b))


class _FusedEntry:
    """Per-id fusion state across BM25 + cosine signals."""

    __slots__ = (
        "bm25_score",
        "cosine_score",
        "descriptor_id",
        "fused_score",
    )

    def __init__(self, descriptor_id: uuid.UUID) -> None:
        self.descriptor_id = descriptor_id
        self.bm25_score: float | None = None
        self.cosine_score: float | None = None
        self.fused_score: float = 0.0


def _rrf_fuse(
    bm25_rows: Sequence[Any],
    cosine_rows: Sequence[Any],
    *,
    limit: int,
    keep_best_meaning: bool = False,
) -> list[_FusedEntry]:
    """RRF fusion mirroring :func:`~meho_backplane.retrieval.retriever._rrf_fuse`.

    Same math (``1 / (RRF_K + rank)``, 1-based ranks); the only difference
    is the entry type carries a descriptor_id source for the hydration
    step. Replicated here rather than imported because the retriever's
    helper is keyed on document UUIDs and the entry class is private to
    that module.

    *keep_best_meaning* appends the entry with the best cosine score when
    the cut to *limit* left it out (:func:`hybrid_search`).
    """
    if limit <= 0:
        return []
    entries: dict[uuid.UUID, _FusedEntry] = {}
    for rank0, row in enumerate(bm25_rows):
        descriptor_id = _coerce_uuid(row.id)
        rank = rank0 + 1
        entry = entries.setdefault(descriptor_id, _FusedEntry(descriptor_id))
        entry.bm25_score = float(row.score) if row.score is not None else None
        entry.fused_score += 1.0 / (RRF_K + rank)
    for rank0, row in enumerate(cosine_rows):
        descriptor_id = _coerce_uuid(row.id)
        rank = rank0 + 1
        entry = entries.setdefault(descriptor_id, _FusedEntry(descriptor_id))
        entry.cosine_score = float(row.score) if row.score is not None else None
        entry.fused_score += 1.0 / (RRF_K + rank)
    ranked = sorted(entries.values(), key=lambda e: e.fused_score, reverse=True)
    kept = ranked[:limit]
    if keep_best_meaning and len(ranked) > limit:
        best = max(
            (e for e in ranked if e.cosine_score is not None),
            key=lambda e: e.cosine_score or 0.0,
            default=None,
        )
        if best is not None and best not in kept:
            kept.append(best)
    return kept


def _coerce_uuid(value: Any) -> uuid.UUID:
    """Round-trip ``uuid.UUID`` -- accepts str or UUID and returns UUID."""
    if isinstance(value, uuid.UUID):
        return value
    return uuid.UUID(str(value))


async def _hydrate_hits(
    session: AsyncSession,
    fused: list[_FusedEntry],
    *,
    tenant_id: uuid.UUID,
) -> list[OperationSearchHit]:
    """Bulk-fetch full descriptor rows + group_key for the fused top-N entries.

    Each hit shows the risk level and approval that apply to *tenant_id*,
    with the operator overrides (#4711) — the same values a call uses —
    the category and labels of the classification, and, while the
    ``SEARCH_HIT_CALL_HINTS`` switch is on, the call hints
    (``required_params``, ``target_required``, #4331).
    """
    from meho_backplane.operations.dispatcher import descriptor_requires_target
    from meho_backplane.operations.meta_tools import OperationSearchHit

    descriptor_ids = [e.descriptor_id for e in fused]
    stmt = (
        select(EndpointDescriptor, OperationGroup.group_key)
        .outerjoin(OperationGroup, EndpointDescriptor.group_id == OperationGroup.id)
        .where(EndpointDescriptor.id.in_(descriptor_ids))
    )
    rows = (await session.execute(stmt)).all()
    by_id: dict[uuid.UUID, tuple[EndpointDescriptor, str | None]] = {
        descriptor.id: (descriptor, group_key) for descriptor, group_key in rows
    }
    policies = await effective_policy_map(
        session,
        tenant_id=tenant_id,
        rows=[descriptor for descriptor, _ in by_id.values()],
    )
    # Off: the handler of each hit is not even imported (#4331).
    call_hints = search_hit_call_hints()
    hits: list[OperationSearchHit] = []
    for entry in fused:
        pair = by_id.get(entry.descriptor_id)
        if pair is None:
            # Defensive: row deleted between fusion and hydration. Skip
            # rather than fail; the caller's hit list shortens by one.
            continue
        descriptor, group_key = pair
        policy = policies[OpKey.of(descriptor)]
        hits.append(
            OperationSearchHit(
                op_id=descriptor.op_id,
                summary=descriptor.summary,
                description=agent_description(descriptor),
                group_key=group_key,
                safety_level=policy.safety_level,
                requires_approval=policy.requires_approval,
                category=policy.category,
                labels=dict(policy.labels),
                required_params=(
                    required_param_names(visible_parameter_schema(descriptor.parameter_schema))
                    if call_hints
                    else []
                ),
                target_required=call_hints and descriptor_requires_target(descriptor),
                fused_score=entry.fused_score,
                bm25_score=entry.bm25_score,
                cosine_score=entry.cosine_score,
            )
        )
    return hits
