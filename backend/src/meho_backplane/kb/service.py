# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tenant-scoped :class:`KbService` over the G0.4 ``documents`` substrate.

Initiative #331 (G4.1) T1 surface. Every later wave of G4.1 -- the
REST routes (T2), the MCP meta-tools (T3), the CLI verbs (T4) --
calls into this service rather than into the substrate directly so
the kb-shaped vocabulary (slug, snippet, ``KbEntry``) stays
canonical and the substrate's natural-key contract
(``(tenant_id, source, source_id)``) is enforced in one place.

Concurrency model
-----------------

:class:`KbService` is stateless and method-scoped: each public
method opens its own :class:`AsyncSession` via
:func:`~meho_backplane.db.engine.get_sessionmaker` and commits
synchronously before returning. Per-file commits during
:meth:`ingest_directory` are the load-bearing reason -- a failing
file in the middle of a 44-entry corpus must not roll back the
successful files preceding it. The dominant ingest cost is the
embedding compute, not the SQL round-trip, so the per-file commit
overhead is invisible in real corpus sizes.

Write policies
--------------

Two write paths with two different rules:

* **Directory ingest** (:meth:`ingest_directory`) reads every file
  first, in sorted relative-path order, and finds every slug claimed
  by more than one file *before* it writes anything. Those files are
  reported as conflicts and not written, so an existing entry with a
  conflicting slug stays unchanged. Filesystem listing order can no
  longer decide which file wins.
* **Direct write** (:meth:`create_entry`) names one slug and the
  revision the writer read (``expected_revision``). A write without it
  only creates: when the slug exists, the write is refused. A write
  that names an older revision is refused too. Both raise
  :class:`~meho_backplane.kb.stale_revision.KbStaleRevisionError` with
  the current revision and what changed. So two writers never
  overwrite each other without seeing it. The route records
  ``audit_created`` so a create is visible in the audit log.

Both paths stamp a provenance block (source kind, relative path,
write time) through :mod:`meho_backplane.kb.provenance`. No absolute
host path is stored.

Both paths write through :func:`meho_backplane.kb.revisions.write_entry`:
the ``documents`` row stays the latest head, and each changed body is
also kept as an immutable ``kb_revision`` row in the same transaction.
:meth:`KbService.get_revision` reads one exact revision;
:meth:`KbService.delete_entry` removes the head and its revisions
together.

Tenant scoping
--------------

Every public method takes ``tenant_id`` as the first parameter --
no contextvar resolution. The route / CLI layers are responsible
for binding the value from the operator's JWT (the same shape
G0.4-T5's ``/api/v1/retrieve`` uses); the service is trivially
testable in isolation and the tenant boundary is auditable at the
call site rather than buried in a per-call lookup.

RBAC
----

This service does **not** enforce roles. ``delete_entry`` requires
the caller to have already validated tenant_admin role; the API
route (T2) and the CLI verb (T4) own the
:func:`~meho_backplane.auth.rbac.require_role` gate. Splitting RBAC
out of the service keeps the service callable from contexts where
the role discipline is different (a future ``meho admin reindex``
job that runs unattended at tenant-admin equivalence, for instance).

Search adaptation
-----------------

:meth:`search_entries` wraps
:func:`~meho_backplane.retrieval.retriever.retrieve` with
``source=KB_SOURCE`` pinned, which ranks the passage rows of each
entry's current revision (#3761). The ranked passages are grouped by
entry: one :class:`KbEntrySearchHit` per entry, best entry first, with
up to :data:`_MAX_PASSAGES_PER_HIT` matching passages and their exact
locators. A long entry therefore returns the part that matched, not
the whole body. An entry indexed before passages existed still comes
back as one whole-body hit with no passages.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Document
from meho_backplane.kb.attribution import merge_attribution
from meho_backplane.kb.directory_ingest import KbIngestRootError
from meho_backplane.kb.directory_ingest import ingest_directory as _ingest_directory
from meho_backplane.kb.passages import revision_uri
from meho_backplane.kb.provenance import read_provenance, stamp_provenance
from meho_backplane.kb.revisions import (
    ExpectedRevision,
    current_revision_id,
    delete_entry_rows,
    get_revision,
    write_entry,
)
from meho_backplane.kb.schemas import (
    CURATION_METADATA_KEYS,
    KB_PASSAGE_SOURCE,
    KB_SOURCE,
    META_CREATED_BY_SUB,
    META_KB_PASSAGE,
    META_SHARED,
    KbEntry,
    KbEntryNotOwnedError,
    KbEntryRevision,
    KbEntrySearchHit,
    KbIngestionResult,
    KbPassageEvidence,
    KbPassageLocator,
    KbReservedMetadataError,
    validate_slug,
)
from meho_backplane.kb.shared import (
    check_may_share,
    refuse_shared_slug,
    shared_owner_tenants,
    visible_to,
)
from meho_backplane.lesson_header import add_candidate_expiry, normalise_lesson_header
from meho_backplane.retrieval.retriever import (
    CANDIDATE_LIMIT,
    RetrievalHit,
    every_word_match_exists,
    retrieve,
)
from meho_backplane.retrieval.time_window import TimeWindow
from meho_backplane.settings import get_settings

__all__ = [
    "KbIngestRootError",
    "KbListOrder",
    "KbSearchScope",
    "KbService",
    "add_shared_hits",
    "kb_any_word",
]

#: Row order of :meth:`KbService.list_entries`. ``"slug"`` (the default)
#: sorts A to Z by slug; ``"newest"`` puts the most recently updated
#: entry first, like the memory list (#5679).
KbListOrder = Literal["slug", "newest"]

#: Where :meth:`KbService.search_entries` looks (#5726). ``"all"`` (the
#: default): the caller's tenant and the shared scope of the instance.
#: ``"tenant"``: only the entries the caller's tenant owns. ``"shared"``:
#: only the entries in the shared scope, the caller's own shared entries
#: included.
KbSearchScope = Literal["all", "tenant", "shared"]


#: First-N characters of a body returned in :class:`KbEntrySearchHit.snippet`
#: and in the preview field of :meth:`KbService.list_entries`. 200 is wide
#: enough for the consumer's typical kb entry first sentence + start of
#: second; narrow enough to keep the search response size bounded when an
#: agent paginates through many hits.
_SNIPPET_CHARS: int = 200

#: Default per-call paging cap for :meth:`KbService.list_entries`. Mirrors
#: the v0.1-spec L391 cap on retrieval hits; over the consumer's 44-entry
#: corpus the default returns every row in one shot, but the cap stays
#: in place so a corpus that grows past ~1k rows doesn't accidentally
#: stream the whole table back to a casual ``meho kb list``.
DEFAULT_LIST_LIMIT: int = 100

#: Most passages one search hit carries. The rest of the entry stays
#: readable through a locator's ``uri``.
_MAX_PASSAGES_PER_HIT: int = 3


class KbService:
    """Tenant-scoped CRUD + ingest + search over kb entries.

    Stateless and async; instantiate once per request (or once per
    long-running CLI session) and call freely. Each public method
    opens its own DB session, commits, and closes -- no shared
    transaction state across calls.

    The class deliberately ships with no constructor parameters: the
    session-per-method shape rules out a caller-owned session, and
    every dependency (the engine, the embedding service) is bound
    via module-level singletons that the existing G0.4 substrate
    set up. v0.2.next can add a constructor knob if a real use case
    needs request-level transaction batching across multiple service
    calls.
    """

    async def ingest_directory(
        self,
        directory: Path,
        tenant_id: uuid.UUID,
        *,
        dry_run: bool = False,
    ) -> KbIngestionResult:
        """Ingest every ``.md`` file under *directory* (see :mod:`.directory_ingest`).

        Sorted pre-walk; slugs claimed by two or more files are reported
        as conflicts and not written; per-file errors are counted and
        the run continues. Raises :class:`KbIngestRootError` when
        *directory* resolves outside ``<KB_INGEST_ROOT>/<tenant_id>`` (#101).
        """
        return await _ingest_directory(directory, tenant_id, dry_run=dry_run)

    async def list_entries(
        self,
        tenant_id: uuid.UUID,
        *,
        filter_pattern: str | None = None,
        limit: int = DEFAULT_LIST_LIMIT,
        offset: int = 0,
        order: KbListOrder = "slug",
    ) -> list[KbEntry]:
        """Return up to *limit* kb entries for *tenant_id*, slug-sorted by default.

        Pure list, no retrieval -- this is the ``meho kb list`` (T4)
        and ``GET /api/v1/kb`` (T2) backend. Sorted by slug so a
        casual ``meho kb list`` output is predictable across runs;
        ``order="newest"`` sorts by ``updated_at``, newest first, with
        the slug as tie-breaker so pages stay stable.

        ``filter_pattern`` is a SQL ``LIKE`` pattern matched against
        the slug; pass ``"vcenter-%"`` to narrow to vcenter entries.
        The pattern is forwarded to SQLAlchemy unescaped -- callers
        that need literal ``%`` / ``_`` characters must escape them
        themselves. The caller is the trust boundary (route layer
        validates pattern shape); the service forwards.

        Parameters
        ----------
        tenant_id
            The owning tenant.
        filter_pattern
            Optional SQL ``LIKE`` pattern. ``None`` (default) returns
            every kb entry up to *limit*.
        limit
            Maximum rows returned. Default :data:`DEFAULT_LIST_LIMIT`
            (100); negative values raise :class:`ValueError` so a
            misconfigured caller surfaces at the boundary rather
            than silently truncating.
        offset
            Pagination offset. ``0`` (default) returns from the top.
            Negative offset raises :class:`ValueError`.
        order
            ``"slug"`` (default) or ``"newest"``; see :data:`KbListOrder`.
        """
        if limit < 0:
            raise ValueError(f"limit must be >= 0; got {limit}")
        if offset < 0:
            raise ValueError(f"offset must be >= 0; got {offset}")
        if limit == 0:
            return []

        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            stmt = (
                select(Document, current_revision_id())
                .where(
                    visible_to(tenant_id),
                    Document.source == KB_SOURCE,
                )
                .order_by(
                    *(
                        (Document.updated_at.desc(), Document.source_id)
                        if order == "newest"
                        else (Document.source_id,)
                    )
                )
                .limit(limit)
                .offset(offset)
            )
            if filter_pattern is not None:
                stmt = stmt.where(Document.source_id.like(filter_pattern))

            result = await session.execute(stmt)
            rows = result.all()

        return [_doc_to_entry(doc, revision_id) for doc, revision_id in rows]

    async def get_entry(self, tenant_id: uuid.UUID, slug: str) -> KbEntry | None:
        """Return the full :class:`KbEntry` for *(tenant_id, slug)*; ``None`` if absent.

        Backs ``meho kb show`` (T4) and ``GET /api/v1/kb/{slug}`` (T2).
        An entry of the shared scope (see :mod:`meho_backplane.kb.shared`)
        is returned too, with the owner tenant's id.

        Slug is NOT re-validated here -- a caller passing an
        out-of-shape slug just gets ``None`` (no row will match the
        natural key) rather than a 422. The route / CLI layer does the
        validation before invoking the service; this method is the
        terminal read.
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            rows = (
                await session.execute(
                    select(Document, current_revision_id()).where(
                        visible_to(tenant_id),
                        Document.source == KB_SOURCE,
                        Document.source_id == slug,
                    )
                )
            ).all()
        if not rows:
            return None
        # The tenant's own entry wins over a shared one with the same slug.
        doc, revision_id = next((r for r in rows if r[0].tenant_id == tenant_id), rows[0])
        return _doc_to_entry(doc, revision_id)

    async def get_revision(
        self,
        tenant_id: uuid.UUID,
        entry_id: uuid.UUID,
        revision_id: uuid.UUID,
    ) -> KbEntryRevision | None:
        """Return one retained revision of an entry; ``None`` when not visible.

        Backs ``meho://kb/id/{entry}/revision/{revision}``. The revision
        must belong to *entry_id* and both must belong to *tenant_id*.
        A foreign, deleted, mismatched or unknown id gives ``None`` --
        the caller cannot tell these cases apart. Role checks stay with
        the caller, as for every other method here.
        """
        return await get_revision(tenant_id, entry_id, revision_id)

    async def create_entry(
        self,
        tenant_id: uuid.UUID,
        slug: str,
        body: str,
        metadata: dict[str, object] | None = None,
        *,
        actor_sub: str | None = None,
        own_entries_only: bool = False,
        may_set_curation_keys: bool | None = None,
        may_confirm: bool = True,
        expected_revision: uuid.UUID | None = None,
    ) -> tuple[KbEntry, bool]:
        """Create one kb entry, or update it from the revision the writer read.

        Validates *slug* before touching the substrate. A write that
        changes neither body nor metadata pays zero embedding cost,
        just an ``updated_at`` bump; a change to the metadata alone adds
        a revision but keeps the passages.

        *expected_revision* is the ``revision_id`` a read of the entry
        returned. ``None`` means the writer read no entry, so the write
        only creates. When the slug exists and it does not name the
        current revision, nothing is written and
        :class:`~meho_backplane.kb.stale_revision.KbStaleRevisionError`
        is raised, with the current revision and what changed since.

        Used by ``POST /api/v1/kb`` and the MCP ``add_to_knowledge``
        tool. The route layer enforces RBAC.

        An update replaces body and metadata; the route maps
        ``created=False`` to HTTP 200 and records ``audit_created`` so
        the update is auditable. Directory ingest follows a different
        rule (see :meth:`ingest_directory`). Every write stamps a
        provenance block with ``source_kind="direct"`` and no relative
        path, replacing any ``provenance`` key the caller sent.

        Cross-principal writes are wiki-like for a ``tenant_admin``. With
        *own_entries_only* (the MCP tool for an ``operator``), an existing
        row whose ``created_by_sub`` is missing or differs from
        *actor_sub* raises
        :class:`~meho_backplane.kb.schemas.KbEntryNotOwnedError`. Without
        *may_set_curation_keys* (default ``not own_entries_only``; the MCP
        tool passes ``False`` for a reviewer), caller *metadata* with a key
        from :data:`~meho_backplane.kb.schemas.CURATION_METADATA_KEYS`
        raises :class:`~meho_backplane.kb.schemas.KbReservedMetadataError`,
        and an update drops those keys from the stored entry. Without
        *may_confirm*, a stored ``confirmed`` becomes ``candidate``. So a
        change by such a writer waits for a new review.

        *metadata* is checked as a lesson header
        (:mod:`meho_backplane.lesson_header`; a wrong value raises
        ``LessonHeaderError``). A ``candidate`` with no ``expires_at``
        gets six months after ``learned_at``. A slug that is a shared
        entry of another tenant raises ``KbSharedSlugError``. Attribution comes from
        :func:`~meho_backplane.kb.attribution.merge_attribution`:
        ``created_by_sub`` set once and preserved across overwrites,
        ``last_updated_by_sub`` rewritten each write, both in
        ``doc_metadata`` and un-forgeable from caller ``metadata``.

        The ownership check and the attribution merge run inside
        :func:`~meho_backplane.kb.revisions.write_entry` on every try,
        against the entry as that try read it, and the publish step
        checks that state under the row lock. So of two principals that
        both see a slug as unused, the second is refused on its rerun.

        Returns ``(entry, created)``; ``created`` is ``True`` only when no
        row existed for ``(tenant_id, slug)`` when the successful write
        read it (HTTP ``201`` vs ``200``). *actor_sub* is the writer's OIDC
        ``sub``; ``None`` leaves the row unattributed. *metadata* ``None``
        keeps the existing caller-metadata, ``{}`` clears it.
        """
        validate_slug(slug)
        if may_set_curation_keys is None:
            may_set_curation_keys = not own_entries_only
        metadata = await _checked_direct_metadata(
            tenant_id,
            slug,
            metadata,
            may_set_curation_keys=may_set_curation_keys,
        )

        doc, revision_id, created = await write_entry(
            tenant_id=tenant_id,
            slug=slug,
            body=body,
            expected=ExpectedRevision(expected_revision),
            metadata_for=lambda existing: _direct_write_metadata(
                existing,
                slug=slug,
                caller_metadata=metadata,
                actor_sub=actor_sub,
                own_entries_only=own_entries_only,
                may_set_curation_keys=may_set_curation_keys,
                may_confirm=may_confirm,
            ),
        )
        return _doc_to_entry(doc, revision_id), created

    async def delete_entry(self, tenant_id: uuid.UUID, slug: str) -> bool:
        """Delete the kb entry matching *(tenant_id, slug)*. Return whether it existed.

        Backs ``DELETE /api/v1/kb/{slug}`` (T2) and a future
        ``remove_from_knowledge`` MCP tool. RBAC (``tenant_admin``)
        enforced by the route layer -- this method assumes the
        caller is already authorised.

        The entry's retained revisions are deleted in the same
        transaction as the head row, so the body stops being searchable
        and every ``meho://kb/id/...`` read of it stops working at the
        same moment. If the delete fails, nothing is removed and the
        error propagates; the caller can retry.

        Returns
        -------
        bool
            ``True`` when a row was deleted; ``False`` when no row
            matched the natural key. The route layer translates
            ``False`` to 404.
        """
        return await delete_entry_rows(tenant_id, slug)

    async def search_entries(
        self,
        tenant_id: uuid.UUID,
        query: str,
        *,
        filters: dict[str, Any] | None = None,
        limit: int = 10,
        time_window: TimeWindow | None = None,
        scope: KbSearchScope = "all",
    ) -> list[KbEntrySearchHit]:
        """Hybrid BM25 + cosine retrieval scoped to *tenant_id*'s kb corpus.

        Wraps :func:`~meho_backplane.retrieval.retriever.retrieve`
        with ``source=KB_SOURCE`` pinned. The ranked passage rows are
        grouped into one :class:`KbEntrySearchHit` per entry (see
        :func:`_group_by_entry`): slug, snippet, metadata, the best
        passage's scores, and the matching passages with their exact
        revision locators.

        Parameters
        ----------
        tenant_id
            Querying tenant. The substrate's tenant scoping plus
            this method's pinned ``source`` means cross-tenant
            retrieval is structurally impossible.
        query
            Free-form query string. Substrate consumes via
            ``plainto_tsquery`` for BM25 and the embedding service
            for cosine.
        filters
            Optional :class:`dict`. The ``"kind"`` key narrows within
            the kb namespace (e.g. ``kind="kb-entry"`` to exclude
            future ``kb-index`` rows); every other key is forwarded
            to the substrate as a ``metadata_filters`` containment
            predicate against ``documents.metadata`` (G4.4-T1 /
            #1177). Pass e.g. ``{"kind": "kb-entry", "source_kind":
            "evoila-distilled"}`` to scope hits to the curated
            slice. A value may also be a list, such as ``{"tags":
            ["vm", "snapshot"]}``: then the entry must hold every listed
            item (``@>`` containment).
        limit
            Maximum entries to return. Default 10; capped at 50 by the
            API surface. Up to
            :data:`~meho_backplane.retrieval.retriever.CANDIDATE_LIMIT`
            passages are ranked to fill them.
        time_window
            Optional limits on ``confirmed_at`` and on the time of the
            last write, checked in the candidate SQL (#5726).
        scope
            Where to look; see :data:`KbSearchScope`. Each hit carries
            the ``tenant_id`` that owns it and whether it is ``shared``.
        """
        if limit < 0:
            raise ValueError(f"limit must be >= 0; got {limit}")
        if limit == 0:
            return []
        kind_filter: str | None = None
        metadata_filters: dict[str, Any] | None = None
        if filters is not None:
            kind = filters.get("kind")
            if isinstance(kind, str):
                kind_filter = kind
            # Everything other than ``kind`` flows to the substrate's
            # ``metadata_filters`` (G4.4-T1 / #1177). An empty residual
            # dict normalises to ``None`` so the substrate skips the
            # predicate.
            residual = {k: v for k, v in filters.items() if k != "kind"}
            metadata_filters = residual or None

        own_filters = _own_scope_filters(tenant_id, metadata_filters, scope)
        any_word = await kb_any_word(
            tenant_id,
            query,
            kind=kind_filter,
            own_filters=own_filters,
            shared_filters=metadata_filters if scope != "tenant" else None,
            include_shared=scope != "tenant",
            time_window=time_window,
        )
        ranked: list[RetrievalHit] = []
        if own_filters is not None:
            ranked = await retrieve(
                tenant_id=tenant_id,
                query=query,
                source=KB_SOURCE,
                kind=kind_filter,
                limit=CANDIDATE_LIMIT,
                metadata_filters=own_filters or None,
                time_window=time_window,
                any_word=any_word,
            )
        if scope != "tenant":
            ranked = await add_shared_hits(
                ranked,
                tenant_id=tenant_id,
                query=query,
                kind=kind_filter,
                limit=CANDIDATE_LIMIT,
                metadata_filters=metadata_filters,
                time_window=time_window,
                any_word=any_word,
            )
        return _group_by_entry(ranked, limit, shared_owner_tenants())


def _own_scope_filters(
    tenant_id: uuid.UUID,
    metadata_filters: dict[str, Any] | None,
    scope: KbSearchScope,
) -> dict[str, Any] | None:
    """Return the metadata filters of the search in the caller's own tenant.

    ``None`` means: do not search the own tenant. That is the case for
    ``scope="shared"`` when the tenant is not a listed owner (it has no
    shared entries), or when the caller also asked for ``shared`` other
    than true (nothing can match).
    """
    filters = dict(metadata_filters or {})
    if scope != "shared":
        return filters
    if tenant_id not in shared_owner_tenants() or filters.get(META_SHARED, True) is not True:
        return None
    filters[META_SHARED] = True
    return filters


def _shared_targets(
    tenant_id: uuid.UUID, metadata_filters: dict[str, Any] | None
) -> tuple[frozenset[uuid.UUID], dict[str, Any]] | None:
    """Return the shared owner tenants to search and their filters, or ``None``.

    ``None`` when there is no other owner, or when a ``shared`` filter of the
    caller other than ``true`` excludes every shared entry.
    """
    owners = shared_owner_tenants() - {tenant_id}
    filters = dict(metadata_filters or {})
    if not owners or filters.get(META_SHARED, True) is not True:
        return None
    filters[META_SHARED] = True
    return owners, filters


async def kb_any_word(
    tenant_id: uuid.UUID,
    query: str,
    *,
    kind: str | None,
    own_filters: dict[str, Any] | None,
    shared_filters: dict[str, Any] | None,
    include_shared: bool,
    time_window: TimeWindow | None = None,
    principal_sub: str | None = None,
) -> bool | None:
    """Decide once, for one whole knowledge search, whether to use any word (#6784).

    The rule: if a passage in ANY searched tenant holds every word of the
    question, no tenant uses the any-word search. If none does, all of them
    may. The searched tenants are exactly the ones the search will query,
    with the same filters: the own tenant when *own_filters* is not ``None``
    and, when *include_shared*, the shared owners of
    :func:`_shared_targets`. An every-word hit that the search later drops
    (the caller has an entry with the same slug, or the limit) still counts:
    the question then keeps the every-word search, as it does today.

    Returns ``None`` when the ``KB_SEARCH_PLAIN_SENTENCES`` switch is off (no
    extra query, the callers pass nothing new to ``retrieve``), else the
    answer to pass as ``any_word`` to every ``retrieve`` of the search.
    """
    if not get_settings().kb_search_plain_sentences:
        return None
    targets: list[tuple[uuid.UUID, dict[str, Any] | None]] = []
    if own_filters is not None:
        targets.append((tenant_id, own_filters or None))
    if include_shared:
        shared = _shared_targets(tenant_id, shared_filters)
        if shared is not None:
            targets.extend((owner, shared[1]) for owner in sorted(shared[0]))
    for target_tenant, filters in targets:
        if await every_word_match_exists(
            target_tenant,
            query,
            kind=kind,
            metadata_filters=filters,
            time_window=time_window,
            principal_sub=principal_sub,
        ):
            return False
    return True


async def add_shared_hits(
    own: list[RetrievalHit],
    *,
    tenant_id: uuid.UUID,
    query: str,
    kind: str | None,
    limit: int,
    metadata_filters: dict[str, Any] | None,
    time_window: TimeWindow | None = None,
    any_word: bool | None = None,
) -> list[RetrievalHit]:
    """Add the kb hits of the shared scope to *own*, best first, at most *limit*.

    Each owner tenant is searched on its own, narrowed to its ``shared``
    entries. A shared hit whose slug the tenant has itself is dropped, so
    the tenant's own entry wins. A ``shared`` filter of the caller other
    than ``true`` excludes every shared entry, so then *own* is returned
    unchanged. Used by :meth:`KbService.search_entries` and by
    ``POST /api/v1/retrieve`` with ``source="kb"`` (``meho kb search``).
    *any_word* is the answer of :func:`kb_any_word`, made for the whole
    search (own tenant and shared owners), and goes to every ``retrieve``.
    """
    targets = _shared_targets(tenant_id, metadata_filters)
    if targets is None:
        return own
    owners, filters = targets
    own_slugs = {_hit_slug(hit) for hit in own}
    merged = list(own)
    for owner in sorted(owners):
        shared_hits = await retrieve(
            tenant_id=owner,
            query=query,
            source=KB_SOURCE,
            kind=kind,
            limit=limit,
            metadata_filters=filters,
            time_window=time_window,
            any_word=any_word,
        )
        merged.extend(hit for hit in shared_hits if _hit_slug(hit) not in own_slugs)
    merged.sort(key=lambda hit: hit.fused_score, reverse=True)
    return merged[:limit]


async def _checked_direct_metadata(
    tenant_id: uuid.UUID,
    slug: str,
    metadata: dict[str, object] | None,
    *,
    may_set_curation_keys: bool,
) -> dict[str, object] | None:
    """Check the caller metadata of a direct create and return it with dates as text.

    Raises for a curation key the caller may not set, a wrong lesson
    header value, a ``shared`` the tenant may not set, and a slug that is
    a shared entry of another tenant.
    """
    if not may_set_curation_keys:
        _refuse_reserved_metadata(metadata)
    if metadata is not None:
        metadata = normalise_lesson_header(metadata, allowed_reserved=frozenset({"provenance"}))
    check_may_share(tenant_id, metadata)
    await refuse_shared_slug(tenant_id, slug)
    return metadata


def _refuse_reserved_metadata(metadata: dict[str, object] | None) -> None:
    """Raise :class:`KbReservedMetadataError` when *metadata* carries a curation key."""
    if metadata is None:
        return
    reserved = CURATION_METADATA_KEYS.intersection(metadata)
    if reserved:
        raise KbReservedMetadataError(frozenset(reserved))


def _drop_review_marks(
    metadata: dict[str, object], *, may_set_curation_keys: bool, may_confirm: bool
) -> dict[str, object]:
    """Return *metadata* without the review marks the writer may not set.

    Without *may_set_curation_keys* the :data:`CURATION_METADATA_KEYS`
    (``shared``, ``source_kind``) are removed. Without *may_confirm* a
    ``confirmed`` status becomes ``candidate``. So the written text
    waits for a new review.
    """
    result = dict(metadata)
    if not may_set_curation_keys:
        for key in CURATION_METADATA_KEYS:
            result.pop(key, None)
    if not may_confirm and result.get("status") == "confirmed":
        result["status"] = "candidate"
    return result


def _direct_write_metadata(
    existing: dict[str, object] | None,
    *,
    slug: str,
    caller_metadata: dict[str, object] | None,
    actor_sub: str | None,
    own_entries_only: bool,
    may_set_curation_keys: bool = True,
    may_confirm: bool = True,
) -> dict[str, object]:
    """Build the metadata a direct create stores, from the entry's current metadata.

    *existing* is the head's stored metadata as the current write try
    read it, or ``None`` when the entry does not exist yet.
    :func:`~meho_backplane.kb.revisions.write_entry` calls this on
    every try, so a rerun after an overlapping write decides again
    against the entry that write left. Raises
    :class:`KbEntryNotOwnedError` when *own_entries_only* is set and
    *actor_sub* did not create the existing entry. The review marks the
    writer may not set are dropped (:func:`_drop_review_marks`), also
    when they come from *existing*.
    """
    created = existing is None
    if own_entries_only and existing is not None:
        _refuse_if_not_own(slug, existing, actor_sub)

    merged = merge_attribution(
        caller_metadata=caller_metadata,
        existing_metadata=existing,
        actor_sub=actor_sub,
        created=created,
    )
    if merged is None:
        # No caller metadata and no actor: keep the existing keys, but
        # still record this write's provenance.
        merged = dict(existing) if existing is not None else {}
    merged = _drop_review_marks(
        merged, may_set_curation_keys=may_set_curation_keys, may_confirm=may_confirm
    )
    now = datetime.now(UTC)
    return stamp_provenance(
        add_candidate_expiry(merged, existing=existing, now=now),
        source_kind="direct",
        relative_path=None,
        ingested_at=now,
    )


def _refuse_if_not_own(slug: str, existing: dict[str, object], actor_sub: str | None) -> None:
    """Raise :class:`KbEntryNotOwnedError` unless *actor_sub* created the entry.

    *existing* is the stored metadata of the entry *slug*. A row with no
    ``created_by_sub`` (a curated or legacy row) belongs to nobody, so a
    caller limited to own entries may not change it.
    """
    creator = existing.get(META_CREATED_BY_SUB)
    if not isinstance(creator, str) or creator != actor_sub:
        raise KbEntryNotOwnedError(slug, creator if isinstance(creator, str) else None)


def _group_by_entry(
    ranked: list[RetrievalHit], limit: int, shared_owners: frozenset[uuid.UUID]
) -> list[KbEntrySearchHit]:
    """Fold ranked passage rows into one hit per entry, best entry first.

    A hit takes its scores from its best passage and keeps up to
    :data:`_MAX_PASSAGES_PER_HIT` passages in rank order. A legacy
    whole-body head row becomes a hit with no passages.
    """
    groups: dict[str, tuple[RetrievalHit, list[KbPassageEvidence]]] = {}
    for hit in ranked:
        locator = _locator(hit)
        slug = _hit_slug(hit)
        if slug not in groups:
            if len(groups) == limit:
                continue
            groups[slug] = (hit, [])
        evidence = groups[slug][1]
        if locator is not None and len(evidence) < _MAX_PASSAGES_PER_HIT:
            evidence.append(
                KbPassageEvidence(
                    text=hit.body,
                    locator=locator,
                    fused_score=hit.fused_score,
                    bm25_rank=hit.bm25_rank,
                    cosine_rank=hit.cosine_rank,
                )
            )
    return [
        _entry_hit(slug, best, evidence, shared_owners) for slug, (best, evidence) in groups.items()
    ]


def _hit_slug(hit: RetrievalHit) -> str:
    """Return the slug of the entry a ranked row belongs to."""
    if _locator(hit) is None:
        return hit.source_id
    return str(hit.doc_metadata[META_KB_PASSAGE]["slug"])


def _locator(hit: RetrievalHit) -> KbPassageLocator | None:
    """Return the passage locator of *hit*, or ``None`` for a legacy head row."""
    if hit.source != KB_PASSAGE_SOURCE:
        return None
    raw = hit.doc_metadata[META_KB_PASSAGE]
    if not isinstance(raw, dict):
        return None
    entry_id = uuid.UUID(str(raw["entry_id"]))
    revision_id = uuid.UUID(str(raw["revision_id"]))
    return KbPassageLocator(
        entry_id=entry_id,
        revision_id=revision_id,
        passage_id=hit.source_id,
        ordinal=int(raw["ordinal"]),
        passage_count=int(raw["passage_count"]),
        heading_path=[str(title) for title in raw["heading_path"]],
        start=int(raw["start"]),
        end=int(raw["end"]),
        chunker_version=str(raw["chunker_version"]),
        embedding_model=str(raw["embedding_model"]),
        uri=revision_uri(entry_id, revision_id),
    )


def _entry_hit(
    slug: str,
    best: RetrievalHit,
    evidence: list[KbPassageEvidence],
    shared_owners: frozenset[uuid.UUID],
) -> KbEntrySearchHit:
    """Build the hit for one entry from its best row and its passages.

    The entry is ``shared`` when its metadata says ``shared: true`` and
    its owner tenant is listed in ``KB_SHARED_TENANT_IDS``.
    """
    metadata = {k: v for k, v in best.doc_metadata.items() if k != META_KB_PASSAGE}
    complete = bool(evidence) and len(evidence) == evidence[0].locator.passage_count
    return KbEntrySearchHit(
        slug=slug,
        tenant_id=best.tenant_id,
        shared=metadata.get(META_SHARED) is True and best.tenant_id in shared_owners,
        snippet=_make_snippet(evidence[0].text if evidence else best.body),
        metadata=metadata,
        fused_score=best.fused_score,
        bm25_score=best.bm25_score,
        cosine_score=best.cosine_score,
        bm25_rank=best.bm25_rank,
        cosine_rank=best.cosine_rank,
        passages=evidence,
        coverage="complete" if complete else "partial",
    )


def _doc_to_entry(doc: Document, revision_id: uuid.UUID | None) -> KbEntry:
    """Adapt a :class:`Document` ORM row and its current revision id to a :class:`KbEntry`.

    The kb-shaped vocabulary renames ``source_id`` to ``slug`` and
    drops the ``source`` / ``kind`` / ``body_hash`` / ``tokens`` /
    ``embedding`` columns the substrate carries (callers don't need
    them; the API + MCP surfaces deliberately don't expose them).
    """
    return KbEntry(
        id=doc.id,
        tenant_id=doc.tenant_id,
        slug=doc.source_id,
        body=doc.body,
        metadata=doc.doc_metadata,
        provenance=read_provenance(doc.doc_metadata),
        created_at=doc.created_at,
        updated_at=doc.updated_at,
        revision_id=revision_id,
    )


def _make_snippet(body: str) -> str:
    """Return the first :data:`_SNIPPET_CHARS` of *body* with an ellipsis if truncated.

    Uses character-count truncation rather than word-boundary cleavage
    because the consumer's kb is technical content (commands, code
    fences) where mid-token cuts are acceptable and the alternative
    (sentence-tokenising every search hit) is expensive enough to
    show up under load. The ellipsis (``…``, U+2026) gives the
    operator a visual cue that the hit has more content available
    via :meth:`KbService.get_entry`.
    """
    if len(body) <= _SNIPPET_CHARS:
        return body
    return body[:_SNIPPET_CHARS] + "…"
