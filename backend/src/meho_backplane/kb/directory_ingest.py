# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Directory ingest for the kb: sorted pre-walk, slug conflicts, provenance.

:meth:`KbService.ingest_directory <meho_backplane.kb.service.KbService.ingest_directory>`
delegates here. The rule this module owns: read every file first, in
sorted relative-path order, and find every slug claimed by two or more
files before any write. Those files are reported as conflicts and not
written, so filesystem listing order never decides which file wins and
an existing entry with a conflicting slug stays unchanged. Direct
create (:meth:`KbService.create_entry`) is a different path: it names
the revision the writer read and refuses a stale write.

Each written entry gets a ``directory`` provenance block (relative
path, one ``ingested_at`` per run) via :mod:`meho_backplane.kb.provenance`.
No absolute host path is stored or returned.
"""

from __future__ import annotations

import os
import uuid
from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import structlog
from sqlalchemy import select

from meho_backplane.audit_cutover import note_preview
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Document
from meho_backplane.kb.file_walker import KbFileRecord, walk_kb_directory
from meho_backplane.kb.provenance import stamp_provenance
from meho_backplane.kb.revisions import write_entry
from meho_backplane.kb.schemas import (
    KB_SOURCE,
    KbIngestConflict,
    KbIngestionResult,
)
from meho_backplane.kb.shared import check_may_share, refuse_shared_slug
from meho_backplane.lesson_header import add_candidate_expiry
from meho_backplane.retrieval.indexer import compute_body_hash
from meho_backplane.settings import get_settings

__all__ = ["KbIngestRootError", "ingest_directory", "tenant_ingest_root"]


class KbIngestRootError(ValueError):
    """The requested ingest directory resolves outside the tenant's ingest root.

    Raised by :meth:`KbService.ingest_directory` before any file is
    read when the supplied directory -- after :func:`os.path.realpath`
    follows every symlink and normalises ``..`` segments -- does not
    land within the caller's tenant folder ``<KB_INGEST_ROOT>/<tenant_id>``
    (:func:`tenant_ingest_root`). This is the path-traversal /
    local-file-inclusion guard for the privileged bulk-ingest surface
    (#101 rows L8 + L14): a ``tenant_admin`` cannot point the ingest at
    an arbitrary ``.md`` file elsewhere on the backplane host, nor at
    another tenant's folder under the shared root.

    Subclass of :class:`ValueError` -- same parent as
    :class:`~meho_backplane.kb.schemas.InvalidKbSlugError` -- so a
    caller treating it as an input-shape problem can use one ``except``
    clause. The route layer maps it to a structured 400.
    """


def tenant_ingest_root(tenant_id: uuid.UUID) -> Path:
    """Return the ingest folder of *tenant_id*: ``<KB_INGEST_ROOT>/<tenant_id>``.

    Each tenant ingests only from its own folder, so one tenant's admin
    cannot read the content another tenant placed under the shared root.
    """
    return Path(get_settings().kb_ingest_root) / str(tenant_id)


def _resolve_within_ingest_root(directory: Path, tenant_id: uuid.UUID) -> Path:
    """Resolve *directory* and confirm it lands within the tenant's ingest root.

    Both the configured root and the requested directory are resolved
    -- :func:`os.path.realpath` follows symlinks and collapses ``..`` --
    so a traversal payload (``<root>/../../etc``) and an escaping
    symlink (a link inside the root pointing at ``/etc``) both resolve
    outside the root and are rejected. Both resolved paths end with a
    separator before the prefix check, so a sibling folder such as
    ``<root>-old`` does not count as inside ``<root>``. The requested
    directory may itself be a link when its real location is inside
    the root. Returns the resolved directory (the walker re-resolves
    idempotently); raises :class:`KbIngestRootError` when it escapes
    the root (#101 L8 + L14). The root is the tenant's own folder
    (:func:`tenant_ingest_root`), so a sibling tenant's folder is
    outside it too. Only the shared root is resolved: the tenant
    folder itself must not be a link, or ``<root>/<tenant-A>`` linked
    to ``<root>/<tenant-B>`` would let tenant A read tenant B's files.
    """
    tenant_root = tenant_ingest_root(tenant_id)
    root_path = os.path.join(os.path.realpath(tenant_root.parent), tenant_root.name)
    if os.path.islink(root_path):
        raise KbIngestRootError(
            f"kb_ingest_path_outside_root: this tenant's ingest root "
            f"{root_path} is a link, so nothing under it can be ingested"
        )
    root_dir = os.path.join(root_path, "")
    real_dir = os.path.join(os.path.realpath(directory), "")
    if not real_dir.startswith(root_dir):
        raise KbIngestRootError(
            f"kb_ingest_path_outside_root: {directory} resolves to "
            f"{real_dir}, which is outside this tenant's ingest root "
            f"{root_dir}"
        )
    return Path(real_dir)


_IngestAction = Literal["inserted", "updated", "skipped"]


async def ingest_directory(
    directory: Path,
    tenant_id: uuid.UUID,
    *,
    dry_run: bool = False,
) -> KbIngestionResult:
    """Walk *directory*, ingest every ``.md`` file under it.

    Deterministic and conflict-safe: every file is read first, in
    sorted relative-path order. Any slug claimed by two or more
    files is reported in :attr:`KbIngestionResult.conflicts` and
    none of those files is written -- an existing entry with that
    slug stays unchanged. Each written entry gets a provenance
    block with the file's relative path, ``source_kind="directory"``
    and the run's start time (one timestamp for the whole run).

    Idempotent: an unchanged corpus re-ingests as all ``skipped``
    (the body-hash short-circuit skips re-embedding). Per-file
    errors (unreadable bytes, invalid slug, malformed front-matter,
    index failure) are counted in :attr:`KbIngestionResult.errors`
    and the run continues with the remaining files.

    Parameters
    ----------
    directory
        Path to the kb directory. Confined to the tenant's folder
        ``<KB_INGEST_ROOT>/<tenant_id>`` by :func:`_resolve_within_ingest_root` (raises
        :class:`KbIngestRootError` on escape, #101). Must exist and
        be a directory; otherwise :class:`NotADirectoryError` /
        :class:`FileNotFoundError` propagates. Inside it, only
        regular files are read; links and special files are skipped
        (see :mod:`meho_backplane.kb.file_walker`).
    tenant_id
        The tenant on whose behalf the corpus is being ingested.
        Bound by the caller from the operator's JWT.
    dry_run
        When ``True``, classify every file (insert / update / skip /
        conflict / error) without writing to the DB. Useful for
        ``meho kb ingest --dry-run`` before a real run.
    """
    log = structlog.get_logger()
    if dry_run:
        # A dry run changes nothing, so the request needs no audit row (#3757).
        note_preview()
    # Confine to the tenant's ingest folder before any read; dry-run too (#101).
    resolved = _resolve_within_ingest_root(directory, tenant_id)
    counts: Counter[_IngestAction] = Counter()
    errors: list[str] = []
    ingested_at = datetime.now(UTC)

    # Pre-walk the whole tree before any write so slug conflicts
    # are known up front (the walker yields in sorted order).
    records = list(walk_kb_directory(resolved, errors=errors))
    conflicts = _find_slug_conflicts(records)
    conflicted_slugs = {conflict.slug for conflict in conflicts}
    conflict_count = sum(len(conflict.relative_paths) for conflict in conflicts)

    for record in records:
        if record.slug in conflicted_slugs:
            continue
        try:
            action = await _ingest_one(
                tenant_id=tenant_id,
                record=record,
                ingested_at=ingested_at,
                dry_run=dry_run,
            )
        except Exception as exc:
            # Database / embedding failures in the index path. The
            # walker already collected read / parse / slug errors;
            # this is best-effort bulk, so count and continue.
            log.exception(
                "kb_ingest_file_failed",
                path=record.relative_path,
                tenant_id=str(tenant_id),
            )
            errors.append(f"{record.relative_path}: {type(exc).__name__}: {exc}")
            continue
        counts[action] += 1

    inserted, updated, skipped = counts["inserted"], counts["updated"], counts["skipped"]
    log.info(
        "kb_ingest_completed",
        tenant_id=str(tenant_id),
        directory=str(directory),
        inserted=inserted,
        updated=updated,
        skipped=skipped,
        errors=len(errors),
        conflicts=conflict_count,
        dry_run=dry_run,
    )
    return KbIngestionResult(
        inserted_count=inserted,
        updated_count=updated,
        skipped_count=skipped,
        error_count=len(errors),
        conflict_count=conflict_count,
        errors=errors,
        conflicts=conflicts,
    )


async def _ingest_one(
    *,
    tenant_id: uuid.UUID,
    record: KbFileRecord,
    ingested_at: datetime,
    dry_run: bool,
) -> _IngestAction:
    """Classify the action for one file, then perform it unless *dry_run*.

    Returns ``"inserted"`` / ``"updated"`` / ``"skipped"`` per
    the comparison between the incoming body's SHA-256 hash and
    any existing row's. Stamps the provenance block (relative
    path, ``source_kind="directory"``, *ingested_at*) into the
    metadata before delegating to
    :func:`~meho_backplane.kb.revisions.write_entry`, which also
    stores a retained revision when the body changed.

    The classification SELECT is one extra round-trip per file
    compared to calling ``index_document`` directly; the cost is
    the price of the precise (inserted / updated / skipped)
    breakdown the acceptance criteria require. v0.2.next can
    collapse this into a single round-trip if the helper
    exposes the action in its return shape.
    """
    sessionmaker = get_sessionmaker()
    slug = record.slug
    new_hash = compute_body_hash(record.body)
    async with sessionmaker() as session:
        existing = await session.execute(
            select(Document.id, Document.body_hash).where(
                Document.tenant_id == tenant_id,
                Document.source == KB_SOURCE,
                Document.source_id == slug,
            )
        )
        row = existing.one_or_none()

    if row is None:
        action: _IngestAction = "inserted"
    elif row.body_hash == new_hash:
        action = "skipped"
    else:
        action = "updated"

    # The tenant must be allowed to write this slug and this ``shared`` value,
    # also in a dry run, so the preview shows the same errors a real run would.
    check_may_share(tenant_id, record.metadata)
    await refuse_shared_slug(tenant_id, slug)
    if dry_run:
        return action

    await write_entry(
        tenant_id=tenant_id,
        slug=slug,
        body=record.body,
        metadata_for=lambda existing: stamp_provenance(
            add_candidate_expiry(record.metadata, existing=existing, now=ingested_at),
            source_kind="directory",
            relative_path=record.relative_path,
            ingested_at=ingested_at,
        ),
    )
    return action


def _find_slug_conflicts(records: Sequence[KbFileRecord]) -> list[KbIngestConflict]:
    """Return one :class:`KbIngestConflict` per slug claimed by 2+ files, sorted by slug."""
    paths_by_slug: dict[str, list[str]] = defaultdict(list)
    for record in records:
        paths_by_slug[record.slug].append(record.relative_path)
    return [
        KbIngestConflict(slug=slug, relative_paths=sorted(paths))
        for slug, paths in sorted(paths_by_slug.items())
        if len(paths) > 1
    ]
