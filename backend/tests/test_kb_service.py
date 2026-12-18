# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for :mod:`meho_backplane.kb.service`.

Coverage matrix (G4.1-T1 / #415 acceptance criteria):

* ``ingest_directory`` first run → inserts every file; second run
  against unchanged corpus → all skipped (body-hash short-circuit).
* Body change between runs → one ``updated``, rest ``skipped``.
* ``dry_run=True`` classifies actions without writing.
* Tenant boundary: ingesting under tenant A does not surface for
  tenant B's ``list_entries`` / ``get_entry``.
* ``list_entries`` returns slug-sorted entries; tenant-scoped;
  ``filter_pattern`` narrows.
* ``get_entry`` returns the full body; ``None`` for unknown slug.
* ``create_entry`` writes a new entry; subsequent ``get_entry``
  returns it; slug validation rejects bad input.
* ``delete_entry`` removes the row, returns ``True``; ``False`` for
  unknown slug.
* ``search_entries`` adapts retrieve hits to ``KbEntrySearchHit``
  (slug instead of source_id; snippet truncated at the documented
  width); pinned to ``source='kb'``.
* Error path: invalid slug + binary file are counted, not raised.

Embedding is mocked via the same singleton-patching pattern
:mod:`tests.test_retrieval_indexer` established so SQLite tests
don't pull fastembed or ONNX runtime. The SQLite path is the load-
bearing test driver -- the unique composite index +
:class:`Document` FK to ``tenant`` are both honoured by the SQLite
engine. PG-real coverage of the search + BM25 ranking lives in
``tests/integration/test_kb_service_pg.py``.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Document
from meho_backplane.kb.schemas import KB_KIND_ENTRY, KB_SOURCE, InvalidKbSlugError, KbEntry
from meho_backplane.kb.service import KbIngestRootError, KbService
from meho_backplane.retrieval.indexer import index_document
from meho_backplane.retrieval.retriever import RetrievalHit
from meho_backplane.settings import get_settings
from tests._kb_embedding_stub import fake_embedding_service
from tests._kb_ingest_root import use_shared_ingest_root
from tests._switches_off import kb_plain_sentences_off  # noqa: F401 — pytest-discovered fixture


@pytest.fixture(autouse=True)
def _required_settings_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Iterator[None]:
    """Pin env vars the :class:`Settings` model requires for this module.

    Also pins ``KB_INGEST_ROOT`` to the per-test ``tmp_path`` so the
    #101 ingest-root guard (resolved-directory must be within the
    root) admits the corpora every test builds under ``tmp_path``.
    The dedicated out-of-root rejection tests override this to a
    narrower root so an escaping directory is genuinely outside it.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("KB_INGEST_ROOT", str(tmp_path))
    use_shared_ingest_root(monkeypatch)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def stub_embedding() -> Iterator[AsyncMock]:
    """Patch :func:`get_embedding_service` so the indexer encodes deterministically.

    Same pattern :mod:`tests.test_retrieval_indexer` uses -- patches
    the import site inside the indexer module so the embed singleton
    factory is bypassed entirely.
    """
    fake_service = fake_embedding_service()
    with patch(
        "meho_backplane.retrieval.indexer.get_embedding_service",
        return_value=fake_service,
    ):
        # A kb write embeds its head and passages in one ``encode`` call.
        yield fake_service.encode


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """Yield an :class:`AsyncSession` against the autouse-migrated SQLite engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_corpus(root: Path, n: int = 3) -> None:
    """Create *n* simple .md files under *root* named ``entry-N.md``."""
    for i in range(n):
        _write(root / f"entry-{i}.md", f"Body for entry {i} talking about Kubernetes.")


# ---------------------------------------------------------------------------
# ingest_directory -- first run, idempotency, body change
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ingest_directory_inserts_every_file_on_first_run(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """First run against a fresh tenant inserts every file; embedding called once per file."""
    _make_corpus(tmp_path, n=3)
    tenant_id = uuid.uuid4()
    service = KbService()

    result = await service.ingest_directory(tmp_path, tenant_id)

    assert result.inserted_count == 3
    assert result.updated_count == 0
    assert result.skipped_count == 0
    assert result.error_count == 0
    assert result.errors == []
    # Embedding called once per file on the first-index path.
    assert stub_embedding.call_count == 3


@pytest.mark.asyncio
async def test_ingest_directory_is_idempotent_via_body_hash_skip(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """Second run against unchanged corpus skips every file; no embedding calls."""
    _make_corpus(tmp_path, n=3)
    tenant_id = uuid.uuid4()
    service = KbService()

    await service.ingest_directory(tmp_path, tenant_id)
    embed_count_after_first = stub_embedding.call_count

    result = await service.ingest_directory(tmp_path, tenant_id)

    assert result.inserted_count == 0
    assert result.updated_count == 0
    assert result.skipped_count == 3
    assert result.error_count == 0
    # No new embedding calls -- the body-hash short-circuit fired.
    assert stub_embedding.call_count == embed_count_after_first


@pytest.mark.asyncio
async def test_ingest_directory_detects_body_change_as_updated(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """A file whose body changed between runs counts as ``updated``."""
    _make_corpus(tmp_path, n=3)
    tenant_id = uuid.uuid4()
    service = KbService()

    await service.ingest_directory(tmp_path, tenant_id)

    # Change one file's body.
    (tmp_path / "entry-1.md").write_text(
        "Different body content for entry 1.",
        encoding="utf-8",
    )

    result = await service.ingest_directory(tmp_path, tenant_id)
    assert result.updated_count == 1
    assert result.skipped_count == 2
    assert result.inserted_count == 0


@pytest.mark.asyncio
async def test_ingest_directory_dry_run_classifies_without_writing(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """``dry_run=True`` returns counts but writes nothing to the documents table."""
    _make_corpus(tmp_path, n=2)
    tenant_id = uuid.uuid4()
    service = KbService()

    result = await service.ingest_directory(tmp_path, tenant_id, dry_run=True)
    assert result.inserted_count == 2
    assert result.skipped_count == 0

    # No rows written.
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        rows = (
            (await s.execute(select(Document).where(Document.tenant_id == tenant_id)))
            .scalars()
            .all()
        )
    assert rows == []
    # And no embedding compute happened.
    assert stub_embedding.call_count == 0


@pytest.mark.asyncio
async def test_ingest_directory_continues_past_bad_files(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """Mixed corpus: good + bad slug + binary masquerading as .md.

    The good file is ingested; the two bad files are counted in
    ``error_count`` with per-file messages in ``errors``. The run
    does not abort.
    """
    _write(tmp_path / "good-entry.md", "Good body.")
    _write(tmp_path / "BadCase.md", "Invalid slug body.")
    (tmp_path / "binary.md").write_bytes(b"\x00\x01\x02\xff\xfe")

    tenant_id = uuid.uuid4()
    service = KbService()
    result = await service.ingest_directory(tmp_path, tenant_id)

    assert result.inserted_count == 1
    assert result.error_count == 2
    assert any("BadCase" in e for e in result.errors)
    assert any("binary" in e for e in result.errors)


# ---------------------------------------------------------------------------
# ingest_directory -- deterministic order, slug conflicts, provenance
# ---------------------------------------------------------------------------


def _write_conflict_corpus(root: Path) -> None:
    """Two files claim ``dup`` (one by stem, one by front-matter); one file is unique."""
    _write(root / "b" / "dup.md", "Body from b/dup.md.")
    _write(root / "a" / "other.md", "---\nslug: dup\n---\nBody from a/other.md.")
    _write(root / "unique.md", "Unique body.")


async def _kb_rows(tenant_id: uuid.UUID) -> dict[str, Document]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        rows = (
            (
                await s.execute(
                    select(Document).where(
                        Document.tenant_id == tenant_id, Document.source == KB_SOURCE
                    )
                )
            )
            .scalars()
            .all()
        )
    return {row.source_id: row for row in rows}


@pytest.mark.asyncio
async def test_ingest_reports_all_slug_conflicts_and_writes_none_of_them(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """Every file in a slug collision is reported; none is written; others proceed."""
    _write_conflict_corpus(tmp_path)
    _write(tmp_path / "x.md", "---\nslug: twice\n---\nX.")
    _write(tmp_path / "y" / "twice.md", "Y.")
    tenant_id = uuid.uuid4()

    result = await KbService().ingest_directory(tmp_path, tenant_id)

    assert result.inserted_count == 1
    assert result.conflict_count == 4
    assert [(c.slug, c.relative_paths) for c in result.conflicts] == [
        ("dup", ["a/other.md", "b/dup.md"]),
        ("twice", ["x.md", "y/twice.md"]),
    ]
    assert set(await _kb_rows(tenant_id)) == {"unique"}


@pytest.mark.asyncio
async def test_ingest_conflict_leaves_existing_entry_unchanged(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """A pre-existing entry with a conflicting slug keeps its body and metadata."""
    tenant_id = uuid.uuid4()
    service = KbService()
    await service.create_entry(tenant_id, "dup", "Original body.", {"owner": "ops"})
    before = await service.get_entry(tenant_id, "dup")
    assert before is not None
    _write_conflict_corpus(tmp_path)

    for dry_run in (True, False):
        result = await service.ingest_directory(tmp_path, tenant_id, dry_run=dry_run)
        assert result.conflict_count == 2
        assert [c.slug for c in result.conflicts] == ["dup"]

    after = await service.get_entry(tenant_id, "dup")
    assert after == before


@pytest.mark.asyncio
async def test_ingest_result_is_stable_across_filesystem_enumeration_order(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """Reversing the order ``rglob`` returns files does not change the result."""
    _write_conflict_corpus(tmp_path)
    _write(tmp_path / "BadCase.md", "Invalid slug.")
    (tmp_path / "binary.md").write_bytes(b"\x00\xff\xfe")
    real_rglob = Path.rglob
    results = []
    for reverse in (False, True):

        def fake_rglob(self: Path, pattern: str, _reverse: bool = reverse) -> list[Path]:
            return sorted(real_rglob(self, pattern), reverse=_reverse)

        with patch.object(Path, "rglob", fake_rglob):
            results.append(await KbService().ingest_directory(tmp_path, uuid.uuid4(), dry_run=True))

    assert results[0] == results[1]
    assert results[0].errors[0].startswith("BadCase.md: ")
    assert results[0].errors[1].startswith("binary.md: ")


@pytest.mark.asyncio
async def test_ingest_provenance_has_relative_path_and_no_host_path(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """Stored provenance names the root-relative path; no absolute path anywhere."""
    _write(tmp_path / "runbooks" / "vm-restart.md", "Restart steps.")
    (tmp_path / "broken.md").write_bytes(b"\xff\xfe")
    tenant_id = uuid.uuid4()
    before = datetime.now(UTC)

    result = await KbService().ingest_directory(tmp_path, tenant_id)

    entry = await KbService().get_entry(tenant_id, "vm-restart")
    assert entry is not None
    assert entry.provenance.state == "recorded"
    assert entry.provenance.source_kind == "directory"
    assert entry.provenance.relative_path == "runbooks/vm-restart.md"
    assert entry.provenance.ingested_at is not None
    assert entry.provenance.ingested_at >= before
    assert str(tmp_path) not in str(entry.metadata)
    assert result.errors and all(str(tmp_path) not in e for e in result.errors)


@pytest.mark.asyncio
async def test_legacy_entry_reads_as_legacy_until_next_ingest(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """A row without provenance stays readable as ``legacy``; re-ingest records it."""
    tenant_id = uuid.uuid4()
    _write(tmp_path / "old.md", "Old body.")
    await index_document(
        tenant_id=tenant_id,
        source=KB_SOURCE,
        source_id="old",
        kind=KB_KIND_ENTRY,
        body="Old body.",
        metadata={"source_path": "/legacy/host/old.md"},
    )
    service = KbService()

    legacy = await service.get_entry(tenant_id, "old")
    assert legacy is not None
    assert legacy.provenance.state == "legacy"
    assert legacy.provenance.relative_path is None
    assert legacy.metadata == {"source_path": "/legacy/host/old.md"}

    await service.ingest_directory(tmp_path, tenant_id)
    refreshed = await service.get_entry(tenant_id, "old")
    assert refreshed is not None
    assert refreshed.provenance.relative_path == "old.md"
    assert "source_path" not in refreshed.metadata


@pytest.mark.asyncio
async def test_direct_update_replaces_the_entry_with_direct_provenance(
    stub_embedding: AsyncMock,
) -> None:
    """An update from the revision read replaces the entry; provenance says ``direct``."""
    tenant_id = uuid.uuid4()
    service = KbService()
    first, _ = await service.create_entry(tenant_id, "shared", "First.", actor_sub="user-a")
    forged: dict[str, object] = {
        "provenance": {"source_kind": "directory", "relative_path": "x.md"}
    }

    entry, created = await service.create_entry(
        tenant_id,
        "shared",
        "Second.",
        forged,
        actor_sub="user-b",
        expected_revision=first.revision_id,
    )

    assert created is False
    assert entry.body == "Second."
    assert entry.provenance.source_kind == "direct"
    assert entry.provenance.relative_path is None


# ---------------------------------------------------------------------------
# KB_INGEST_ROOT guard -- path-traversal / LFI (#101 L8 + L14)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ingest_rejects_directory_outside_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding: AsyncMock,
) -> None:
    """A directory that escapes ``KB_INGEST_ROOT`` is rejected, unread.

    Regression for #101 L8 + L14: a ``tenant_admin`` must not be able
    to ingest an arbitrary ``.md`` elsewhere on the host. Pin the root
    to a child of ``tmp_path`` and aim the ingest at a *sibling*
    directory (reached via a ``..`` traversal) that is genuinely
    outside the root but still holds a real, ingestible corpus -- so
    the test fails for the right reason (the guard fired), not because
    the directory was empty or missing.
    """
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "secrets"
    _make_corpus(outside, n=2)  # real .md files, just out of root
    monkeypatch.setenv("KB_INGEST_ROOT", str(root))
    get_settings.cache_clear()

    service = KbService()
    # Use a ``..`` traversal payload so the literal argument *looks*
    # like it is under the root yet resolves outside it.
    traversal = root / ".." / "secrets"
    with pytest.raises(KbIngestRootError) as exc_info:
        await service.ingest_directory(traversal, uuid.uuid4())

    assert "kb_ingest_path_outside_root" in str(exc_info.value)
    # Nothing was read -- the embedding compute never ran.
    assert stub_embedding.call_count == 0


@pytest.mark.asyncio
async def test_ingest_dry_run_rejects_directory_outside_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding: AsyncMock,
) -> None:
    """``dry_run=True`` does not bypass the ``KB_INGEST_ROOT`` guard.

    The guard runs before the ``dry_run`` flag is consulted, so a
    dry-run against an out-of-root directory must still be refused --
    a dry-run that *walked and read* the files would be an
    information-disclosure hole in its own right (#101 L8 + L14).
    """
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "secrets"
    _make_corpus(outside, n=2)
    monkeypatch.setenv("KB_INGEST_ROOT", str(root))
    get_settings.cache_clear()

    service = KbService()
    with pytest.raises(KbIngestRootError):
        await service.ingest_directory(
            root / ".." / "secrets",
            uuid.uuid4(),
            dry_run=True,
        )

    assert stub_embedding.call_count == 0


@pytest.mark.asyncio
async def test_ingest_rejects_symlink_escaping_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding: AsyncMock,
) -> None:
    """A symlink inside the root that points outside it is rejected.

    ``Path.resolve`` follows symlinks, so a link living under the root
    but targeting an out-of-root corpus resolves outside the root and
    must be refused -- the escaping-symlink half of the #101 fix.
    """
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "outside-corpus"
    _make_corpus(outside, n=2)
    link = root / "escape"
    link.symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("KB_INGEST_ROOT", str(root))
    get_settings.cache_clear()

    service = KbService()
    with pytest.raises(KbIngestRootError):
        await service.ingest_directory(link, uuid.uuid4())

    assert stub_embedding.call_count == 0


@pytest.mark.asyncio
async def test_ingest_admits_directory_inside_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding: AsyncMock,
) -> None:
    """A directory within ``KB_INGEST_ROOT`` ingests normally.

    The positive half of the guard: confirm the constraint does not
    reject a legitimate in-root corpus (which would make the rejection
    tests vacuously pass for the wrong reason).
    """
    root = tmp_path / "allowed"
    corpus = root / "sub"
    _make_corpus(corpus, n=2)
    monkeypatch.setenv("KB_INGEST_ROOT", str(root))
    get_settings.cache_clear()

    service = KbService()
    result = await service.ingest_directory(corpus, uuid.uuid4())

    assert result.inserted_count == 2
    assert result.error_count == 0
    assert stub_embedding.call_count == 2


@pytest.mark.asyncio
async def test_ingest_rejects_sibling_directory_with_root_as_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding: AsyncMock,
) -> None:
    """``<root>-old`` is not inside ``<root>``: whole folder names are compared."""
    root = tmp_path / "allowed"
    root.mkdir()
    sibling = tmp_path / "allowed-old"
    _make_corpus(sibling, n=2)
    monkeypatch.setenv("KB_INGEST_ROOT", str(root))
    get_settings.cache_clear()

    service = KbService()
    with pytest.raises(KbIngestRootError):
        await service.ingest_directory(sibling, uuid.uuid4())

    assert stub_embedding.call_count == 0


@pytest.mark.asyncio
async def test_ingest_admits_linked_directory_inside_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding: AsyncMock,
) -> None:
    """The requested directory may be a link when its real location is inside the root."""
    root = tmp_path / "allowed"
    _make_corpus(root / "releases" / "one", n=2)
    (root / "current").symlink_to(root / "releases" / "one", target_is_directory=True)
    monkeypatch.setenv("KB_INGEST_ROOT", str(root))
    get_settings.cache_clear()

    service = KbService()
    result = await service.ingest_directory(root / "current", uuid.uuid4())

    assert result.inserted_count == 2
    assert result.error_count == 0


@pytest.mark.asyncio
async def test_ingest_reads_only_regular_files_inside_the_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding: AsyncMock,
) -> None:
    """Only the regular file is ingested; links and special files are skipped."""
    root = tmp_path / "allowed"
    corpus = root / "kb"
    elsewhere = tmp_path / "elsewhere"
    _write(corpus / "regular.md", "Regular entry about Kubernetes.")
    _write(elsewhere / "note.md", "Not part of the kb.")
    _write(elsewhere / "folder" / "deep.md", "Not part of the kb either.")
    (corpus / "linked-file.md").symlink_to(elsewhere / "note.md")
    (corpus / "linked-folder").symlink_to(elsewhere / "folder", target_is_directory=True)
    if hasattr(os, "mkfifo"):
        os.mkfifo(corpus / "pipe.md")
    monkeypatch.setenv("KB_INGEST_ROOT", str(root))
    get_settings.cache_clear()
    tenant_id = uuid.uuid4()

    service = KbService()
    result = await service.ingest_directory(corpus, tenant_id)

    assert result.inserted_count == 1
    assert result.error_count == 0
    assert [entry.slug for entry in await service.list_entries(tenant_id)] == ["regular"]
    assert stub_embedding.call_count == 1


# ---------------------------------------------------------------------------
# Tenant boundary
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ingest_does_not_leak_to_other_tenant(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """Tenant A ingests; tenant B's list/get sees nothing."""
    _make_corpus(tmp_path, n=2)
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    service = KbService()

    await service.ingest_directory(tmp_path, tenant_a)

    a_entries = await service.list_entries(tenant_a)
    b_entries = await service.list_entries(tenant_b)
    assert len(a_entries) == 2
    assert b_entries == []

    # Cross-tenant get returns None even for an existing slug.
    found_for_a = await service.get_entry(tenant_a, "entry-0")
    found_for_b = await service.get_entry(tenant_b, "entry-0")
    assert found_for_a is not None
    assert found_for_b is None


# ---------------------------------------------------------------------------
# list_entries / get_entry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_entries_returns_slug_sorted_entries(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """``list_entries`` returns sorted-by-slug; provenance records the relative path."""
    _write(tmp_path / "zebra.md", "Z.")
    _write(tmp_path / "alpha.md", "A.")
    _write(tmp_path / "mid.md", "M.")
    tenant_id = uuid.uuid4()
    service = KbService()

    await service.ingest_directory(tmp_path, tenant_id)
    entries = await service.list_entries(tenant_id)
    assert [e.slug for e in entries] == ["alpha", "mid", "zebra"]
    for entry in entries:
        assert "source_path" not in entry.metadata
        assert entry.provenance.state == "recorded"
        assert entry.provenance.relative_path == f"{entry.slug}.md"


@pytest.mark.asyncio
async def test_list_entries_newest_order_sorts_by_updated_at(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """``order="newest"`` lists the most recently updated entry first (#5679).

    Entries with the same ``updated_at`` fall back to slug order, so a
    page boundary never splits them differently between two calls.
    """
    for slug in ("alpha", "beta", "gamma", "delta"):
        _write(tmp_path / f"{slug}.md", f"{slug}.")
    tenant_id = uuid.uuid4()
    service = KbService()
    await service.ingest_directory(tmp_path, tenant_id)

    stamps = {
        "alpha": datetime(2026, 1, 1, tzinfo=UTC),
        "beta": datetime(2026, 3, 1, tzinfo=UTC),
        "gamma": datetime(2026, 2, 1, tzinfo=UTC),
        "delta": datetime(2026, 3, 1, tzinfo=UTC),
    }
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        docs = (
            (
                await s.execute(
                    select(Document).where(
                        Document.tenant_id == tenant_id,
                        Document.source == KB_SOURCE,
                    )
                )
            )
            .scalars()
            .all()
        )
        for doc in docs:
            doc.updated_at = stamps[doc.source_id]
        await s.commit()

    newest = await service.list_entries(tenant_id, order="newest")
    assert [e.slug for e in newest] == ["beta", "delta", "gamma", "alpha"]
    second_page = await service.list_entries(tenant_id, order="newest", limit=2, offset=2)
    assert [e.slug for e in second_page] == ["gamma", "alpha"]
    # The default stays slug order.
    assert [e.slug for e in await service.list_entries(tenant_id)] == [
        "alpha",
        "beta",
        "delta",
        "gamma",
    ]


@pytest.mark.asyncio
async def test_list_entries_filter_pattern_narrows(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """``filter_pattern`` forwarded to SQL ``LIKE`` narrows the result set."""
    _write(tmp_path / "vault-jwt.md", "Vault jwt.")
    _write(tmp_path / "vault-kv.md", "Vault kv.")
    _write(tmp_path / "k8s-rbac.md", "K8s rbac.")
    tenant_id = uuid.uuid4()
    service = KbService()
    await service.ingest_directory(tmp_path, tenant_id)

    vault_only = await service.list_entries(tenant_id, filter_pattern="vault-%")
    assert sorted(e.slug for e in vault_only) == ["vault-jwt", "vault-kv"]


@pytest.mark.asyncio
async def test_list_entries_limit_zero_short_circuits(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """``limit=0`` skips the SQL round-trip; returns ``[]``."""
    _make_corpus(tmp_path, n=2)
    tenant_id = uuid.uuid4()
    service = KbService()
    await service.ingest_directory(tmp_path, tenant_id)
    assert await service.list_entries(tenant_id, limit=0) == []


@pytest.mark.asyncio
async def test_list_entries_negative_limit_raises(stub_embedding: AsyncMock) -> None:
    """Negative ``limit`` is operator misconfiguration; fail fast."""
    service = KbService()
    with pytest.raises(ValueError):
        await service.list_entries(uuid.uuid4(), limit=-1)


@pytest.mark.asyncio
async def test_get_entry_returns_full_body(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """``get_entry`` returns the full body; metadata; UUIDs."""
    _write(tmp_path / "deep-dive.md", "Long body about Kubernetes RBAC.")
    tenant_id = uuid.uuid4()
    service = KbService()
    await service.ingest_directory(tmp_path, tenant_id)

    entry = await service.get_entry(tenant_id, "deep-dive")
    assert entry is not None
    assert entry.body == "Long body about Kubernetes RBAC."
    assert entry.slug == "deep-dive"


@pytest.mark.asyncio
async def test_get_entry_returns_none_for_unknown_slug(
    stub_embedding: AsyncMock,
) -> None:
    """Unknown slug → ``None`` (not an exception)."""
    service = KbService()
    assert await service.get_entry(uuid.uuid4(), "does-not-exist") is None


# ---------------------------------------------------------------------------
# create_entry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_entry_writes_new_row(stub_embedding: AsyncMock) -> None:
    """``create_entry`` inserts a row; ``get_entry`` round-trips it."""
    tenant_id = uuid.uuid4()
    service = KbService()
    created, was_created = await service.create_entry(
        tenant_id=tenant_id,
        slug="net-policy",
        body="NetworkPolicy default-deny baseline.",
        metadata={"author": "ops"},
    )
    assert was_created is True
    assert created.slug == "net-policy"
    assert created.metadata["author"] == "ops"
    assert created.provenance.state == "recorded"
    assert created.provenance.source_kind == "direct"
    assert created.provenance.relative_path is None

    fetched = await service.get_entry(tenant_id, "net-policy")
    assert fetched is not None
    assert fetched.body == "NetworkPolicy default-deny baseline."


@pytest.mark.asyncio
async def test_create_entry_stamps_attribution_on_create(stub_embedding: AsyncMock) -> None:
    """A genuine create stamps both ``created_by_sub`` and ``last_updated_by_sub`` (#1845)."""
    tenant_id = uuid.uuid4()
    service = KbService()
    entry, created = await service.create_entry(
        tenant_id=tenant_id,
        slug="net-policy",
        body="baseline",
        metadata={"author": "ops"},
        actor_sub="user-a",
    )
    assert created is True
    assert entry.metadata["created_by_sub"] == "user-a"
    assert entry.metadata["last_updated_by_sub"] == "user-a"
    # Caller metadata survives alongside the attribution keys.
    assert entry.metadata["author"] == "ops"


@pytest.mark.asyncio
async def test_create_entry_overwrite_preserves_creator_updates_mutator(
    stub_embedding: AsyncMock,
) -> None:
    """Cross-principal overwrite keeps ``created_by_sub``, bumps ``last_updated_by_sub`` (#1845).

    A's create is overwritten by B (a different principal). The wiki-like
    model means the overwrite succeeds (no ownership gate); attribution
    must record that A authored the row but B last touched it.
    """
    tenant_id = uuid.uuid4()
    service = KbService()
    first, created_a = await service.create_entry(
        tenant_id=tenant_id, slug="shared", body="A body", actor_sub="user-a"
    )
    assert created_a is True

    second, created_b = await service.create_entry(
        tenant_id=tenant_id,
        slug="shared",
        body="B body",
        actor_sub="user-b",
        expected_revision=first.revision_id,
    )
    assert created_b is False  # overwrite, not create → route returns 200
    assert second.id == first.id  # same row
    assert second.body == "B body"
    assert second.metadata["created_by_sub"] == "user-a"  # preserved
    assert second.metadata["last_updated_by_sub"] == "user-b"  # bumped


@pytest.mark.asyncio
async def test_create_entry_own_entries_only_refuses_another_principals_slug(
    stub_embedding: AsyncMock,
) -> None:
    """With ``own_entries_only``, a slug another principal created is refused unchanged."""
    from meho_backplane.kb.schemas import KbEntryNotOwnedError

    tenant_id = uuid.uuid4()
    service = KbService()
    await service.create_entry(
        tenant_id=tenant_id, slug="shared", body="A body", actor_sub="user-a"
    )

    with pytest.raises(KbEntryNotOwnedError) as info:
        await service.create_entry(
            tenant_id=tenant_id,
            slug="shared",
            body="B body",
            actor_sub="user-b",
            own_entries_only=True,
        )
    assert info.value.slug == "shared"
    assert info.value.created_by_sub == "user-a"
    kept = await service.get_entry(tenant_id, "shared")
    assert kept is not None
    assert kept.body == "A body"
    assert kept.metadata["last_updated_by_sub"] == "user-a"


@pytest.mark.asyncio
async def test_create_entry_own_entries_only_refuses_an_unattributed_slug(
    stub_embedding: AsyncMock,
) -> None:
    """An entry with no ``created_by_sub`` (a curated or legacy row) is not the caller's."""
    from meho_backplane.kb.schemas import KbEntryNotOwnedError

    tenant_id = uuid.uuid4()
    service = KbService()
    await service.create_entry(tenant_id=tenant_id, slug="curated", body="curated body")

    with pytest.raises(KbEntryNotOwnedError) as info:
        await service.create_entry(
            tenant_id=tenant_id,
            slug="curated",
            body="changed",
            actor_sub="user-b",
            own_entries_only=True,
        )
    assert info.value.created_by_sub is None
    kept = await service.get_entry(tenant_id, "curated")
    assert kept is not None
    assert kept.body == "curated body"


@pytest.mark.asyncio
async def test_create_entry_own_entries_only_allows_create_and_own_overwrite(
    stub_embedding: AsyncMock,
) -> None:
    """The limited caller can create a new slug and change its own entry."""
    tenant_id = uuid.uuid4()
    service = KbService()
    first, created = await service.create_entry(
        tenant_id=tenant_id, slug="mine", body="v1", actor_sub="user-a", own_entries_only=True
    )
    assert created is True
    second, created_again = await service.create_entry(
        tenant_id=tenant_id,
        slug="mine",
        body="v2",
        actor_sub="user-a",
        own_entries_only=True,
        expected_revision=first.revision_id,
    )
    assert created_again is False
    assert second.id == first.id
    assert second.body == "v2"


async def _create_while_another_principal_creates_first(
    service: KbService,
    tenant_id: uuid.UUID,
    *,
    own_entries_only: bool,
) -> tuple[KbEntry, bool]:
    """Let ``user-b`` read ``raced`` as unused, then let ``user-a`` create it first.

    The second writer is paused right after its first read of the entry
    (no row yet) and resumed after the first writer committed. Its
    stale write is then run again against the entry ``user-a`` made.
    Returns what the resumed write returned.
    """
    from meho_backplane.kb import revisions

    second_read_done = asyncio.Event()
    release_second = asyncio.Event()
    real_read = revisions._read_snapshot
    reads = 0

    async def gated_read(tenant: uuid.UUID, slug: str) -> Any:
        nonlocal reads
        reads += 1
        snapshot = await real_read(tenant, slug)
        if reads == 1:
            second_read_done.set()
            await asyncio.wait_for(release_second.wait(), timeout=10)
        return snapshot

    with patch.object(revisions, "_read_snapshot", gated_read):
        second = asyncio.create_task(
            service.create_entry(
                tenant_id=tenant_id,
                slug="raced",
                body="B body",
                actor_sub="user-b",
                own_entries_only=own_entries_only,
            )
        )
        await asyncio.wait_for(second_read_done.wait(), timeout=10)
        _first, created_first = await service.create_entry(
            tenant_id=tenant_id, slug="raced", body="A body", actor_sub="user-a"
        )
        assert created_first is True
        release_second.set()
        return await asyncio.wait_for(second, timeout=10)


@pytest.mark.asyncio
async def test_create_entry_own_entries_only_refuses_a_concurrent_create_by_another_principal(
    stub_embedding: AsyncMock,
) -> None:
    """Two principals see the same new slug as unused; the one that loses is refused.

    The limited writer read no entry, so its first try is a create.
    After the other principal's create commits, the rerun reads that
    entry, sees another creator, and raises. The first entry keeps its
    body and its creator.
    """
    from meho_backplane.kb.schemas import KbEntryNotOwnedError

    tenant_id = uuid.uuid4()
    service = KbService()
    with pytest.raises(KbEntryNotOwnedError) as info:
        await _create_while_another_principal_creates_first(
            service, tenant_id, own_entries_only=True
        )
    assert info.value.slug == "raced"
    assert info.value.created_by_sub == "user-a"

    kept = await service.get_entry(tenant_id, "raced")
    assert kept is not None
    assert kept.body == "A body"
    assert kept.metadata["created_by_sub"] == "user-a"
    assert kept.metadata["last_updated_by_sub"] == "user-a"
    assert kept.revision_id is not None
    revision = await service.get_revision(tenant_id, kept.id, kept.revision_id)
    assert revision is not None
    assert revision.revision_number == 1


@pytest.mark.asyncio
async def test_create_entry_concurrent_create_by_a_tenant_admin_is_refused(
    stub_embedding: AsyncMock,
) -> None:
    """An unlimited writer that loses the race is refused, not allowed to overwrite.

    Both writers read the slug as free. The rerun of the loser reads
    the first writer's entry and names no revision, so it is refused
    with the current revision. The first entry stays as it was.
    """
    from meho_backplane.kb.stale_revision import KbStaleRevisionError

    tenant_id = uuid.uuid4()
    service = KbService()
    with pytest.raises(KbStaleRevisionError) as info:
        await _create_while_another_principal_creates_first(
            service, tenant_id, own_entries_only=False
        )
    kept = await service.get_entry(tenant_id, "raced")
    assert kept is not None
    assert kept.body == "A body"
    assert info.value.detail.cause == "exists"
    assert info.value.detail.current_revision_id == kept.revision_id


@pytest.mark.asyncio
async def test_create_entry_own_entries_only_refuses_curation_metadata_keys(
    stub_embedding: AsyncMock,
) -> None:
    """``source_kind`` in caller metadata is refused for the limited caller, before any write."""
    from meho_backplane.kb.schemas import CURATION_METADATA_KEYS, KbReservedMetadataError

    assert "source_kind" in CURATION_METADATA_KEYS
    tenant_id = uuid.uuid4()
    service = KbService()
    with pytest.raises(KbReservedMetadataError) as info:
        await service.create_entry(
            tenant_id=tenant_id,
            slug="looks-curated",
            body="body",
            metadata={"source_kind": "evoila-distilled", "author": "me"},
            actor_sub="user-a",
            own_entries_only=True,
        )
    assert info.value.keys == frozenset({"source_kind"})
    assert await service.get_entry(tenant_id, "looks-curated") is None

    # The unlimited caller (a tenant admin) may set the key.
    entry, _ = await service.create_entry(
        tenant_id=tenant_id,
        slug="looks-curated",
        body="body",
        metadata={"source_kind": "evoila-distilled"},
        actor_sub="admin",
    )
    assert entry.metadata["source_kind"] == "evoila-distilled"


@pytest.mark.asyncio
async def test_create_entry_strips_caller_forged_attribution(stub_embedding: AsyncMock) -> None:
    """Caller-supplied attribution keys are ignored; the OIDC sub wins (#1845).

    An operator cannot forge authorship by smuggling ``created_by_sub``
    through the create body -- the verified ``actor_sub`` is the trust
    boundary.
    """
    tenant_id = uuid.uuid4()
    service = KbService()
    entry, _ = await service.create_entry(
        tenant_id=tenant_id,
        slug="forge-attempt",
        body="body",
        metadata={"created_by_sub": "victim", "last_updated_by_sub": "victim"},
        actor_sub="real-actor",
    )
    assert entry.metadata["created_by_sub"] == "real-actor"
    assert entry.metadata["last_updated_by_sub"] == "real-actor"


@pytest.mark.asyncio
async def test_create_entry_unattributed_leaves_no_attribution(stub_embedding: AsyncMock) -> None:
    """``actor_sub=None`` (unattended re-index) writes no attribution keys (#1845)."""
    tenant_id = uuid.uuid4()
    service = KbService()
    entry, _ = await service.create_entry(
        tenant_id=tenant_id,
        slug="unattributed",
        body="body",
        metadata={"author": "ops"},
    )
    assert "created_by_sub" not in entry.metadata
    assert "last_updated_by_sub" not in entry.metadata
    assert entry.metadata["author"] == "ops"


@pytest.mark.asyncio
async def test_create_entry_rejects_invalid_slug(stub_embedding: AsyncMock) -> None:
    """``create_entry`` calls :func:`validate_slug` before touching the substrate."""
    service = KbService()
    with pytest.raises(InvalidKbSlugError):
        await service.create_entry(
            tenant_id=uuid.uuid4(),
            slug="BadCase",
            body="Body.",
        )
    # The embedding pipeline was never invoked -- validation aborted first.
    assert stub_embedding.call_count == 0


# ---------------------------------------------------------------------------
# delete_entry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_delete_entry_removes_existing_row(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """``delete_entry`` removes; ``get_entry`` returns ``None`` afterwards; returns True."""
    _write(tmp_path / "doomed.md", "About to be deleted.")
    tenant_id = uuid.uuid4()
    service = KbService()
    await service.ingest_directory(tmp_path, tenant_id)

    removed = await service.delete_entry(tenant_id, "doomed")
    assert removed is True
    assert await service.get_entry(tenant_id, "doomed") is None


@pytest.mark.asyncio
async def test_delete_entry_returns_false_for_unknown_slug(
    stub_embedding: AsyncMock,
) -> None:
    """Deleting a slug that doesn't exist returns ``False``."""
    service = KbService()
    assert await service.delete_entry(uuid.uuid4(), "missing-slug") is False


# ---------------------------------------------------------------------------
# search_entries (mocked retrieve)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("kb_plain_sentences_off")
async def test_search_entries_pins_kb_source_and_adapts_hits(
    stub_embedding: AsyncMock,
) -> None:
    """``search_entries`` calls retrieve with ``source='kb'`` and adapts the result shape."""
    tenant_id = uuid.uuid4()
    ts = datetime(2026, 5, 21, 10, 16, 12, tzinfo=UTC)
    fake_hit = RetrievalHit(
        document_id=uuid.uuid4(),
        tenant_id=tenant_id,
        source="kb",
        source_id="example-slug",
        kind="kb-entry",
        body="A" * 500,  # longer than the snippet width to verify truncation
        doc_metadata={"author": "ops"},
        created_at=ts,
        updated_at=ts,
        fused_score=0.5,
        bm25_score=0.3,
        cosine_score=0.7,
        bm25_rank=1,
        cosine_rank=2,
    )

    captured: dict[str, object] = {}

    async def fake_retrieve(**kwargs: object) -> list[RetrievalHit]:
        captured.update(kwargs)
        return [fake_hit]

    service = KbService()
    with patch("meho_backplane.kb.service.retrieve", side_effect=fake_retrieve):
        hits = await service.search_entries(tenant_id, "kubernetes ingress")

    # Pinned to KB source; no kind filter unless caller passes one.
    assert captured["source"] == "kb"
    assert captured["kind"] is None

    assert len(hits) == 1
    hit = hits[0]
    assert hit.slug == "example-slug"
    # Snippet truncated at the documented width with an ellipsis.
    assert len(hit.snippet) < 500
    assert hit.snippet.endswith("…")
    assert hit.bm25_score == 0.3
    assert hit.cosine_rank == 2


@pytest.mark.asyncio
@pytest.mark.usefixtures("kb_plain_sentences_off")
async def test_search_entries_kind_filter_passthrough(
    stub_embedding: AsyncMock,
) -> None:
    """A ``kind`` filter in the ``filters`` dict reaches the retrieve call."""
    captured: dict[str, object] = {}

    async def fake_retrieve(**kwargs: object) -> list[RetrievalHit]:
        captured.update(kwargs)
        return []

    service = KbService()
    with patch("meho_backplane.kb.service.retrieve", side_effect=fake_retrieve):
        await service.search_entries(
            uuid.uuid4(),
            "query",
            filters={"kind": "kb-entry"},
        )
    assert captured["kind"] == "kb-entry"


@pytest.mark.asyncio
@pytest.mark.usefixtures("kb_plain_sentences_off")
async def test_search_entries_short_body_snippet_is_full_body(
    stub_embedding: AsyncMock,
) -> None:
    """When the body fits within the snippet width, snippet == body (no ellipsis)."""
    short = "Just a short body."
    ts = datetime(2026, 5, 21, 10, 16, 12, tzinfo=UTC)
    fake_hit = RetrievalHit(
        document_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        source="kb",
        source_id="short",
        kind="kb-entry",
        body=short,
        doc_metadata={},
        created_at=ts,
        updated_at=ts,
        fused_score=0.1,
        bm25_score=None,
        cosine_score=0.1,
        bm25_rank=None,
        cosine_rank=1,
    )

    async def fake_retrieve(**kwargs: object) -> list[RetrievalHit]:
        return [fake_hit]

    service = KbService()
    with patch("meho_backplane.kb.service.retrieve", side_effect=fake_retrieve):
        hits = await service.search_entries(uuid.uuid4(), "q")
    assert hits[0].snippet == short
    assert not hits[0].snippet.endswith("…")


def _write_header_type_corpus(root: Path) -> None:
    _write(root / "dated.md", "---\nlearned_at: 2026-11-03\nversion: 3.10\n---\nDated.")
    _write(root / "stamped.md", "---\nconfirmed_at: 2026-11-03T10:00:00Z\n---\nStamped.")
    _write(root / "quoted.md", '---\nlearned_at: "2026-11-03"\nversion: "3.10"\n---\nQuoted.')


@pytest.mark.asyncio
async def test_ingest_stores_header_dates_and_versions_as_text(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    """Unquoted header dates and ``3.10`` are stored as text; the dry run agrees."""
    _write_header_type_corpus(tmp_path)
    tenant_id = uuid.uuid4()
    service = KbService()

    dry = await service.ingest_directory(tmp_path, tenant_id, dry_run=True)
    assert (dry.inserted_count, dry.error_count) == (3, 0)

    result = await service.ingest_directory(tmp_path, tenant_id)
    assert (result.inserted_count, result.error_count) == (3, 0)

    # learned_at and confirmed_at are lesson header dates, so they are
    # stored in full ISO form.
    expected = {
        "dated": {"learned_at": "2026-11-03T00:00:00+00:00", "version": "3.10"},
        "stamped": {"confirmed_at": "2026-11-03T10:00:00+00:00"},
        "quoted": {"learned_at": "2026-11-03T00:00:00+00:00", "version": "3.10"},
    }
    for slug, header in expected.items():
        entry = await service.get_entry(tenant_id, slug)
        assert entry is not None
        assert {k: entry.metadata[k] for k in header} == header


@pytest.mark.asyncio
async def test_dry_run_and_real_run_give_the_same_error_for_unstorable_header(
    tmp_path: Path,
    stub_embedding: AsyncMock,
) -> None:
    _write(tmp_path / "bin.md", "---\nblob: !!binary aGk=\n---\nBody.")
    _write(tmp_path / "fine.md", "Plain note.")
    tenant_id = uuid.uuid4()
    service = KbService()

    dry = await service.ingest_directory(tmp_path, tenant_id, dry_run=True)
    real = await service.ingest_directory(tmp_path, tenant_id)
    assert dry.errors == real.errors
    assert len(real.errors) == 1
    assert "bin.md" in real.errors[0]
    assert "'blob'" in real.errors[0]
    assert len(real.errors[0]) < 200
    assert (dry.inserted_count, real.inserted_count) == (1, 1)
