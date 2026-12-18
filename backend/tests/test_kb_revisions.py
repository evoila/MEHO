# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Retained kb revisions through :class:`KbService` (#3753).

Checks that:

* an overwrite keeps the earlier body readable and byte-identical;
* an unchanged body does not add a revision;
* a write that overlaps another write to the same entry never pairs
  the head with a revision of a different body;
* the latest read (``get_entry`` / ``list_entries``) stays the head and
  names its current revision;
* the exact read hides foreign, mismatched and unknown ids;
* delete removes the head and every revision together, and a failed
  delete leaves both readable.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Document, KbRevision
from meho_backplane.kb.revisions import CHUNKER_VERSION, write_entry
from meho_backplane.kb.service import KbService
from meho_backplane.settings import get_settings
from tests._kb_embedding_stub import fake_embedding_service
from tests._kb_ingest_root import use_shared_ingest_root


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("KB_INGEST_ROOT", str(tmp_path))
    use_shared_ingest_root(monkeypatch)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _stub_embedding() -> Iterator[None]:
    fake = fake_embedding_service()
    with patch("meho_backplane.retrieval.indexer.get_embedding_service", return_value=fake):
        yield


async def _revision_count(entry_id: uuid.UUID) -> int:
    async with get_sessionmaker()() as session:
        count = await session.scalar(
            select(func.count()).select_from(KbRevision).where(KbRevision.entry_id == entry_id)
        )
    return int(count or 0)


@pytest.mark.asyncio
async def test_overwrite_keeps_earlier_revision_readable_and_byte_identical() -> None:
    service = KbService()
    tenant = uuid.uuid4()
    first_body = "Restart the pod.\n\nUse `kubectl delete pod` — then wait. ✓"
    first, created = await service.create_entry(tenant, "pod-restart", first_body)
    assert created is True
    assert first.revision_id is not None

    second, _ = await service.create_entry(
        tenant,
        "pod-restart",
        "Use a rollout restart.",
        expected_revision=first.revision_id,
    )
    assert second.id == first.id
    assert second.revision_id is not None
    assert second.revision_id != first.revision_id

    old = await service.get_revision(tenant, first.id, first.revision_id)
    assert old is not None
    assert old.body == first_body
    assert old.body.encode("utf-8") == first_body.encode("utf-8")
    assert old.body_hash == hashlib.sha256(first_body.encode("utf-8")).hexdigest()
    assert old.revision_number == 1
    assert old.origin == "write"
    assert old.slug == "pod-restart"
    assert old.embedding_model == get_settings().retrieval_embedding_model
    assert old.chunker_version == CHUNKER_VERSION
    assert old.provenance.state == "recorded"
    assert old.provenance.source_kind == "direct"

    new = await service.get_revision(tenant, second.id, second.revision_id)
    assert new is not None
    assert new.revision_number == 2
    assert new.body == "Use a rollout restart."


@pytest.mark.asyncio
async def test_latest_reads_stay_on_the_head_and_name_its_revision() -> None:
    service = KbService()
    tenant = uuid.uuid4()
    old, _ = await service.create_entry(tenant, "dns-check", "old body")
    latest, _ = await service.create_entry(
        tenant, "dns-check", "new body", expected_revision=old.revision_id
    )

    shown = await service.get_entry(tenant, "dns-check")
    assert shown is not None
    assert shown.body == "new body"
    assert shown.revision_id == latest.revision_id

    listed = await service.list_entries(tenant)
    assert [(e.slug, e.revision_id) for e in listed] == [("dns-check", latest.revision_id)]


@pytest.mark.asyncio
async def test_unchanged_body_and_metadata_reuse_the_current_revision() -> None:
    service = KbService()
    tenant = uuid.uuid4()
    first, _ = await service.create_entry(tenant, "same-body", "body", {"tag": "x"})
    again, _ = await service.create_entry(
        tenant, "same-body", "body", {"tag": "x"}, expected_revision=first.revision_id
    )
    assert again.revision_id == first.revision_id
    assert await _revision_count(first.id) == 1


@pytest.mark.asyncio
async def test_metadata_change_alone_adds_a_revision_that_keeps_the_metadata() -> None:
    service = KbService()
    tenant = uuid.uuid4()
    first, _ = await service.create_entry(tenant, "header-only", "body", {"tag": "x"})
    second, _ = await service.create_entry(
        tenant, "header-only", "body", {"tag": "y"}, expected_revision=first.revision_id
    )
    assert second.revision_id != first.revision_id
    assert second.body == first.body
    assert await _revision_count(first.id) == 2
    async with get_sessionmaker()() as session:
        stored = {
            row.id: row.entry_metadata
            for row in await session.scalars(
                select(KbRevision).where(KbRevision.entry_id == first.id)
            )
        }
    assert stored[first.revision_id]["tag"] == "x"  # type: ignore[index]
    assert stored[second.revision_id]["tag"] == "y"  # type: ignore[index]


@pytest.mark.parametrize(
    ("old_meta", "new_meta", "changed_key"),
    [
        pytest.param({"tag": "x"}, {"tag": "x", "note": None}, "note", id="key-added-with-null"),
        pytest.param({"tag": "x", "note": None}, {"tag": "x"}, "note", id="key-removed-with-null"),
        pytest.param({"flag": False}, {"flag": 0}, "flag", id="false-becomes-zero"),
    ],
)
@pytest.mark.asyncio
async def test_small_metadata_change_adds_a_revision_and_makes_the_old_one_stale(
    old_meta: dict[str, Any], new_meta: dict[str, Any], changed_key: str
) -> None:
    """A null key or a type change is a change: a later write from the old revision is refused."""
    from meho_backplane.kb.stale_revision import KbStaleRevisionError

    service = KbService()
    tenant = uuid.uuid4()
    first, _ = await service.create_entry(tenant, "small-change", "body", old_meta)
    second, _ = await service.create_entry(
        tenant, "small-change", "body", new_meta, expected_revision=first.revision_id
    )
    assert second.revision_id != first.revision_id
    assert await _revision_count(first.id) == 2

    with pytest.raises(KbStaleRevisionError) as info:
        await service.create_entry(
            tenant, "small-change", "body", old_meta, expected_revision=first.revision_id
        )

    assert info.value.detail.cause == "stale"
    assert info.value.detail.current_revision_id == second.revision_id
    assert info.value.detail.changed_metadata_keys == [changed_key]
    assert await _revision_count(first.id) == 2


@pytest.mark.asyncio
async def test_overlapping_writes_keep_head_and_returned_revision_in_step() -> None:
    """An unchanged-body write that read the head before another write changed it.

    The first write is paused after it read body ``A`` and before it
    writes anything. A second write then stores body ``B`` and commits.
    When the first write resumes, it must not store its stale ``A`` as
    a revision of a head that holds ``B``. It runs again against the
    current head, so head and returned revision both say ``A``.
    """
    service = KbService()
    tenant = uuid.uuid4()
    first, _ = await service.create_entry(tenant, "overlap", "A")

    first_flush_reached = asyncio.Event()
    release_first_flush = asyncio.Event()
    real_flush = AsyncSession.flush
    flushes = 0

    async def gated_flush(self: AsyncSession, *args: Any, **kwargs: Any) -> None:
        nonlocal flushes
        flushes += 1
        if flushes == 1:
            first_flush_reached.set()
            await asyncio.wait_for(release_first_flush.wait(), timeout=10)
        await real_flush(self, *args, **kwargs)

    with patch.object(AsyncSession, "flush", gated_flush):
        stale = asyncio.create_task(
            write_entry(
                tenant_id=tenant,
                slug="overlap",
                body="A",
                metadata_for=lambda _existing: {"tag": "late"},
            )
        )
        await asyncio.wait_for(first_flush_reached.wait(), timeout=10)
        other, _ = await service.create_entry(
            tenant, "overlap", "B", expected_revision=first.revision_id
        )
        release_first_flush.set()
        resumed_doc, resumed_revision_id, _ = await asyncio.wait_for(stale, timeout=10)

    head = await service.get_entry(tenant, "overlap")
    assert head is not None
    assert head.body == "A"
    assert head.metadata["tag"] == "late"
    assert resumed_doc.body == "A"
    assert head.revision_id == resumed_revision_id

    current = await service.get_revision(tenant, head.id, resumed_revision_id)
    assert current is not None
    assert current.body == head.body
    assert current.revision_number == 3

    assert other.revision_id is not None
    kept = await service.get_revision(tenant, first.id, other.revision_id)
    assert kept is not None
    assert kept.body == "B"
    assert kept.revision_number == 2
    assert await _revision_count(first.id) == 3


@pytest.mark.asyncio
async def test_returning_to_an_old_body_adds_a_new_revision() -> None:
    service = KbService()
    tenant = uuid.uuid4()
    one, _ = await service.create_entry(tenant, "flip", "A")
    two, _ = await service.create_entry(tenant, "flip", "B", expected_revision=one.revision_id)
    three, _ = await service.create_entry(tenant, "flip", "A", expected_revision=two.revision_id)
    assert three.revision_id != one.revision_id
    assert three.revision_id is not None
    revision = await service.get_revision(tenant, three.id, three.revision_id)
    assert revision is not None
    assert revision.revision_number == 3


@pytest.mark.asyncio
async def test_directory_ingest_stores_revisions_with_directory_provenance(
    tmp_path: Path,
) -> None:
    service = KbService()
    tenant = uuid.uuid4()
    corpus = tmp_path / "kb"
    corpus.mkdir()
    (corpus / "vpn-reset.md").write_text("first", encoding="utf-8")
    await service.ingest_directory(corpus, tenant)
    first = await service.get_entry(tenant, "vpn-reset")
    assert first is not None
    assert first.revision_id is not None

    await service.ingest_directory(corpus, tenant)
    assert await _revision_count(first.id) == 1

    (corpus / "vpn-reset.md").write_text("second", encoding="utf-8")
    await service.ingest_directory(corpus, tenant)
    assert await _revision_count(first.id) == 2

    old = await service.get_revision(tenant, first.id, first.revision_id)
    assert old is not None
    assert old.body == "first"
    assert old.provenance.source_kind == "directory"
    assert old.provenance.relative_path == "vpn-reset.md"


@pytest.mark.asyncio
async def test_exact_read_hides_foreign_mismatched_and_unknown_ids() -> None:
    service = KbService()
    tenant = uuid.uuid4()
    other_tenant = uuid.uuid4()
    entry, _ = await service.create_entry(tenant, "owned", "body")
    other, _ = await service.create_entry(tenant, "other", "other body")
    assert entry.revision_id is not None
    assert other.revision_id is not None

    assert await service.get_revision(other_tenant, entry.id, entry.revision_id) is None
    assert await service.get_revision(tenant, other.id, entry.revision_id) is None
    assert await service.get_revision(tenant, entry.id, uuid.uuid4()) is None
    assert await service.get_revision(tenant, uuid.uuid4(), entry.revision_id) is None


@pytest.mark.asyncio
async def test_delete_removes_head_and_every_revision() -> None:
    service = KbService()
    tenant = uuid.uuid4()
    first, _ = await service.create_entry(tenant, "to-delete", "v1")
    second, _ = await service.create_entry(
        tenant, "to-delete", "v2", expected_revision=first.revision_id
    )
    keep, _ = await service.create_entry(tenant, "to-keep", "stays")
    assert first.revision_id is not None
    assert second.revision_id is not None

    assert await service.delete_entry(tenant, "to-delete") is True

    assert await service.get_entry(tenant, "to-delete") is None
    assert await service.get_revision(tenant, first.id, first.revision_id) is None
    assert await service.get_revision(tenant, second.id, second.revision_id) is None
    assert await _revision_count(first.id) == 0
    async with get_sessionmaker()() as session:
        assert await session.get(Document, first.id) is None
    assert await _revision_count(keep.id) == 1

    # A new entry with the same slug starts a fresh history.
    reborn, _ = await service.create_entry(tenant, "to-delete", "v1")
    assert reborn.id != first.id
    assert reborn.revision_id is not None
    revision = await service.get_revision(tenant, reborn.id, reborn.revision_id)
    assert revision is not None
    assert revision.revision_number == 1


@pytest.mark.asyncio
async def test_failed_delete_leaves_head_and_revisions_readable() -> None:
    service = KbService()
    tenant = uuid.uuid4()
    entry, _ = await service.create_entry(tenant, "kept-on-error", "body")
    assert entry.revision_id is not None

    with (
        patch.object(AsyncSession, "commit", AsyncMock(side_effect=RuntimeError("db down"))),
        pytest.raises(RuntimeError, match="db down"),
    ):
        await service.delete_entry(tenant, "kept-on-error")

    assert await service.get_entry(tenant, "kept-on-error") is not None
    assert await service.get_revision(tenant, entry.id, entry.revision_id) is not None


@pytest.mark.asyncio
async def test_overlapping_update_from_an_old_revision_is_refused() -> None:
    """Two writers read the same revision: the first wins, the second is refused."""
    from meho_backplane.kb.stale_revision import KbStaleRevisionError

    service = KbService()
    tenant = uuid.uuid4()
    first, _ = await service.create_entry(tenant, "race", "A")
    winner, _ = await service.create_entry(tenant, "race", "B", expected_revision=first.revision_id)

    with pytest.raises(KbStaleRevisionError) as info:
        await service.create_entry(tenant, "race", "C", expected_revision=first.revision_id)

    assert info.value.detail.cause == "stale"
    assert info.value.detail.current_revision_id == winner.revision_id
    assert info.value.detail.current_revision_number == 2
    assert info.value.detail.body_diff is not None
    assert "+B" in info.value.detail.body_diff
    head = await service.get_entry(tenant, "race")
    assert head is not None
    assert head.body == "B"
    assert await _revision_count(first.id) == 2
