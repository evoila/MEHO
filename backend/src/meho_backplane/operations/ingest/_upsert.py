# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Per-op upsert helpers for the spec-ingestion bulk-upsert pipeline.

Private support module for
:func:`~meho_backplane.operations.ingest.register_ingested.register_ingested_operations`
(G0.7-T2 #403). Split out so the public module stays focused on the
batch-level orchestration (collision detection, connector class
auto-registration, session ownership) while the per-row branches
live here.

The three persistence branches -- skip-re-embed, re-embed, and
first-register -- each have a dedicated helper. Their orchestrator
:func:`_upsert_one_operation` is what
:func:`register_ingested_operations` calls per row in the batch.

Nothing here is part of the public ``meho_backplane.operations.ingest``
surface; the underscore prefix is the contract. v0.2.next refactors
are free to reshape the helpers.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import cast
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations.embed import (
    build_embedding_text,
    compute_embedding_text_hash,
    encode_endpoint_text,
)
from meho_backplane.operations.ingest.catalog import attributes_overlay_for
from meho_backplane.operations.ingest.declared_attributes import AttributesOverlayEntry
from meho_backplane.operations.ingest.exceptions import OpIdCollision
from meho_backplane.operations.ingest.group_attributes import (
    AnswerChange,
    answer_changes,
    apply_overlay,
    clear_attributes,
    lock_group,
    new_delete_decision,
    overlay_names,
    stored_answers,
    unconfirm_group,
)
from meho_backplane.operations.ingest.rules_version import stored_rules_version_for
from meho_backplane.operations.ingest.safety_floors import has_safety_floor
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto, SafetyLevel
from meho_backplane.operations.ingest.spec_address import existing_stored_form
from meho_backplane.operations.op_class_of import SECRET_CLASSES
from meho_backplane.retrieval.embedding import EmbeddingService

_SPEC_TAG_PREFIX = "spec:"

__all__ = [
    "SafetyLevelChange",
    "UpsertContext",
    "build_upsert_context",
    "source_identity",
    "source_of_tags",
    "upsert_one_operation",
    "with_source_marker",
    "without_source_marker",
]


@dataclass(frozen=True, slots=True)
class SafetyLevelChange:
    """A persisted row's ``safety_level`` changed on re-ingest (#2702).

    Captured by :func:`upsert_one_operation` before either existing-row
    update helper overwrites the field, on **both** update paths -- the
    body hash covers embedding text (summary / description / tags), not
    safety metadata, so the skip-re-embed branch can carry a safety
    reclassification just as the re-embed branch can.
    :func:`~meho_backplane.operations.ingest.register_ingested.register_ingested_operations`
    joins these against pinned Sensors and surfaces the enriched result
    on :class:`~meho_backplane.operations.ingest.register_ingested.IngestionResult`.
    """

    op_id: str
    old_safety_level: str
    new_safety_level: str


@dataclass(frozen=True, slots=True)
class UpsertContext:
    """Per-op derived state shared across the upsert branches.

    Bundling the lookup-key components + the precomposed embedding
    text/hash + the spec-tagged ``tags`` list into one frozen dataclass
    keeps each branch helper's signature small (one positional context
    arg) without losing the natural-key coordinates each branch needs
    for its logging / row writes.
    """

    tenant_id: UUID | None
    product: str
    version: str
    impl_id: str
    spec_source: str
    proto: EndpointDescriptorProto
    tags_with_marker: list[str]
    incoming_text: str
    incoming_hash: str
    now: datetime
    overlay: Mapping[tuple[str, str], AttributesOverlayEntry] = field(default_factory=dict)
    replaces: frozenset[str] = frozenset()
    #: The catalog version whose rules hold for *version*
    #: (:mod:`~meho_backplane.operations.ingest.rules_version`); ``None``
    #: when the product has no catalog row, and the rules run under *version*.
    rules_version: str | None = None


def with_source_marker(tags: Sequence[str], spec_source: str) -> list[str]:
    """The tags the row write stores: the parser's tags, then the source marker last."""
    return [*tags, f"{_SPEC_TAG_PREFIX}{spec_source}"]


def without_source_marker(tags: Sequence[str]) -> list[str]:
    """The parser's tags of a stored row: :func:`with_source_marker` undone.

    Only the one marker at the end goes; the parser's tags stay, in order.
    """
    if tags and tags[-1].startswith(_SPEC_TAG_PREFIX):
        return list(tags[:-1])
    return list(tags)


def build_upsert_context(
    *,
    tenant_id: UUID | None,
    product: str,
    version: str,
    impl_id: str,
    spec_source: str,
    proto: EndpointDescriptorProto,
    now: datetime,
    replaces: frozenset[str] = frozenset(),
    rules_version: str | None = None,
) -> UpsertContext:
    """Compose the per-op upsert context from caller args + parser proto.

    The persisted row's ``tags`` value is ``proto.tags`` with the
    synthetic ``f"spec:{spec_source}"`` marker appended -- the helper
    accepts the bare label (``"vcenter.yaml"``) and formats the prefix
    itself per the Task #403 API contract.

    *replaces* holds the earlier sources whose rows this spec may take
    over (:mod:`~meho_backplane.operations.ingest.source_replacement`).
    """
    tags_with_marker = with_source_marker(proto.tags, spec_source)
    incoming_text = build_embedding_text(
        summary=proto.summary or "",
        description=proto.description or "",
        custom_description=None,
        tags=tags_with_marker,
    )
    return UpsertContext(
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        spec_source=spec_source,
        proto=proto,
        tags_with_marker=tags_with_marker,
        incoming_text=incoming_text,
        incoming_hash=compute_embedding_text_hash(incoming_text),
        now=now,
        overlay=attributes_overlay_for(product, rules_version or version),
        replaces=replaces,
        rules_version=rules_version,
    )


def _normalize_spec_source(spec_source: str) -> str:
    """Reduce a ``spec_source`` label to its prefix-free logical identity.

    Cross-call dedup keys on the *logical* spec a row came from, not on
    the exact rendering of its audit label. The catalog shipped-spec
    on-ramp labels its source ``spec:<resource>`` (#1975), so the same
    logical spec can reach the comparison carrying a different number of
    leading ``spec:`` prefixes on each side -- e.g. a persisted marker
    that round-trips ``spec:<resource>`` versus an incoming
    ``spec:<resource>`` re-submission. Stripping the leading ``spec:``
    layers off both sides makes those compare equal (idempotent
    re-ingest) while leaving genuinely distinct sources apart:
    ``file:///a.yaml`` never normalizes onto ``spec:b.yaml``.
    """
    while spec_source.startswith(_SPEC_TAG_PREFIX):
        spec_source = spec_source[len(_SPEC_TAG_PREFIX) :]
    # Compare stored forms: no left-out part of an address is compared as text.
    return existing_stored_form(spec_source)


def _extract_persisted_spec_source(existing: EndpointDescriptor) -> str | None:
    """Recover the ``spec_source`` of an already-persisted row.

    ``build_upsert_context`` appends the synthetic ``f"spec:{spec_source}"``
    marker as the row's **last** tag, so the marker is the authoritative
    record of the source. The parser also persists the raw ``spec_source``
    verbatim as a tag (:func:`parse_openapi`); for a catalog shipped-spec
    source -- already ``spec:<resource>`` -- that verbatim tag is itself
    ``spec:``-prefixed and sits *before* the marker. Scanning from the
    end returns the marker instead of letting the verbatim tag shadow it:
    a first-match scan recovered the verbatim tag's payload, one ``spec:``
    layer short of the real source, so every catalog re-ingest then
    collided with its own rows (#2274). If no ``spec:`` tag is present
    (older rows, hand-edited fixtures) return ``None`` and let the caller
    skip the cross-call check rather than raise a spurious collision.
    """
    return source_of_tags(existing.tags or [])


def source_of_tags(tags: Sequence[str]) -> str | None:
    """The source of a stored row's *tags*: its last ``spec:`` tag, without the prefix."""
    for tag in reversed(tags):
        if tag.startswith(_SPEC_TAG_PREFIX):
            return tag[len(_SPEC_TAG_PREFIX) :]
    return None


def source_identity(spec_source: str) -> str:
    """The one name of a source: ``a.yaml`` and ``spec:a.yaml`` are one source."""
    return _normalize_spec_source(spec_source)


def _check_cross_source_collision(existing: EndpointDescriptor, ctx: UpsertContext) -> None:
    """Raise :exc:`OpIdCollision` when a persisted row came from a *different* spec.

    A row already exists under this ``(product, version, impl_id, op_id)``
    natural key. If a prior ingest wrote it under a different
    ``spec_source``, silently re-embedding would overwrite that spec's
    method / path / summary / schemas with this call's payload -- never
    what the operator wants. Per Task #403 they must instead see a
    structured exception naming both sources so they can rename one
    ``op_id`` or skip the offending spec.

    The equality keys on the *logical* spec identity, not the rendered
    audit label. The catalog shipped-spec on-ramp labels its source
    ``spec:<resource>`` (#1975), so the same spec can reach this guard
    carrying a different number of leading ``spec:`` prefixes on each
    side; :func:`_normalize_spec_source` collapses them so a same-spec
    re-ingest stays a no-op instead of colliding with its own rows
    (#2274). A missing marker (older rows, hand-edited fixtures) skips
    the check. The raised exception carries the *raw* labels for
    diagnostics.

    A row of a source the spec replaces (``ctx.replaces``: the same file
    under another address, or the source a person named) is no clash: the
    import updates it and stores the new address.
    """
    existing_spec_source = _extract_persisted_spec_source(existing)
    if existing_spec_source is None:
        return
    existing_identity = _normalize_spec_source(existing_spec_source)
    if existing_identity == _normalize_spec_source(ctx.spec_source):
        return
    if existing_identity in {_normalize_spec_source(source) for source in ctx.replaces}:
        return
    raise OpIdCollision(
        op_ids=[ctx.proto.op_id],
        product=ctx.product,
        version=ctx.version,
        impl_id=ctx.impl_id,
        existing_spec_source=existing_spec_source,
        incoming_spec_source=ctx.spec_source,
    )


async def _lookup_existing_descriptor(
    session: AsyncSession,
    ctx: UpsertContext,
    *,
    fresh: bool = False,
) -> EndpointDescriptor | None:
    """Find an existing row matching the natural key + tenant partial index.

    The natural key is unique across every ``source_kind``, so this returns
    a typed or composite row too. :func:`upsert_one_operation` updates only
    a row an import made and refuses the operation otherwise. *fresh* reads
    the stored values again.
    """
    stmt = select(EndpointDescriptor).where(
        EndpointDescriptor.product == ctx.product,
        EndpointDescriptor.version == ctx.version,
        EndpointDescriptor.impl_id == ctx.impl_id,
        EndpointDescriptor.op_id == ctx.proto.op_id,
    )
    if ctx.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == ctx.tenant_id)
    if fresh:
        stmt = stmt.execution_options(populate_existing=True)
    return (await session.execute(stmt)).scalar_one_or_none()


async def _lookup_under_group_lock(
    session: AsyncSession,
    ctx: UpsertContext,
) -> EndpointDescriptor | None:
    """Find the existing row, lock its group, then read the row again.

    Every read takes the stored values from the database, also when the
    session already holds the row: the import holds the connector's lock
    (:func:`~.group_attributes.lock_connector_groups`), so the first read
    sees the facts a console step stored for an operation in no group. The
    group is locked before the import writes the row, the same order a
    confirmation takes (:func:`~.group_attributes.confirm_group`), so the
    two never wait for each other in a circle. The second read sees the
    answers a confirmation stored while the import ran.
    """
    existing = await _lookup_existing_descriptor(session, ctx, fresh=True)
    locked: set[UUID] = set()
    while (
        existing is not None
        and existing.source_kind == "ingested"
        and existing.group_id is not None
        and existing.group_id not in locked
    ):
        await lock_group(session, existing.group_id)
        locked.add(existing.group_id)
        existing = await _lookup_existing_descriptor(session, ctx, fresh=True)
    return existing


def _apply_skip_reembed(existing: EndpointDescriptor, ctx: UpsertContext) -> None:
    """Update non-embedding fields on a body-hash-matched row.

    Keep the stored embedding, ``summary`` and ``description``. Write
    the spec's ``tags``: the search text leaves out ``no-trace-body``,
    so a hash match does not prove the stored tags are the spec's tags.

    ``needs_reingest`` is cleared on both existing-row branches (#3102):
    the freshly parsed ``parameter_schema`` just replaced the stored one
    and passed the parser's ``_assert_parameter_schema_standalone`` lint
    by construction, so a same-spec re-ingest is the repair path for a
    row migration ``0076`` flagged. The skip-re-embed branch matters
    here — a byte-identical spec re-ingested through the *fixed* parser
    lands on this branch (unchanged embedding text) yet still carries
    the newly bundled schema.
    """
    _apply_safety_metadata(existing, ctx)
    existing.method = ctx.proto.method
    existing.path = ctx.proto.path
    existing.tags = ctx.tags_with_marker
    existing.parameter_schema = ctx.proto.parameter_schema
    existing.response_schema = ctx.proto.response_schema
    _seed_llm_instructions(existing, ctx)
    existing.needs_reingest = False
    existing.updated_at = ctx.now


def _apply_reembed_update(
    existing: EndpointDescriptor,
    ctx: UpsertContext,
    embedding: list[float],
) -> None:
    """Re-embed path: existing row, embedding text changed.

    Clears ``needs_reingest`` for the same reason as
    :func:`_apply_skip_reembed` — the incoming schema self-resolves by
    construction (#3102).
    """
    _apply_safety_metadata(existing, ctx)
    existing.method = ctx.proto.method
    existing.path = ctx.proto.path
    existing.summary = ctx.proto.summary
    existing.description = ctx.proto.description
    existing.tags = ctx.tags_with_marker
    existing.parameter_schema = ctx.proto.parameter_schema
    existing.response_schema = ctx.proto.response_schema
    _seed_llm_instructions(existing, ctx)
    existing.needs_reingest = False
    existing.embedding = embedding
    existing.updated_at = ctx.now


def _build_new_descriptor(
    ctx: UpsertContext,
    embedding: list[float],
) -> EndpointDescriptor:
    """First-register path: brand-new row populated from the proto."""
    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=ctx.tenant_id,
        product=ctx.product,
        version=ctx.version,
        impl_id=ctx.impl_id,
        op_id=ctx.proto.op_id,
        source_kind="ingested",
        method=ctx.proto.method,
        path=ctx.proto.path,
        handler_ref=None,
        summary=ctx.proto.summary,
        description=ctx.proto.description,
        group_id=None,
        tags=ctx.tags_with_marker,
        parameter_schema=ctx.proto.parameter_schema,
        response_schema=ctx.proto.response_schema,
        llm_instructions=ctx.proto.llm_instructions,
        safety_level=ctx.proto.safety_level,
        requires_approval=ctx.proto.requires_approval,
        op_class=ctx.proto.op_class,
        deletes_at_import=ctx.proto.deletes_at_import,
        rules_version=ctx.rules_version,
        hard_to_undo=None,
        changes_rights=None,
        effect=None,
        deletes=None,
        cannot_be_undone=None,
        runs_caller_code=None,
        turns_off_safeguard=None,
        interrupts_service=None,
        is_enabled=False,
        needs_reingest=False,
        embedding=embedding,
        custom_description=None,
        custom_notes=None,
        created_at=ctx.now,
        updated_at=ctx.now,
    )


def _seed_llm_instructions(existing: EndpointDescriptor, ctx: UpsertContext) -> None:
    """Store a spec correction's ``llm_instructions`` on a row that has none.

    A row that already carries instructions keeps them, so an operator's
    review edit is never replaced by a re-ingest.
    """
    if ctx.proto.llm_instructions is not None and existing.llm_instructions is None:
        existing.llm_instructions = ctx.proto.llm_instructions


def _takes_over(existing: EndpointDescriptor, ctx: UpsertContext) -> bool:
    """True when the import replaces an earlier source.

    The row comes from another source that this file replaces, or the file
    replaces an earlier source (``ctx.replaces``): a repeat of a replacement
    finds the row under the new address already.
    """
    if ctx.replaces:
        return True
    stored = _extract_persisted_spec_source(existing)
    return stored is not None and _normalize_spec_source(stored) != _normalize_spec_source(
        ctx.spec_source
    )


def _keeps_stored_policy(existing: EndpointDescriptor, ctx: UpsertContext) -> bool:
    """Return whether a re-ingest may only raise the stored risk level and approval flag.

    True when a floor governs the operation, when the row has a class
    (the stored class stays when the floor gives none), or when the import
    replaces an earlier source (:func:`_takes_over`), also on a repeat of
    the replacement: the stricter stored policy of such a row must not be
    lowered.
    """
    if existing.op_class is not None or ctx.proto.op_class is not None:
        return True
    if _takes_over(existing, ctx):
        return True
    return has_safety_floor(
        product=ctx.product,
        version=ctx.rules_version or ctx.version,
        impl_id=ctx.impl_id,
        proto=ctx.proto,
    )


def _apply_safety_metadata(existing: EndpointDescriptor, ctx: UpsertContext) -> None:
    """Refresh safety metadata without weakening a connector-owned floor.

    Runs first, while the row holds the ``spec:`` tag of its source, so
    :func:`_keeps_stored_policy` sees the source the row came from.

    A class from the floor is stored. When the floor gives none, the stored
    class stays, like the stored risk level: a re-ingest never weakens a row.
    A stored secret class (``credential_read``, ``credential_write`` or
    ``credential_mint``) is never replaced by another class.

    An imported operation has no ``hard_to_undo``: each re-import clears it.
    Each re-import writes the import's own delete decision and rules version.
    Its nine attributes are kept or cleared by :func:`_apply_attributes`.
    """
    if existing.rules_version is not None:
        # Never overwrite or weaken a row whose stored catalog rules version
        # disappeared from the live catalog (fail closed before modifying it).
        stored_rules_version_for(
            product=existing.product,
            version=existing.version,
            impl_id=existing.impl_id,
            stored=existing.rules_version,
        )
    existing.hard_to_undo = None
    existing.deletes_at_import = ctx.proto.deletes_at_import
    existing.rules_version = ctx.rules_version
    if ctx.proto.op_class is not None and existing.op_class not in SECRET_CLASSES:
        existing.op_class = ctx.proto.op_class
    if not _keeps_stored_policy(existing, ctx):
        existing.safety_level = ctx.proto.safety_level
        existing.requires_approval = ctx.proto.requires_approval
        return
    ranks = {"safe": 0, "caution": 1, "dangerous": 2, "destructive": 3}
    if ranks[existing.safety_level] < ranks[ctx.proto.safety_level]:
        existing.safety_level = ctx.proto.safety_level
    existing.requires_approval = existing.requires_approval or ctx.proto.requires_approval


def _capture_safety_change(
    existing: EndpointDescriptor,
    ctx: UpsertContext,
) -> SafetyLevelChange | None:
    """Record a ``safety_level`` diff before the update helpers overwrite it.

    Runs on both existing-row paths (#2702): the body-hash skip check
    covers only the embedding text, so a spec that reclassifies an op's
    safety without touching its summary / description / tags reaches the
    skip-re-embed branch -- and would previously overwrite the level
    with no trace anywhere.
    """
    incoming_safety: SafetyLevel = ctx.proto.safety_level
    if _keeps_stored_policy(existing, ctx):
        ranks = {"safe": 0, "caution": 1, "dangerous": 2, "destructive": 3}
        if ranks[existing.safety_level] > ranks[incoming_safety]:
            incoming_safety = cast(SafetyLevel, existing.safety_level)
    if existing.safety_level == incoming_safety:
        return None
    return SafetyLevelChange(
        op_id=ctx.proto.op_id,
        old_safety_level=existing.safety_level,
        new_safety_level=incoming_safety,
    )


def _same_shape(existing: EndpointDescriptor, ctx: UpsertContext) -> bool:
    """True when the import brings the same method, path and parameter schema as stored."""
    return (
        existing.method == ctx.proto.method
        and existing.path == ctx.proto.path
        and existing.parameter_schema == ctx.proto.parameter_schema
    )


async def _apply_attributes(
    session: AsyncSession,
    row: EndpointDescriptor,
    ctx: UpsertContext,
    *,
    same_shape: bool,
    before: dict[str, object],
) -> tuple[list[AnswerChange], str | None]:
    """Keep, declare or clear the nine attributes of an imported row.

    A row the pack's ``attributes_overlay`` names gets the overlay's
    attributes. Otherwise a row whose method, path and parameter schema did
    not change keeps the attributes a person confirmed. Any other row gets
    "not declared". When the method, path or parameter schema changed, the
    group is no longer confirmed, also when the overlay names the row: the
    group is confirmed again only when the overlay names every imported
    operation of it (:func:`refresh_group_marks`).

    *before* holds the answers of the row before the import changed it
    (:func:`stored_answers`). Returns each answer of the row that the import
    changed: by the overlay, by clearing a changed row, or by a new credential
    class or caller-address mark from the connector's code. It also returns
    who held the group's mark that this step cleared (``None`` when it
    cleared none). The caller writes them into the audit row of a group a
    person confirmed (:func:`clear_marks_of_changed_answers`).
    """
    cleared_by = None
    if not same_shape and row.group_id is not None:
        cleared_by = await unconfirm_group(session, row.group_id)
    if not apply_overlay(row, ctx.overlay) and not same_shape:
        clear_attributes(row)
    return answer_changes(row, before), cleared_by


def _new_delete_changes(
    row: EndpointDescriptor,
    ctx: UpsertContext,
    decision_before: bool | None,
    before: dict[str, object],
) -> list[AnswerChange]:
    """The change of *row* when the import turned it into a delete against a stored "no".

    *before* holds the answers of the row before the import changed them
    (:func:`stored_answers`), so a row whose facts the import emptied for a
    changed parameter still gives the change.

    A row in a group gets the change, and its group loses a person's mark
    (:func:`new_delete_decision`). A row in no group has no mark: the import
    empties its stored facts, so a person confirms it again, and the change
    goes into one audit row of the import
    (:func:`~meho_backplane.operations.ingest.group_attributes.record_emptied_ungrouped_facts`).
    A row in no group that the pack's overlay names keeps the facts the pack
    declares and gives no change.
    """
    changes = new_delete_decision(row, decision_before, before["deletes"])
    if not changes or row.group_id is not None:
        return changes
    if overlay_names(row, ctx.overlay):
        return []
    clear_attributes(row)
    return changes


async def upsert_one_operation(
    session: AsyncSession,
    ctx: UpsertContext,
    *,
    embedding_service: EmbeddingService | None,
) -> tuple[str, SafetyLevelChange | None, list[AnswerChange], tuple[UUID, str] | None]:
    """Upsert one :class:`EndpointDescriptor` row from a parser proto.

    Returns ``(action, safety_change, answer_changes, cleared_mark)``: *action* is one of
    ``"inserted"`` / ``"updated"`` / ``"skipped"`` / ``"refused"`` so the caller can
    tally the counts for :class:`IngestionResult`; *safety_change* is a
    :class:`SafetyLevelChange` when an existing row's ``safety_level``
    was overwritten with a different value (#2702), ``None`` otherwise
    (first-register rows have no previous value to diff against);
    *answer_changes* lists each stored answer of the row that the import
    changed, and the change of its delete decision from "no" to "yes" when
    the stored answer says it does not delete (for a row in no group this
    change empties its stored facts); *cleared_mark* is
    ``(group_id, confirmed_by)`` when the update
    cleared the mark of the row's group, ``None`` otherwise. The three
    branches (skip-re-embed / re-embed / first-register) live in dedicated
    helpers; this function is the orchestrator that chooses between them.

    ``"refused"`` means a row that no import made (a typed or composite
    operation) already has this natural key. Nothing is written for the
    operation: an import never changes the row of a hand-written operation.
    """
    existing = await _lookup_under_group_lock(session, ctx)

    if existing is not None and existing.source_kind != "ingested":
        return "refused", None, [], None

    if existing is not None:
        # Same-spec re-ingest falls through to the skip-re-embed /
        # re-embed branches below; only a genuine cross-source op_id
        # clash raises (see the helper for the normalization rationale).
        _check_cross_source_collision(existing, ctx)

        # The answers the person saw, before any update below changes them.
        before = stored_answers(existing)
        decision_before = existing.deletes_at_import
        safety_change = _capture_safety_change(existing, ctx)
        same_shape = _same_shape(existing, ctx)

        existing_text = build_embedding_text(
            summary=existing.summary or "",
            description=existing.description or "",
            custom_description=existing.custom_description,
            tags=existing.tags,
        )
        action = "skipped"
        if compute_embedding_text_hash(existing_text) == ctx.incoming_hash:
            _apply_skip_reembed(existing, ctx)
        else:
            embedding = await encode_endpoint_text(ctx.incoming_text, service=embedding_service)
            _apply_reembed_update(existing, ctx, embedding)
            action = "updated"
        group_id = existing.group_id
        answer_changes, cleared_by = await _apply_attributes(
            session, existing, ctx, same_shape=same_shape, before=before
        )
        answer_changes.extend(_new_delete_changes(existing, ctx, decision_before, before))
        await session.flush()
        cleared_mark = None
        if group_id is not None and cleared_by is not None:
            cleared_mark = (group_id, cleared_by)
        return action, safety_change, answer_changes, cleared_mark

    embedding = await encode_endpoint_text(ctx.incoming_text, service=embedding_service)
    descriptor = _build_new_descriptor(ctx, embedding)
    apply_overlay(descriptor, ctx.overlay)
    session.add(descriptor)
    await session.flush()
    return "inserted", None, [], None
