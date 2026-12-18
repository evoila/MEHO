# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Store the nine attributes of imported operations, one group at a time.

An imported operation has no attributes in code. A person confirms them per
group (:func:`confirm_group`), or a connector pack declares them in the
``attributes_overlay`` of its catalog row (:func:`apply_overlay`). The group
then records who confirmed it and when
(:attr:`~meho_backplane.db.models.OperationGroup.attributes_confirmed_by`,
:attr:`~meho_backplane.db.models.OperationGroup.attributes_confirmed_at`).

The credential class and the caller-address mark of an imported operation come
from the connector's code and its spec corrections (the floors). They are
stored in the op class and the parameter schema, which decisions read today.
So a confirmation never changes them: the answer for these two must be what
the floors set, and a different answer is refused with the op id.

No decision reads the two group columns.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID

import structlog
from sqlalchemy import and_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import AuditEventClass, EndpointDescriptor, OperationGroup
from meho_backplane.operations.ingest._internals import write_audit_row
from meho_backplane.operations.ingest.connector_op_classes import lock_connector_op_classes
from meho_backplane.operations.ingest.declared_attributes import (
    AttributesOverlayEntry,
    DeclaredAttributes,
)

if TYPE_CHECKING:
    from meho_backplane.operations.attribute_rules import OperationFacts

# The rule table and the suggestion are imported inside the functions:
# ``attribute_rules`` imports the ingest package, whose import loads this
# module through the pipeline and the upsert.

_log = structlog.get_logger(__name__)

__all__ = [
    "DELETE_DECISION_FACT",
    "OP_CONFIRM_GROUP_ATTRIBUTES",
    "OP_IMPORT_CHANGED_CONFIRMED_ANSWERS",
    "STORED_ANSWERS",
    "AnswerChange",
    "AttributesNotConfirmableError",
    "ConfirmNeedsPersonError",
    "ConfirmNeedsTenantAdminError",
    "GroupConfirmation",
    "ImportNeedsOperatorError",
    "answer_changes",
    "apply_overlay",
    "clear_attributes",
    "clear_marks_of_changed_answers",
    "confirm_group",
    "facts_from_declared",
    "hidden_row_count",
    "hidden_rows_reason",
    "imported_rows",
    "lock_connector_groups",
    "lock_group",
    "new_delete_decision",
    "not_confirmable_reason",
    "overlay_names",
    "pack_confirmer",
    "person_marks",
    "record_emptied_ungrouped_facts",
    "refresh_group_marks",
    "refuse_hidden_rows",
    "refuse_unknown_deletes",
    "stored_answers",
    "unconfirm_group",
    "unknown_delete_op_ids",
]


#: The audit op id of a confirmed group.
OP_CONFIRM_GROUP_ATTRIBUTES = "meho_connector_confirm_group_attributes"

#: The audit op id of an import that changed a person's confirmed answers.
OP_IMPORT_CHANGED_CONFIRMED_ANSWERS = "meho_connector_import_changed_confirmed_answers"

#: The fact name, in that audit row, of an operation the import turned into a delete.
DELETE_DECISION_FACT = "deletes_at_import"


@dataclass(frozen=True)
class GroupConfirmation:
    """What a confirmation stored: how many operations, by whom, when."""

    operations_confirmed: int
    confirmed_by: str
    confirmed_at: datetime


@dataclass(frozen=True)
class AnswerChange:
    """One answer of an imported row that an import changed.

    *group_id* is ``None`` for a row in no group.
    """

    group_id: UUID | None
    op_id: str
    fact: str
    value_before: object
    value_after: object


class AttributesNotConfirmableError(ValueError):
    """A confirmation or an overlay entry cannot be stored. Nothing is written."""

    def __init__(self, message: str, *, op_id: str | None = None) -> None:
        super().__init__(message)
        self.op_id = op_id


class ImportNeedsOperatorError(RuntimeError):
    """An import must change confirmed answers but has no operator for the audit row.

    *group_key* names the group whose mark the import must clear, or is
    ``None`` when the import must empty the facts of operations in no group.
    """

    def __init__(self, group_key: str | None) -> None:
        where = (
            "of imported operations in no group" if group_key is None else f"of group {group_key!r}"
        )
        super().__init__(
            f"the import changes confirmed answers {where} and needs the "
            "operator who runs it for the audit row."
        )
        self.group_key = group_key


class ConfirmNeedsTenantAdminError(Exception):
    """A person who is not an Admin of the tenant tried to confirm a group of a tenant import."""

    def __init__(self) -> None:
        super().__init__(
            "confirming a group of a tenant import needs the Admin role in that tenant."
        )


class ConfirmNeedsPersonError(Exception):
    """An agent, service or runner login tried to confirm groups."""

    def __init__(self) -> None:
        super().__init__(
            "a person confirms the attributes of a group. Sign in to the console as yourself."
        )


def pack_confirmer(product: str, version: str) -> str:
    """The ``attributes_confirmed_by`` value of a group a pack's catalog row confirmed."""
    return f"pack:{product}/{version}"


def facts_from_declared(declared: DeclaredAttributes) -> OperationFacts:
    """Turn a declared answer into :class:`OperationFacts`."""
    from meho_backplane.operations.attribute_rules import OperationFacts

    return OperationFacts(
        effect=declared.effect,
        credential=declared.credential or "none",
        changes_rights=declared.changes_rights,
        caller_address=declared.caller_address,
        cannot_be_undone=declared.cannot_be_undone,
        runs_caller_code=declared.runs_caller_code,
        turns_off_safeguard=declared.turns_off_safeguard,
        interrupts_service=declared.interrupts_service,
        deletes=declared.deletes,
    )


def _check_floor_answer(row: EndpointDescriptor, facts: OperationFacts) -> None:
    from meho_backplane.operations.ingest.attribute_suggestion import floor_marks_of

    floors = floor_marks_of(row)
    credential = None if facts.credential == "none" else facts.credential
    if credential != floors.credential or facts.caller_address != floors.caller_address:
        raise AttributesNotConfirmableError(
            f"operation {row.op_id!r}: the credential class and the caller-address mark come "
            "from the connector's code and its spec corrections, so the answer must be "
            f"credential={floors.credential!r}, caller_address={floors.caller_address!r}.",
            op_id=row.op_id,
        )


def _facts_values(facts: OperationFacts) -> dict[str, object]:
    return {
        "effect": facts.effect,
        "changes_rights": facts.changes_rights,
        "cannot_be_undone": facts.cannot_be_undone,
        "runs_caller_code": facts.runs_caller_code,
        "turns_off_safeguard": facts.turns_off_safeguard,
        "interrupts_service": facts.interrupts_service,
        "deletes": facts.deletes,
    }


def _write_facts(row: EndpointDescriptor, facts: OperationFacts) -> None:
    for name, value in _facts_values(facts).items():
        setattr(row, name, value)


def clear_attributes(row: EndpointDescriptor) -> None:
    """Set the stored attributes of an imported row to "not declared"."""
    row.effect = None
    row.changes_rights = None
    row.cannot_be_undone = None
    row.runs_caller_code = None
    row.turns_off_safeguard = None
    row.interrupts_service = None
    row.deletes = None


#: The seven answers a confirmation stores on an imported row.
STORED_ANSWERS = (
    "effect",
    "changes_rights",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "deletes",
)


def stored_answers(row: EndpointDescriptor) -> dict[str, object]:
    """The nine answers of *row* a person confirms, by fact name.

    Seven are stored on the row. The credential class and the caller-address
    mark come from the connector's code and its spec corrections (the floors).
    """
    from meho_backplane.operations.ingest.attribute_suggestion import floor_marks_of

    floors = floor_marks_of(row)
    answers: dict[str, object] = {name: getattr(row, name) for name in STORED_ANSWERS}
    answers["credential"] = floors.credential
    answers["caller_address"] = floors.caller_address
    return answers


def answer_changes(row: EndpointDescriptor, before: Mapping[str, object]) -> list[AnswerChange]:
    """List each of the nine answers of *row* that differs from *before*.

    *before* is :func:`stored_answers` of the row before the import changed
    it. This is the one comparison of an import: a change of any answer
    clears the mark of a group a person confirmed. A row with no group gives
    no change to report.
    """
    if row.group_id is None:
        return []
    after = stored_answers(row)
    return [
        AnswerChange(
            group_id=row.group_id,
            op_id=row.op_id,
            fact=name,
            value_before=before[name],
            value_after=value,
        )
        for name, value in after.items()
        if value != before[name]
    ]


def new_delete_decision(
    row: EndpointDescriptor, decision_before: bool | None, deletes_before: object
) -> list[AnswerChange]:
    """The change of *row* when the import turned it into a delete against a stored "no".

    *decision_before* is the import's delete decision stored on *row* before
    this import wrote it, and *deletes_before* is the stored answer "deletes"
    of *row* before this import changed it (:func:`stored_answers`). There is
    a change only when that decision was "no", the new one is "yes", and the
    stored answer said the row does not delete. The import may have emptied
    the answer already (a changed parameter): the change is there all the
    same. A decision that was "yes" already, or that was not stored (a row
    imported with an earlier release), gives no change: a person who
    answered after that import keeps their answer. Like
    :func:`answer_changes`, the change clears the mark of a group a person
    confirmed (:func:`clear_marks_of_changed_answers`). For a row in no group
    the change has no group id: the import empties the stored facts of the
    row (:func:`record_emptied_ungrouped_facts`).
    """
    if decision_before is not False:
        return []
    if row.deletes_at_import is not True or deletes_before is not False:
        return []
    return [
        AnswerChange(
            group_id=row.group_id,
            op_id=row.op_id,
            fact=DELETE_DECISION_FACT,
            value_before=False,
            value_after=True,
        )
    ]


def _overlay_key(row: EndpointDescriptor) -> tuple[str, str]:
    return ((row.method or "").upper(), row.path or "")


def overlay_names(
    row: EndpointDescriptor, overlay: Mapping[tuple[str, str], AttributesOverlayEntry]
) -> bool:
    """True when the pack's overlay declares the attributes of *row*."""
    return _overlay_key(row) in overlay


def apply_overlay(
    row: EndpointDescriptor, overlay: Mapping[tuple[str, str], AttributesOverlayEntry]
) -> bool:
    """Store the attributes the overlay declares for *row*. True when it names the row.

    Raises :class:`AttributesNotConfirmableError` when the entry's credential
    class or caller-address mark is not what the floors of the row set.
    """
    entry = overlay.get(_overlay_key(row))
    if entry is None:
        return False
    facts = facts_from_declared(entry)
    _check_floor_answer(row, facts)
    _write_facts(row, facts)
    return True


#: How many op ids a refusal for unknown delete answers names.
_SHOWN_OP_IDS = 10


def unknown_delete_op_ids(suggested: Iterable[tuple[str, OperationFacts]]) -> list[str]:
    """The op ids of *suggested* whose suggestion has no answer for "deletes".

    *suggested* pairs an op id with its suggestion
    (:func:`~meho_backplane.operations.ingest.attribute_suggestion.suggestion_for`).
    """
    return [op_id for op_id, facts in suggested if facts.deletes is None]


def refuse_unknown_deletes(
    suggested: Iterable[tuple[str, OperationFacts]], *, group_key: str | None = None
) -> None:
    """Refuse a confirmation "as suggested" when a suggestion has no delete answer.

    The text says how many operations have no answer, names the first ten,
    and gives the two ways out. *group_key* names the group, for a step that
    confirms many groups.
    """
    unknown = unknown_delete_op_ids(suggested)
    if not unknown:
        return
    count = len(unknown)
    shown = ", ".join(unknown[:_SHOWN_OP_IDS])
    if count > _SHOWN_OP_IDS:
        shown += f" and {count - _SHOWN_OP_IDS} more"
    where = "" if group_key is None else f" of group {group_key!r}"
    raise AttributesNotConfirmableError(
        f"MEHO does not know whether {count} operation{'' if count == 1 else 's'}{where} "
        "delete, because they were imported before MEHO stored the import's delete "
        f"decision: {shown}. Import the API file again, then confirm the group as "
        "suggested, or send explicit answers for the group. Nothing was stored.",
        op_id=unknown[0],
    )


def hidden_rows_reason(count: int) -> str:
    """Why a group with *count* imported operations of a missing package cannot be confirmed."""
    one = count == 1
    return (
        f"{count} operation{'' if one else 's'} of this group "
        f"{'belongs' if one else 'belong'} to a connector package that is not installed, "
        "so the group cannot be confirmed. "
        "Install the missing package, or remove the import."
    )


def not_confirmable_reason(hidden: int, unknown_deletes: int) -> str | None:
    """Why a group cannot be confirmed "as suggested", in one sentence; ``None`` when it can.

    *hidden* counts its imported operations of a connector package that is
    not installed; *unknown_deletes* counts its imported operations whose
    suggestion has no delete answer. The missing package comes first, like
    the refusal of the confirm step.
    """
    if hidden:
        return hidden_rows_reason(hidden)
    if unknown_deletes:
        return (
            "Needs a new import of the API file, or your own answers: MEHO does not "
            f"know whether {unknown_deletes} operation{'' if unknown_deletes == 1 else 's'} delete."
        )
    return None


def refuse_hidden_rows(group_key: str, hidden: int) -> None:
    """Refuse, by name, a group with *hidden* imported operations of a missing package."""
    if hidden:
        raise AttributesNotConfirmableError(
            f"group {group_key!r}: {hidden_rows_reason(hidden)} Nothing was stored."
        )


async def hidden_row_count(session: AsyncSession, group: OperationGroup) -> int:
    """How many imported rows of *group* belong to a connector package that is not installed.

    These are the rows the clauses of the list read leave out
    (:func:`~meho_backplane.operations.ingest.imported_groups.listed_imported_row_clauses`).
    """
    from meho_backplane.operations.ingest.imported_groups import listed_imported_row_clauses

    stmt = select(and_(*listed_imported_row_clauses())).where(
        EndpointDescriptor.group_id == group.id,
        EndpointDescriptor.source_kind == "ingested",
        EndpointDescriptor.tenant_id.is_(None)
        if group.tenant_id is None
        else EndpointDescriptor.tenant_id == group.tenant_id,
    )
    return sum(1 for shown in (await session.execute(stmt)).scalars() if not shown)


def _resolve_answers(
    rows: Sequence[EndpointDescriptor],
    answers: Mapping[str, DeclaredAttributes] | None,
) -> list[tuple[EndpointDescriptor, OperationFacts]]:
    """Pair each row with its answer. Refuse the whole request on any gap."""
    from meho_backplane.operations.ingest.attribute_suggestion import suggestion_for

    if answers is None:
        paired = [(row, suggestion_for(row)) for row in rows]
        refuse_unknown_deletes([(row.op_id, facts) for row, facts in paired])
        return paired
    by_op_id = {row.op_id: row for row in rows}
    unknown = sorted(set(answers) - set(by_op_id))
    if unknown:
        raise AttributesNotConfirmableError(
            f"operation {unknown[0]!r} is not an imported operation of this group.",
            op_id=unknown[0],
        )
    missing = sorted(set(by_op_id) - set(answers))
    if missing:
        raise AttributesNotConfirmableError(
            f"operation {missing[0]!r} of this group has no answer. Send all nine attributes "
            "for every imported operation of the group.",
            op_id=missing[0],
        )
    paired = [(row, facts_from_declared(answers[row.op_id])) for row in rows]
    for row, facts in paired:
        _check_floor_answer(row, facts)
    return paired


async def imported_rows(
    session: AsyncSession, group: OperationGroup, *, fresh: bool = False
) -> list[EndpointDescriptor]:
    """The imported rows of *group*. *fresh* reads their stored values again."""
    stmt = (
        select(EndpointDescriptor)
        .where(
            EndpointDescriptor.group_id == group.id,
            EndpointDescriptor.source_kind == "ingested",
        )
        .order_by(EndpointDescriptor.op_id)
    )
    if group.tenant_id is None:
        stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
    else:
        stmt = stmt.where(EndpointDescriptor.tenant_id == group.tenant_id)
    if fresh:
        stmt = stmt.execution_options(populate_existing=True)
    return list((await session.execute(stmt)).scalars())


async def lock_group(session: AsyncSession, group_id: UUID) -> None:
    """Lock the row of the group *group_id* until the transaction ends.

    Every step that writes a group's mark or the answers of its operations
    takes this lock first, before it writes an operation row of the group.
    One lock order means an import and a confirmation never wait for each
    other in a circle. On SQLite the call does nothing.
    """
    await session.execute(
        select(OperationGroup.id).where(OperationGroup.id == group_id).with_for_update()
    )


async def lock_connector_groups(
    session: AsyncSession,
    *,
    product: str,
    version: str,
    impl_id: str,
    tenant_id: UUID | None,
) -> None:
    """Lock the connector, then every group of the connector, in the order of the group id.

    The connector's lock is the one an import takes first
    (:func:`~meho_backplane.operations.ingest.connector_op_classes.lock_connector_op_classes`).
    It holds also when the connector has no group, so a console step that
    confirms the operations in no group reads their stored facts only after
    an import that runs has committed, and an import reads them only after
    such a step has committed. An import takes these locks before it writes
    its first row. Every later group lock of the import is then a lock it
    already holds, so two imports, an import and a confirmation, and an
    import and a grouping step never wait for each other in a circle. On
    SQLite the call does nothing.
    """
    await lock_connector_op_classes(session, product=product, impl_id=impl_id)
    await session.execute(
        select(OperationGroup.id)
        .where(
            OperationGroup.product == product,
            OperationGroup.version == version,
            OperationGroup.impl_id == impl_id,
            OperationGroup.tenant_id.is_(None)
            if tenant_id is None
            else OperationGroup.tenant_id == tenant_id,
        )
        .order_by(OperationGroup.id)
        .with_for_update()
    )


async def confirm_group(
    session: AsyncSession,
    group: OperationGroup,
    *,
    confirmed_by: str,
    now: datetime,
    answers: Mapping[str, DeclaredAttributes] | None,
) -> int:
    """Store the nine attributes of every imported operation of *group*.

    A group with an imported operation of a connector package that is not
    installed is refused by name (:func:`refuse_hidden_rows`), for suggested
    and for explicit answers, as the first check.
    *answers* ``None`` stores the suggestion of each operation; it is refused
    when the suggestion of one of them has no answer for "deletes"
    (:func:`~meho_backplane.operations.ingest.attribute_suggestion.import_delete_decision`).
    Otherwise it
    must hold one answer per imported operation of the group, by op id. Every
    check runs before the first write, so a refusal writes nothing. Returns
    the number of operations confirmed. The caller commits.

    Two confirmations of one group never mix: the group row is locked
    first, and each row gets all of its attributes written, also the ones
    that did not change. So the group holds one person's answers.
    """
    await lock_group(session, group.id)
    rows = await imported_rows(session, group, fresh=True)
    if not rows:
        raise AttributesNotConfirmableError("the group has no imported operation to confirm.")
    refuse_hidden_rows(group.group_key, await hidden_row_count(session, group))
    for row, facts in _resolve_answers(rows, answers):
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.id == row.id)
            .values(**_facts_values(facts))
        )
    await session.execute(
        update(OperationGroup)
        .where(OperationGroup.id == group.id)
        .values(attributes_confirmed_by=confirmed_by, attributes_confirmed_at=now)
    )
    return len(rows)


async def unconfirm_group(session: AsyncSession, group_id: UUID) -> str | None:
    """Clear the confirmation of the group *group_id*.

    Returns who held the mark it cleared, or ``None`` when the group had none.
    The read and the clearing are one step: the read locks the group row.
    """
    held: str | None = await session.scalar(
        select(OperationGroup.attributes_confirmed_by)
        .where(OperationGroup.id == group_id)
        .with_for_update()
    )
    await session.execute(
        update(OperationGroup)
        .where(OperationGroup.id == group_id)
        .values(attributes_confirmed_by=None, attributes_confirmed_at=None)
    )
    return held


async def person_marks(
    session: AsyncSession,
    *,
    product: str,
    version: str,
    impl_id: str,
    tenant_id: UUID | None,
) -> dict[UUID, tuple[str, str]]:
    """The groups of the connector a person confirmed: ``{id: (group_key, confirmed_by)}``.

    A group the pack confirmed is left out. The import reads these marks
    before it writes the first row, so it still knows them after a row
    update has cleared one.
    """
    stmt = select(
        OperationGroup.id, OperationGroup.group_key, OperationGroup.attributes_confirmed_by
    ).where(
        OperationGroup.product == product,
        OperationGroup.version == version,
        OperationGroup.impl_id == impl_id,
        OperationGroup.attributes_confirmed_by.is_not(None),
        OperationGroup.attributes_confirmed_by != pack_confirmer(product, version),
        OperationGroup.tenant_id.is_(None)
        if tenant_id is None
        else OperationGroup.tenant_id == tenant_id,
    )
    return {
        group_id: (group_key, confirmed_by)
        for group_id, group_key, confirmed_by in (await session.execute(stmt)).all()
        if confirmed_by is not None
    }


async def _write_cleared_mark_audit(
    session: AsyncSession,
    *,
    connector_id: str,
    group_id: UUID,
    group_key: str,
    confirmed_by: str,
    changes: list[dict[str, object]],
    operator_sub: str,
    operator_tenant_id: UUID,
) -> None:
    """Write the audit row of one group whose person's mark the import cleared or replaced."""
    _log.warning(
        "ingest_cleared_confirmed_group_mark",
        connector_id=connector_id,
        group_key=group_key,
        changed_count=len(changes),
    )
    await write_audit_row(
        session,
        operator_sub=operator_sub,
        operator_tenant_id=operator_tenant_id,
        op_id=OP_IMPORT_CHANGED_CONFIRMED_ANSWERS,
        event_class=AuditEventClass.CONFIG_CHANGE,
        payload={
            "connector_id": connector_id,
            "group_id": str(group_id),
            "group_key": group_key,
            "cleared_confirmed_by": confirmed_by,
            "mark_cleared": True,
            "changes": changes,
        },
    )


async def clear_marks_of_changed_answers(
    session: AsyncSession,
    changes: Sequence[AnswerChange],
    *,
    marks_before: Mapping[UUID, tuple[str, str]],
    marks_cleared: Mapping[UUID, str] | None = None,
    pack_confirmer_id: str,
    connector_id: str,
    operator_sub: str | None,
    operator_tenant_id: UUID | None,
) -> None:
    """Clear the mark of each group whose confirmed answers the import changed.

    A group names a person only for answers that this person gave.
    *marks_before* holds the marks persons had on the connector's groups
    before the import wrote its first row (:func:`person_marks`).
    *marks_cleared* holds who held the mark of each group that a changed
    operation cleared while the import wrote its rows (``{id: confirmed_by}``).
    This step reads the marks again, so a mark a person set while the import
    ran counts too. This read locks the groups, so a confirmation cannot
    land between the read and the clearing. A group with a person's mark
    loses it when the import changed one of its stored answers, or when a
    changed operation already cleared the mark. Each such group gets one
    audit row in the import's transaction: it names each changed row and
    fact with the value before and after, and that the mark was cleared. A group the pack confirmed
    (*pack_confirmer_id*) keeps its mark.

    Raises :class:`ImportNeedsOperatorError` before the first write of this
    step when a mark must be cleared and no operator is given; the caller
    rolls the import back. The caller commits. A change of a row in no group
    is left to :func:`record_emptied_ungrouped_facts`.
    """
    by_group: dict[UUID, list[AnswerChange]] = {}
    for change in changes:
        if change.group_id is not None:
            by_group.setdefault(change.group_id, []).append(change)
    held = {
        group_id: confirmed_by
        for group_id, confirmed_by in (marks_cleared or {}).items()
        if confirmed_by != pack_confirmer_id
    }
    if not marks_before and not by_group and not held:
        return
    found = await session.execute(
        select(OperationGroup.id, OperationGroup.group_key, OperationGroup.attributes_confirmed_by)
        .where(OperationGroup.id.in_(set(marks_before) | set(by_group) | set(held)))
        .order_by(OperationGroup.id)
        .with_for_update()
    )
    marks = dict(marks_before)
    marks_now: dict[UUID, str | None] = {}
    for group_id, group_key, confirmed_by in found.all():
        marks_now[group_id] = confirmed_by
        if confirmed_by is not None and confirmed_by != pack_confirmer_id:
            marks[group_id] = (group_key, confirmed_by)
        elif group_id in held:
            marks[group_id] = (group_key, held[group_id])
    cleared = [
        group_id
        for group_id in marks
        if by_group.get(group_id) or (group_id in marks_now and marks_now[group_id] is None)
    ]
    if not cleared:
        return
    if operator_sub is None or operator_tenant_id is None:
        raise ImportNeedsOperatorError(marks[cleared[0]][0])
    for group_id in cleared:
        group_key, confirmed_by = marks[group_id]
        await unconfirm_group(session, group_id)
        await _write_cleared_mark_audit(
            session,
            connector_id=connector_id,
            group_id=group_id,
            group_key=group_key,
            confirmed_by=confirmed_by,
            changes=_change_values(by_group.get(group_id, [])),
            operator_sub=operator_sub,
            operator_tenant_id=operator_tenant_id,
        )


def _change_values(changes: Iterable[AnswerChange]) -> list[dict[str, object]]:
    return [
        {
            "op_id": c.op_id,
            "fact": c.fact,
            "value_before": c.value_before,
            "value_after": c.value_after,
        }
        for c in changes
    ]


async def record_emptied_ungrouped_facts(
    session: AsyncSession,
    changes: Sequence[AnswerChange],
    *,
    connector_id: str,
    operator_sub: str | None,
    operator_tenant_id: UUID | None,
) -> None:
    """Write one audit row for the operations in no group whose facts the import emptied.

    *changes* are the changes of the import. Those with no group id are the
    operations in no group that the import turned into a delete against a
    stored "does not delete" (:func:`new_delete_decision`); the import has
    emptied their stored facts, so the line "Operations in no group" of the
    console review asks a person again. The row has the form of the row of
    a group (:data:`OP_IMPORT_CHANGED_CONFIRMED_ANSWERS`), with no group and
    no mark, and ``facts_emptied: true``. Without such a change nothing is
    written.

    Raises :class:`ImportNeedsOperatorError` when there is such a change and
    no operator is given; the caller rolls the import back. The caller
    commits.
    """
    emptied = [change for change in changes if change.group_id is None]
    if not emptied:
        return
    if operator_sub is None or operator_tenant_id is None:
        raise ImportNeedsOperatorError(None)
    _log.warning(
        "ingest_emptied_confirmed_ungrouped_facts",
        connector_id=connector_id,
        changed_count=len(emptied),
    )
    await write_audit_row(
        session,
        operator_sub=operator_sub,
        operator_tenant_id=operator_tenant_id,
        op_id=OP_IMPORT_CHANGED_CONFIRMED_ANSWERS,
        event_class=AuditEventClass.CONFIG_CHANGE,
        payload={
            "connector_id": connector_id,
            "group_id": None,
            "group_key": None,
            "cleared_confirmed_by": None,
            "mark_cleared": False,
            "facts_emptied": True,
            "changes": _change_values(emptied),
        },
    )


def _added_after(rows: Sequence[EndpointDescriptor], confirmed_at: datetime | None) -> bool:
    """True when one of *rows* was added after *confirmed_at*."""
    if confirmed_at is None:
        return False
    return any(_utc(row.created_at) > _utc(confirmed_at) for row in rows)


def _utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _joined_answers(
    rows: Sequence[EndpointDescriptor], joined_op_ids: Collection[str]
) -> list[dict[str, object]]:
    """The stored answers of the rows of *rows* that joined the group in this import."""
    return [
        {"op_id": row.op_id, "fact": name, "value_before": None, "value_after": value}
        for row in rows
        if row.op_id in joined_op_ids
        for name, value in stored_answers(row).items()
    ]


async def refresh_group_marks(
    session: AsyncSession,
    *,
    product: str,
    version: str,
    impl_id: str,
    tenant_id: UUID | None,
    overlay_keys: Iterable[tuple[str, str]],
    joined_op_ids: Collection[str],
    connector_id: str,
    operator_sub: str,
    operator_tenant_id: UUID,
    now: datetime,
) -> None:
    """Set the confirmation of each group of the connector after an import.

    A group whose imported operations the pack's overlay names, every one
    of them, counts as confirmed by the pack. Otherwise a group is not
    confirmed when one of its imported operations has no stored attributes,
    joined the group in this import, or was added after the group was
    confirmed (nobody reviewed it). Every other group keeps its mark.

    When this step clears a person's mark or gives the group the pack's
    mark in its place, it writes one audit row for the group under the
    operator who runs the import. The row names the operations that
    joined the group in this import (*joined_op_ids*, the operations that
    had no group before the grouping step) with their stored answers. The
    groups are locked before their mark is read, so a confirmation that
    lands just before is seen and gets its audit row. The caller commits.
    """
    named = set(overlay_keys)
    confirmer = pack_confirmer(product, version)
    groups_stmt = (
        select(OperationGroup)
        .where(
            OperationGroup.product == product,
            OperationGroup.version == version,
            OperationGroup.impl_id == impl_id,
            OperationGroup.tenant_id.is_(None)
            if tenant_id is None
            else OperationGroup.tenant_id == tenant_id,
        )
        .order_by(OperationGroup.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    for group in (await session.execute(groups_stmt)).scalars():
        rows = await imported_rows(session, group, fresh=True)
        if not rows:
            continue
        before = group.attributes_confirmed_by
        declared = all(row.effect is not None for row in rows)
        if (
            declared
            and named
            and all(((row.method or "").upper(), row.path or "") in named for row in rows)
        ):
            if before != confirmer:
                group.attributes_confirmed_by = confirmer
                group.attributes_confirmed_at = now
        elif (
            not declared
            or any(row.op_id in joined_op_ids for row in rows)
            or _added_after(rows, group.attributes_confirmed_at)
        ):
            group.attributes_confirmed_by = None
            group.attributes_confirmed_at = None
        if before is not None and before != confirmer and group.attributes_confirmed_by != before:
            await _write_cleared_mark_audit(
                session,
                connector_id=connector_id,
                group_id=group.id,
                group_key=group.group_key,
                confirmed_by=before,
                changes=_joined_answers(rows, joined_op_ids),
                operator_sub=operator_sub,
                operator_tenant_id=operator_tenant_id,
            )
    await session.flush()
