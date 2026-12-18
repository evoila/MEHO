# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Confirm many imported groups of one connector "as suggested" in one step.

The console review drawer lists the groups of one connector that still wait
(:func:`waiting_groups`): no confirmation, or an imported operation with an
empty stored fact. One SQL statement reads the groups of the connector's
scope and their imported operations. It selects the rows the list read
selects
(:func:`~meho_backplane.operations.ingest.imported_groups.listed_imported_row_clauses`):
the rows of a connector package that is not installed are left out. The
counts of a group, what "as suggested" stores for it, and its check value
all come from these rows.

The check value (:attr:`WaitingGroup.check`) is a hash of the group's id,
the scope of its copy of the connector, its mark, and of each imported
operation: its op id, whether it is switched on, and what "as suggested"
stores for it. :func:`confirm_groups_as_suggested` locks the ticked groups
and every imported operation of them, then builds the check value again
from the copy the click resolves to. The locks hold until the commit, so an
edit of one of these operations waits for the step. When one group differs,
the step stores nothing: the person stores exactly what the page showed, or
nothing.

Two kinds of group cannot be confirmed in this step
(:attr:`WaitingGroup.why_not_confirmable`): a group with an operation whose
suggestion has no delete answer
(:func:`~meho_backplane.operations.ingest.group_attributes.unknown_delete_op_ids`),
and a group with an imported operation that the table does not show (of a
connector package that is not installed). The table shows such a group
without a tick box, and the step refuses a request that names it, by name.

The step runs :func:`~meho_backplane.operations.ingest.group_attributes.confirm_group`
once per group, in one transaction. It writes only the seven stored facts and
the group's mark, the same as the single "as suggested" button. The stored
risk level of an operation is not touched.

The table has one more line for the imported operations of the connector
that are in no group
(:mod:`~meho_backplane.operations.ingest.ungrouped_confirm`).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import ColumnElement, and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.operations.attribute_rules import OperationFacts
from meho_backplane.operations.ingest._internals import ConnectorScope
from meho_backplane.operations.ingest.attribute_suggestion import suggestion_for
from meho_backplane.operations.ingest.group_attributes import (
    STORED_ANSWERS,
    AttributesNotConfirmableError,
    confirm_group,
    lock_connector_groups,
    not_confirmable_reason,
    refuse_hidden_rows,
    refuse_unknown_deletes,
    unknown_delete_op_ids,
)
from meho_backplane.operations.ingest.imported_groups import listed_imported_row_clauses

__all__ = [
    "SuggestedCounts",
    "WaitingGroup",
    "confirm_groups_as_suggested",
    "row_tenant_clause",
    "suggested_counts",
    "suggested_facts",
    "waiting_groups",
]

#: The refusal of a click on a page that no longer shows the stored state.
_CHANGED = "the groups changed since this page was built; load it again. Nothing was stored."


@dataclass(frozen=True)
class SuggestedCounts:
    """What "as suggested" stores for the imported operations of one group, in counts."""

    read: int = 0
    change: int = 0
    deletes: int = 0
    credential: int = 0
    caller_address: int = 0


@dataclass(frozen=True)
class WaitingGroup:
    """One group of the connector that still waits, with its counts and its check value.

    ``unknown_deletes`` lists the operations whose suggestion has no delete
    answer. ``hidden_op_count`` counts the imported operations of the group
    that the table does not show (of a connector package that is not
    installed). Either one means the group cannot be confirmed in this step.
    """

    group_key: str
    name: str
    imported_op_count: int
    enabled_op_count: int
    stores: SuggestedCounts
    unknown_deletes: tuple[str, ...]
    hidden_op_count: int
    check: str

    @property
    def needs_care(self) -> bool:
        """True when "as suggested" stores a delete, a credential or an address from the caller."""
        return bool(self.stores.deletes or self.stores.credential or self.stores.caller_address)

    @property
    def why_not_confirmable(self) -> str | None:
        """Why the group cannot be confirmed in this step, in one sentence; ``None`` when it can."""
        return not_confirmable_reason(self.hidden_op_count, len(self.unknown_deletes))

    @property
    def confirmable(self) -> bool:
        """True when the group can be confirmed in this step."""
        return self.why_not_confirmable is None


def suggested_facts(rows: Sequence[EndpointDescriptor]) -> list[tuple[str, OperationFacts]]:
    """The suggestion of each row, by op id."""
    return [(row.op_id, suggestion_for(row)) for row in sorted(rows, key=lambda r: r.op_id)]


def suggested_counts(suggested: Sequence[tuple[str, OperationFacts]]) -> SuggestedCounts:
    facts = [values for _op_id, values in suggested]
    return SuggestedCounts(
        read=sum(1 for f in facts if f.effect == "read"),
        change=sum(1 for f in facts if f.effect == "change"),
        deletes=sum(1 for f in facts if f.deletes),
        credential=sum(1 for f in facts if f.credential not in (None, "none")),
        caller_address=sum(1 for f in facts if f.caller_address),
    )


def _check_value(group: OperationGroup, rows: Sequence[EndpointDescriptor]) -> str:
    """A hash of the group, its copy, its mark, and what each operation is and stores."""
    confirmed_at = group.attributes_confirmed_at
    if confirmed_at is not None and confirmed_at.tzinfo is None:
        confirmed_at = confirmed_at.replace(tzinfo=UTC)
    mark_at = None if confirmed_at is None else confirmed_at.astimezone(UTC).isoformat()
    enabled = {row.op_id: bool(row.is_enabled) for row in rows}
    operations = [
        [op_id, enabled[op_id], sorted(asdict(facts).items())]
        for op_id, facts in suggested_facts(rows)
    ]
    text = json.dumps(
        [
            str(group.id),
            None if group.tenant_id is None else str(group.tenant_id),
            [group.product, group.version, group.impl_id],
            group.attributes_confirmed_by,
            mark_at,
            operations,
        ]
    )
    return hashlib.sha256(text.encode()).hexdigest()


def _waits(group: OperationGroup, rows: Sequence[EndpointDescriptor]) -> bool:
    """True when nobody confirmed the group or one of its rows has an empty stored fact."""
    if group.attributes_confirmed_by is None:
        return True
    return any(getattr(row, name) is None for row in rows for name in STORED_ANSWERS)


def _waiting_group(
    group: OperationGroup, rows: Sequence[EndpointDescriptor], hidden: int
) -> WaitingGroup:
    suggested = suggested_facts(rows)
    return WaitingGroup(
        group_key=group.group_key,
        name=group.name,
        imported_op_count=len(rows),
        enabled_op_count=sum(1 for row in rows if row.is_enabled),
        stores=suggested_counts(suggested),
        unknown_deletes=tuple(unknown_delete_op_ids(suggested)),
        hidden_op_count=hidden,
        check=_check_value(group, rows),
    )


def row_tenant_clause(scope: ConnectorScope) -> ColumnElement[bool]:
    if scope.tenant_id is None:
        return EndpointDescriptor.tenant_id.is_(None)
    return EndpointDescriptor.tenant_id == scope.tenant_id


async def waiting_groups(session: AsyncSession, scope: ConnectorScope) -> list[WaitingGroup]:
    """The groups of the connector *scope* that still wait.

    One statement reads the groups of the scope with their imported rows,
    and marks the rows the list read selects (:func:`listed_imported_row_clauses`).
    A group is listed when the list read shows one of its rows; the rows it
    does not show are counted in :attr:`WaitingGroup.hidden_op_count`. Only
    the groups stored under the scope's product count, so a tenant's old
    copy of the connector under a former product name is left out. Groups that store a delete, a
    credential or an address from the caller come first, then by group key.
    """
    stmt = (
        select(OperationGroup, EndpointDescriptor, and_(*listed_imported_row_clauses()))
        .join(
            EndpointDescriptor,
            and_(
                EndpointDescriptor.group_id == OperationGroup.id,
                EndpointDescriptor.source_kind == "ingested",
                row_tenant_clause(scope),
            ),
        )
        .where(
            OperationGroup.product == scope.product,
            OperationGroup.version == scope.version,
            OperationGroup.impl_id == scope.impl_id,
            OperationGroup.tenant_id.is_(None)
            if scope.tenant_id is None
            else OperationGroup.tenant_id == scope.tenant_id,
        )
    )
    groups: dict[UUID, OperationGroup] = {}
    rows_by_group: dict[UUID, list[EndpointDescriptor]] = {}
    hidden: dict[UUID, int] = {}
    for group, row, listed in (await session.execute(stmt)).all():
        if listed:
            groups[group.id] = group
            rows_by_group.setdefault(group.id, []).append(row)
        else:
            hidden[group.id] = hidden.get(group.id, 0) + 1
    waiting = [
        _waiting_group(group, rows_by_group[group_id], hidden.get(group_id, 0))
        for group_id, group in groups.items()
        if _waits(group, rows_by_group[group_id])
    ]
    return sorted(waiting, key=lambda w: (not w.needs_care, w.group_key))


async def _load_group(
    session: AsyncSession, scope: ConnectorScope, group_key: str
) -> OperationGroup:
    """The group *group_key* of *scope*, read again; refused as changed when it is gone."""
    stmt = (
        select(OperationGroup)
        .where(
            OperationGroup.product == scope.product,
            OperationGroup.version == scope.version,
            OperationGroup.impl_id == scope.impl_id,
            OperationGroup.group_key == group_key,
            OperationGroup.tenant_id.is_(None)
            if scope.tenant_id is None
            else OperationGroup.tenant_id == scope.tenant_id,
        )
        .execution_options(populate_existing=True)
    )
    group = (await session.execute(stmt)).scalar_one_or_none()
    if group is None:
        raise AttributesNotConfirmableError(_CHANGED)
    return group


async def _locked_rows(
    session: AsyncSession, scope: ConnectorScope, groups: Sequence[OperationGroup]
) -> tuple[dict[UUID, list[EndpointDescriptor]], dict[UUID, int]]:
    """Lock every imported row of *groups*, then read the ones the table shows.

    The first statement locks the rows :func:`confirm_group` writes, in the
    order of the row id; the locks hold until the commit. The second reads
    the rows the table selects (:func:`listed_imported_row_clauses`) again.
    Returns the shown rows per group, and per group the number of locked
    rows the table does not show.
    """
    group_ids = [group.id for group in groups]
    locked = (
        await session.execute(
            select(EndpointDescriptor.id, EndpointDescriptor.group_id)
            .where(
                EndpointDescriptor.group_id.in_(group_ids),
                EndpointDescriptor.source_kind == "ingested",
                row_tenant_clause(scope),
            )
            .order_by(EndpointDescriptor.id)
            .with_for_update()
        )
    ).all()
    shown = (
        (
            await session.execute(
                select(EndpointDescriptor)
                .where(
                    EndpointDescriptor.group_id.in_(group_ids),
                    row_tenant_clause(scope),
                    *listed_imported_row_clauses(),
                )
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    rows: dict[UUID, list[EndpointDescriptor]] = {group_id: [] for group_id in group_ids}
    for row in shown:
        if row.group_id is not None:
            rows[row.group_id].append(row)
    hidden = dict.fromkeys(group_ids, 0)
    for _row_id, group_id in locked:
        hidden[group_id] += 1
    for group_id, group_rows in rows.items():
        hidden[group_id] -= len(group_rows)
    return rows, hidden


async def confirm_groups_as_suggested(
    session: AsyncSession,
    scope: ConnectorScope,
    *,
    checks: Mapping[str, str],
    confirmed_by: str,
    now: datetime,
) -> dict[str, int]:
    """Confirm each group of *checks* as suggested. Returns the operations confirmed per group.

    *checks* maps each ticked group key to the check value the page showed.
    Every group of the connector is locked first, in the order of the group
    id, the same order an import takes. Then every imported operation of the
    ticked groups is locked, in the order of the row id. The locks hold until
    the caller commits: an edit of one of these operations that comes in
    during the step waits, and then sees the confirmed group. Every check
    runs before the first write, and each refusal raises
    :class:`AttributesNotConfirmableError` with nothing written:

    * no ticked group;
    * a group with an imported operation of a connector package that is not
      installed: the text names the group and says what to do; this check
      comes first;
    * a group with an operation whose suggestion has no delete answer: the
      text names the group, the operations and the two ways out;
    * a group that is gone, or whose check value differs: the page was built
      for another copy of the connector, or the group's mark, its
      operations, their suggestion or whether they are switched on changed.

    The caller writes the audit rows and commits.
    """
    if not checks:
        raise AttributesNotConfirmableError("tick at least one group to confirm.")
    await lock_connector_groups(
        session,
        product=scope.product,
        version=scope.version,
        impl_id=scope.impl_id,
        tenant_id=scope.tenant_id,
    )
    groups = [await _load_group(session, scope, group_key) for group_key in sorted(checks)]
    rows_by_group, hidden = await _locked_rows(session, scope, groups)
    for group in groups:
        rows = rows_by_group[group.id]
        refuse_hidden_rows(group.group_key, hidden[group.id])
        refuse_unknown_deletes(suggested_facts(rows), group_key=group.group_key)
        if _check_value(group, rows) != checks[group.group_key]:
            raise AttributesNotConfirmableError(_CHANGED)
    return {
        group.group_key: await confirm_group(
            session, group, confirmed_by=confirmed_by, now=now, answers=None
        )
        for group in groups
    }
