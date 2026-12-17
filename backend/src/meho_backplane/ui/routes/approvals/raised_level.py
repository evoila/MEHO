# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The line of the approval card that says why a risk level was raised.

The card stores two levels (``stamp_card_levels`` in
``operations/dispatcher.py``): ``safety_level`` is the level in force of the
call, and ``registered_level`` is the level of the operation's own row, with
the higher level a tenant or the installation stored for the operation. The
level was raised by the call when the first is above the second.

Why the level was raised is what the policy decision recorded when the call
was made. The decision writes the ids of the rules that set the level into
the wait reason, and the audit row of the request keeps that text
(:func:`~meho_backplane.operations.decide_call.recorded_level_reasons`).
The card shows the line of the recorded reason. It never works the reason
out a second time, so the card and the audit row always name the same one.

A higher level that a tenant or the installation stored for the operation
is in both levels of the card, so the two levels are equal. The record
names this raise too (:data:`STORED_RAISES`), and the card shows its line.

:func:`read_recorded_reasons` reads the record for the rows of one render,
in one statement, and keeps it next to each row. :func:`raised_line` then
gives the line. Every approvals page calls the first through
``operations_for`` in ``render.py``, before it builds the card. A row whose
record was not read shows no line.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final
from weakref import WeakKeyDictionary

from sqlalchemy import select

from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.operations.attribute_rules import LEVELS
from meho_backplane.operations.decide_call import recorded_level_reasons

if TYPE_CHECKING:
    import uuid
    from collections.abc import Mapping, Sequence

    from sqlalchemy.ext.asyncio import AsyncSession

__all__ = ["RAISED_LINES", "STORED_RAISES", "raised_line", "read_recorded_reasons"]

#: The line of the card for each recorded reason that can raise a level. The
#: ids are the reasons of the level in force (``policy/level.py``).
RAISED_LINES: Final[dict[str, str]] = {
    "high_risk_target": "Raised: the target is high risk",
    "inside_meho": "Raised: inside MEHO",
    "cannot_be_undone": "Raised: the call cannot be undone",
    "imported_by_table": "Raised: by what the operation does",
    "imported_changes_rights": "Raised: the operation changes rights",
    "highest_step": "Raised: a step of the operation has a higher level",
    "unknown_is_destructive": "Raised: MEHO does not know the level",
    "raised_by_tenant": "Raised: this tenant set a higher level for the operation",
    "raised_by_install": "Raised: this installation set a higher level for the operation",
}

#: The recorded reasons of a higher level that was stored for the operation.
#: Such a raise is in both levels of the card, so its line does not need the
#: first level to be above the second.
STORED_RAISES: Final[frozenset[str]] = frozenset({"raised_by_tenant", "raised_by_install"})

#: The recorded reasons of each row a render read, for as long as the row lives.
_RECORDED: WeakKeyDictionary[ApprovalRequest, tuple[str, ...]] = WeakKeyDictionary()


def _raised(proposed_effect: Mapping[str, Any] | None) -> bool:
    """True when the level in force on the card is above the level of the operation's row."""
    effect = proposed_effect or {}
    in_force, registered = effect.get("safety_level"), effect.get("registered_level")
    if in_force not in LEVELS or registered not in LEVELS:
        return False
    return LEVELS.index(in_force) > LEVELS.index(registered)


async def read_recorded_reasons(
    session: AsyncSession, *, tenant_id: uuid.UUID, rows: Sequence[ApprovalRequest]
) -> None:
    """Read what the policy decision recorded for each row of *rows*, for :func:`raised_line`.

    One statement for all rows that have a request audit row and were not
    read yet; none when there is no such row.
    """
    unread = [row for row in rows if row.request_audit_id is not None and row not in _RECORDED]
    if not unread:
        return
    found = await session.execute(
        select(AuditLog.id, AuditLog.payload).where(
            AuditLog.tenant_id == tenant_id,
            AuditLog.id.in_([row.request_audit_id for row in unread]),
        )
    )
    payloads: dict[Any, Any] = {record[0]: record[1] for record in found.all()}
    for row in unread:
        payload = payloads.get(row.request_audit_id)
        wait_reason = payload.get("wait_reason") if isinstance(payload, dict) else None
        _RECORDED[row] = recorded_level_reasons(wait_reason if isinstance(wait_reason, str) else "")


def raised_line(row: ApprovalRequest) -> str | None:
    """The card line for the recorded reason of *row*, or ``None``.

    ``None`` when the level was not raised, when the record was not read, and
    when it names no reason with a line. The last recorded reason with a
    line is the one that set the level. When the two levels of the card are
    equal, only a stored raise (:data:`STORED_RAISES`) has a line.
    """
    raised_by_call = _raised(row.proposed_effect)
    for reason in reversed(_RECORDED.get(row, ())):
        rule = reason.partition(":")[0]
        line = RAISED_LINES.get(rule)
        if line is not None and (raised_by_call or rule in STORED_RAISES):
            return line
    return None
