# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The risk level of a registered operation and the level the rule table gives.

At registration, MEHO reads the facts that an operation declares in its code
through :func:`~meho_backplane.operations.attribute_rules.facts_of` (the same
function that reads a stored row), and the rule table gives the lowest level
(:func:`~meho_backplane.operations.attribute_rules.lowest_level`).

* A **built-in** operation (its handler is in MEHO's own code and in no
  connector package) is left out when a fact is missing, when a read says yes
  to a change fact, when its level is below the table, when its level is
  above the table with no ``level_reason``, or when it has a pin and
  declares another level or approval mark. The checks are in
  :data:`~meho_backplane.operations.typed_register._MARK_FIT_CHECKS`.
* Any **other** operation (a connector package, or code outside MEHO) keeps
  the level and the approval mark it declares. When it leaves out a fact, or
  when it declares all nine facts and its level is below the table, one
  warning names the missing facts or the gap. Nothing else changes for it.
* A level **above** the table registers as it is, with a warning. The
  ``level_reason`` says why. A built-in operation above the table is left
  out without one; for any other operation it is optional.
* A built-in operation named in
  :mod:`~meho_backplane.operations.level_exceptions` may stay below the
  table (:func:`below_table_allowed`). A pinned one registers only at its
  pin (:func:`pin_of`), at any level.

See ``docs/codebase/policy-classification.md``, "Registration checks the
level".
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final, NamedTuple

import structlog

from meho_backplane.connector_packages import connector_package_of
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations.attribute_rules import (
    LEVELS,
    Decision,
    OperationFacts,
    facts_of,
    lowest_level,
)
from meho_backplane.operations.level_exceptions import (
    AS_ON_MAIN,
    NO_BLAST_RADIUS_PREVIEW_YET,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = [
    "DECLARED_FACTS",
    "Fit",
    "below_table_allowed",
    "fit_to_table",
    "is_built_in",
    "missing_facts",
    "pin_of",
    "read_says_yes",
    "registration_facts",
    "validate_level_reason",
]

_CORE_PREFIX: Final[str] = "meho_backplane."

#: The nine facts every built-in operation declares in its code.
DECLARED_FACTS: Final[tuple[str, ...]] = (
    "effect",
    "credential",
    "changes_rights",
    "caller_address",
    "deletes",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
)

#: The facts a read (``effect="read"``) never says yes to.
_NOT_ON_A_READ: Final[tuple[str, ...]] = (
    "deletes",
    "cannot_be_undone",
    "interrupts_service",
    "turns_off_safeguard",
    "changes_rights",
)


class Fit(NamedTuple):
    """The level and approval mark an operation registers with, and the table's answer."""

    connector_id: str
    op_id: str
    level: str
    requires_approval: bool
    table: Decision
    built_in: bool


def is_built_in(handler_ref: str) -> bool:
    """Whether *handler_ref* is MEHO's own code: in the core package and in no connector package."""
    return handler_ref.startswith(_CORE_PREFIX) and connector_package_of(handler_ref) is None


def pin_of(fit: Fit) -> tuple[str, bool] | None:
    """The pinned level and approval mark of *fit* in ``AS_ON_MAIN``, or ``None``."""
    return AS_ON_MAIN.get((fit.connector_id, fit.op_id))


def below_table_allowed(fit: Fit) -> bool:
    """Whether a built-in *fit* may stay below the table, by the lists of :mod:`level_exceptions`.

    Each list entry is one operation of one connector: ``(connector_id,
    op_id)``. A pinned operation (``AS_ON_MAIN``) passes only at exactly its
    pinned level and approval mark, and no other list changes that. An
    operation of ``NO_BLAST_RADIUS_PREVIEW_YET`` that is not pinned may only
    be ``dangerous`` with ``requires_approval=True`` where the table gives
    ``destructive``.
    """
    key = (fit.connector_id, fit.op_id)
    if (pin := AS_ON_MAIN.get(key)) is not None:
        return pin == (fit.level, fit.requires_approval)
    return (
        key in NO_BLAST_RADIUS_PREVIEW_YET
        and fit.table.level == "destructive"
        and fit.level == "dangerous"
        and fit.requires_approval
    )


def validate_level_reason(op_id: str, level_reason: str | None) -> None:
    """Refuse a ``level_reason`` that is not one non-empty line of text."""
    if level_reason is None:
        return
    if not isinstance(level_reason, str) or not level_reason.strip() or "\n" in level_reason:
        raise ValueError(f"op {op_id!r}: level_reason must be one non-empty line of text")


def registration_facts(
    op_id: str,
    *,
    parameter_schema: Mapping[str, Any],
    declared: Mapping[str, bool | str | None],
) -> OperationFacts:
    """The nine facts of an operation at registration, read like a stored row.

    *declared* holds the nine facts of :data:`DECLARED_FACTS`. The row is
    never added to a session: it only feeds
    :func:`~meho_backplane.operations.attribute_rules.facts_of`, so a
    registration and a stored row give the same facts.
    """
    row = EndpointDescriptor(
        op_id=op_id,
        op_class=None,
        parameter_schema=dict(parameter_schema),
        **declared,
    )
    return facts_of(row)


def missing_facts(declared: Mapping[str, object]) -> list[str]:
    """The names of the nine facts that *declared* leaves out."""
    return [name for name in DECLARED_FACTS if declared.get(name) is None]


def read_says_yes(facts: OperationFacts) -> list[str]:
    """The facts a read says yes to, though a read changes nothing."""
    if facts.effect != "read":
        return []
    return [name for name in _NOT_ON_A_READ if getattr(facts, name) is True]


def fit_to_table(
    *,
    connector_id: str,
    op_id: str,
    handler_ref: str,
    level: str,
    requires_approval: bool,
    facts: OperationFacts,
    declared: Mapping[str, object],
    level_reason: str | None,
) -> Fit:
    """Compare *level* with the table. The level and the approval mark never change here.

    A built-in operation below the table is left out by
    :data:`~meho_backplane.operations.typed_register._MARK_FIT_CHECKS`.
    Any other operation gets one warning when it leaves out a fact, or when
    it declares all nine facts and its level is below the table.
    """
    table = lowest_level(facts)
    built_in = is_built_in(handler_ref)
    log = structlog.get_logger(__name__)
    rank, table_rank = LEVELS.index(level), LEVELS.index(table.level)
    if rank > table_rank:
        log.warning(
            "operation_level_above_table",
            op_id=op_id,
            level=level,
            table_level=table.level,
            rule=table.rule,
            level_reason=level_reason,
        )
    fit = Fit(connector_id, op_id, level, requires_approval, table, built_in=built_in)
    if built_in:
        return fit
    if missing := missing_facts(declared):
        reason = f"leaves out {', '.join(missing)}"
    elif rank < table_rank:
        reason = f"level {level!r} is below the table"
    else:
        return fit
    log.warning(
        "operation_facts_warning",
        op_id=op_id,
        level=level,
        requires_approval=requires_approval,
        table_level=table.level,
        rule=table.rule,
        reason=reason,
    )
    return fit
