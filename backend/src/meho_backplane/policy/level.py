# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The level in force of one operation in one tenant.

:func:`level_in_force` is pure: it reads only what it gets. No database, no
setting. No decision of MEHO calls it in this version.

The order:

1. The code level of the row. For an operation imported from an API file
   (``source_kind == "ingested"``) it is the higher of two levels: the level
   of the rule table on the stored facts
   (:func:`~meho_backplane.operations.attribute_rules.lowest_level`), and the
   stored level of the row. So the stored facts can raise the level, never
   lower it. An empty ``changes_rights`` of such a row counts as not
   declared. A stored level that is not one of the four counts as
   ``destructive``, for every row.

   A typed or multi-step row (every other ``source_kind``) that is stored
   below ``destructive`` and declares ``cannot_be_undone=True`` is
   ``destructive`` (``cannot_be_undone``).

   The stored level is a floor. Such a row, or an imported operation whose
   stored level is below ``destructive`` and whose facts raise it to
   ``destructive``, is ``dangerous`` instead when it has no preview that
   gives the "what else is affected" block (*has_preview* false), and every
   call of it waits for a person (:attr:`LevelInForce.always_waits`). The
   reason is ``imported_no_preview`` for an imported row and
   ``no_blast_radius_preview`` for the others. MEHO refuses a
   ``destructive`` call with no such block, so the call would never run.
   With the block it stays ``destructive``. A row stored as ``destructive``
   stays ``destructive``, with or without the block. The fact comes from the
   code that registers the preview
   (:func:`~meho_backplane.operations._preview.has_blast_radius_preview`),
   never from the input of a call.
2. Each raise of the install and of the tenant. A raise never lowers. An
   override that turns approval off changes nothing.
3. For a multi-step operation, the level in force of each declared step,
   worked out with the high-risk mark of the target the step runs on
   (:attr:`Step.high_risk`) and the step's own preview fact
   (:attr:`Step.has_preview`). When the caller worked out the level the
   step gate checks the step at (:attr:`Step.checked`), that level counts.
   A step that waits for its own approval on every call
   (:attr:`Step.own_approval`) does not count: no approval card covers it.
   Each call of a step is a step of its own,
   also when the operation calls the same operation more than once: each
   call has the mark of its own target. When every call of a step waits for
   a person, every call of the operation waits too (``step_always_waits``).
4. The highest level wins. A level that is not one of the four counts as
   ``destructive``. A declared step with no stored row counts as
   ``destructive`` too (``unknown_is_destructive``), with one exception: for
   a multi-step operation of a connector package (:func:`of_a_package`)
   such a step counts at the level the step gate checks it at
   (:func:`_step_answer`), and at least as ``dangerous``. An operation that
   is ``dangerous`` with such a step, or that such a step raised, names
   ``step_row_missing_in_package``. A step that is an operation already on
   the way to it (:attr:`Step.loops`) counts as ``destructive``. An
   operation that a step raised to ``dangerous``, and that does not name
   ``step_row_missing_in_package``, also names the rule of that step, when
   the step's answer names one (:data:`_STEP_RULES`).
5. The high-risk raise. On a high-risk target (*high_risk*), and for every
   operation of MEHO itself (its connector is in
   :data:`~meho_backplane.policy.meho_itself.MEHO_OWN_CONNECTORS`), an
   operation that changes rights, or that stores or makes a credential
   (``credential`` is ``write`` or ``mint``), is ``destructive``. A
   ``changes_rights`` that is not declared counts as yes. A ``credential``
   that is not declared comes from the op class of the row, as for an
   imported operation: a typed or multi-step row that declares nothing gets
   the raise its op class gives. Every other operation
   keeps its level, and the raise never lowers.
6. The raise of an imported change of rights. An imported operation that
   declares ``changes_rights=True`` is ``destructive`` on every target
   (``imported_changes_rights``), also with no preview, as for the
   high-risk raise. So no standing grant and no run approval covers it,
   and a person approves each call. The rule table keeps ``dangerous``
   for a change of rights, so a typed or multi-step row keeps its level.

The rules for personal agents (``agent_rules.py``) read ``changes_rights``
too. This function reads it as well, with
``credential``, to give the level.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Final, Protocol

from meho_backplane.operations.attribute_rules import (
    LEVELS,
    class_credential,
    facts_of,
    lowest_level,
)
from meho_backplane.operations.ingest.schemas import SafetyLevel
from meho_backplane.operations.level_fit import is_built_in
from meho_backplane.policy.meho_itself import MEHO_OWN_CONNECTORS

if TYPE_CHECKING:
    from uuid import UUID

    from meho_backplane.db.models import EndpointDescriptor

__all__ = ["LevelInForce", "Override", "Step", "level_in_force", "of_a_package"]


class Override(Protocol):
    """What the level reads of a stored override: its scope and its level."""

    @property
    def tenant_id(self) -> UUID | None: ...

    @property
    def safety_level(self) -> str | None: ...


@dataclass(frozen=True)
class Step:
    """One declared step of a multi-step operation.

    Its row, the high-risk mark of the target it runs on, its overrides, and
    its own declared steps, in the same form as the *steps* argument of
    :func:`level_in_force`. *high_risk* has no default: whoever builds the
    step passes the mark of its target, and for a step on the parent's target
    that is the parent's mark. *has_preview* is the *has_preview* argument
    for the step's own row; it has no default either: the caller passes the
    real fact of the step's own preview.

    *stored* is false for a step the tenant has no stored row for. Then
    *row* is the row the step gate checks the step with: it names the
    connector of the step and declares no fact. *own_approval* is true for
    a step when every call of it waits for its own approval, so no
    approval card covers it. *loops* is true for a step that is an
    operation already on the way to it: the step list comes back to it.
    *checked* is the answer of the step when the caller worked it out: the
    level the step gate checks the step at. It then stands in place of the
    answer of *row*. *package* says whether the step was checked on the
    connector of a connector package; ``None`` means the connector of the
    operation that runs the call. The rule for a step with no stored row
    follows it.
    """

    row: EndpointDescriptor
    high_risk: bool
    overrides: Sequence[Override] = ()
    steps: Sequence[tuple[str, Step | None]] | None = None
    has_preview: bool = field(kw_only=True)
    stored: bool = field(default=True, kw_only=True)
    own_approval: bool = field(default=False, kw_only=True)
    loops: bool = field(default=False, kw_only=True)
    checked: LevelInForce | None = field(default=None, kw_only=True)
    package: bool | None = field(default=None, kw_only=True)


@dataclass(frozen=True)
class LevelInForce:
    """The level in force, and the short ids of the rules that set it.

    *always_waits* is true when every call waits for a person, also when a
    cell or a cover would let it run (``imported_no_preview``,
    ``no_blast_radius_preview``, ``step_always_waits``).
    """

    level: SafetyLevel
    reasons: tuple[str, ...]
    always_waits: bool = False


def _known(level: str | None) -> SafetyLevel | None:
    return level if level in LEVELS else None


def _code_level(row: EndpointDescriptor) -> tuple[SafetyLevel, str]:
    stored = _known(row.safety_level)
    if stored is None:
        return "destructive", "unknown_is_destructive"
    if row.source_kind != "ingested":
        if stored != "destructive" and row.cannot_be_undone is True:
            return "destructive", "cannot_be_undone"
        return stored, "code_level"
    facts = replace(facts_of(row), changes_rights=row.changes_rights)
    by_table = lowest_level(facts).level
    if LEVELS.index(stored) > LEVELS.index(by_table):
        return stored, "imported_stored_level"
    return by_table, "imported_by_table"


def _high_risk_reason(row: EndpointDescriptor, *, high_risk: bool) -> str | None:
    """``inside_meho`` or ``high_risk_target`` when the high-risk raise reaches *row*."""
    if f"{row.impl_id}-{row.version}" in MEHO_OWN_CONNECTORS:
        reason = "inside_meho"
    elif high_risk:
        reason = "high_risk_target"
    else:
        return None
    if row.changes_rights is not False or _credential(row) in ("write", "mint"):
        return reason
    return None


def _raised_by_overrides(
    level: SafetyLevel, reasons: list[str], overrides: Sequence[Override]
) -> SafetyLevel:
    """*level* after each raise of *overrides*; adds the reason of each raise to *reasons*."""
    for override in overrides:
        raised = override.safety_level
        if raised is None:
            continue
        known = _known(raised)
        if known is None:
            raised_to: SafetyLevel = "destructive"
            name = "unknown_is_destructive"
        else:
            raised_to = known
            name = "raised_by_install" if override.tenant_id is None else "raised_by_tenant"
        if LEVELS.index(raised_to) > LEVELS.index(level):
            level = raised_to
            reasons.append(name)
    return level


def _credential(row: EndpointDescriptor) -> str:
    """The declared credential kind of *row*; its op class gives it when not declared."""
    declared = facts_of(row).credential
    return class_credential(row) if declared is None else declared


def level_in_force(
    row: EndpointDescriptor,
    *,
    high_risk: bool,
    overrides: Sequence[Override] = (),
    steps: Sequence[tuple[str, Step | None]] | None = None,
    has_preview: bool = True,
) -> LevelInForce:
    """The level in force of *row*, with its overrides and its declared steps.

    *high_risk* is true when the call runs on a high-risk target. It has no
    default: every caller must say it. *overrides* are the stored overrides
    that reach the row (``tenant_id`` ``None`` is the install's). *steps*
    holds one pair for each declared call of a step: its op id, and its
    :class:`Step`. ``None`` in place of the step says only that the tenant
    has no row for it; a :class:`Step` with ``stored`` false says the same
    and holds what is known of the step. An op id that is called twice is
    in it twice. *has_preview* is false when *row* has
    no preview that gives the "what else is affected" block; it counts only
    for a row whose stored level is below ``destructive`` and that the code
    level raised to ``destructive``. A step uses its own
    :attr:`Step.has_preview` and the mark of its own target
    (:attr:`Step.high_risk`). The answer is the same in every order of
    *steps*.
    """
    return _answer(row, high_risk, overrides, steps, has_preview)


#: The reason of a declared step with no stored row, in an operation of a connector package.
_MISSING_IN_PACKAGE = "step_row_missing_in_package"

#: The answer of a declared step that nothing is known of.
_UNKNOWN: Final = LevelInForce("destructive", ("unknown_is_destructive",))

#: The rules of a step that its operation names too, when that step raised it
#: to ``dangerous``; the first one in the step's answer is named.
_STEP_RULES: Final = ("step_raised_when_called", "declared_write_step")


def of_a_package(row: EndpointDescriptor) -> bool:
    """True for a typed or multi-step operation whose handler is outside MEHO's own code.

    An imported operation, an operation of MEHO's own code and a row that
    names no handler are no package operation. Which handlers are MEHO's
    own code is fixed when MEHO starts: it is no setting and no input of
    the call.
    """
    handler = getattr(row, "handler_ref", None)
    return row.source_kind != "ingested" and isinstance(handler, str) and not is_built_in(handler)


def _step_answer(step: Step | None, *, package: bool, high_risk: bool) -> LevelInForce | None:
    """The answer of one declared step, or ``None`` for a step that does not count.

    *package* says that the operation with the step is one of a connector
    package, and *high_risk* is the mark of that operation's target.

    A step with a stored row gets its answer (:func:`_own_answer`). A step
    whose list comes back to it (:attr:`Step.loops`) and a step with no
    stored row count as ``destructive``. For an operation of a connector
    package, a step with no stored row gets the answer of the row the step
    gate checks it with, and at least ``dangerous``: its own declared
    steps, its overrides and the high-risk raise count as for every row.
    That row declares no fact, so on a high-risk target the step is
    ``destructive``. A step does not count when every call of it waits for
    its own approval (:attr:`Step.own_approval`): no card covers it.
    """
    if step is not None and step.loops:
        return _UNKNOWN
    if step is not None and step.stored:
        return None if step.own_approval else _own_answer(step)
    if not package:
        return _UNKNOWN
    if step is None:
        # Only the target of the operation is known. ``changes_rights`` is
        # not declared, and that counts as yes: the high-risk raise reaches the step.
        raised = ("high_risk_target",) if high_risk else ()
        return LevelInForce(
            "destructive" if high_risk else "dangerous", (_MISSING_IN_PACKAGE, *raised)
        )
    if step.own_approval:
        return None
    answer = _own_answer(step)
    level: SafetyLevel = "dangerous" if answer.level in ("safe", "caution") else answer.level
    return LevelInForce(level, (_MISSING_IN_PACKAGE, *answer.reasons), answer.always_waits)


def _own_answer(step: Step) -> LevelInForce:
    """The answer of *step*: the one its caller worked out, else the answer of its row."""
    if step.checked is not None:
        return step.checked
    return _answer(step.row, step.high_risk, step.overrides, step.steps, step.has_preview)


def _kind(step: Step | None, package: bool) -> bool:
    """Whether the rule of a package counts for *step*: its own connector's kind, else *package*."""
    return package if step is None or step.package is None else step.package


def _step_answers(
    steps: Sequence[tuple[str, Step | None]], *, package: bool, high_risk: bool
) -> list[tuple[str, Step | None, LevelInForce]]:
    """The answer of each step that counts, by op id and highest first.

    The order of *steps* never counts. *package* and *high_risk* are the
    arguments of :func:`_step_answer`.
    """
    answers = [
        (op_id, step, answer)
        for op_id, step in steps
        if (answer := _step_answer(step, package=_kind(step, package), high_risk=high_risk))
        is not None
    ]
    return sorted(
        answers,
        key=lambda item: (
            item[0],
            -LEVELS.index(item[2].level),
            not item[2].always_waits,
            item[1] is not None,
        ),
    )


def _answer(
    row: EndpointDescriptor,
    high_risk: bool,
    overrides: Sequence[Override],
    steps: Sequence[tuple[str, Step | None]] | None,
    has_preview: bool,
) -> LevelInForce:
    level, reason = _code_level(row)
    reasons = [reason]
    always_waits = False
    raised_by_code = reason == "cannot_be_undone" or (
        reason == "imported_by_table" and row.safety_level != "destructive"
    )
    if level == "destructive" and raised_by_code and not has_preview:
        level, always_waits = "dangerous", True
        reasons.append(
            "imported_no_preview" if row.source_kind == "ingested" else "no_blast_radius_preview"
        )
    level = _raised_by_overrides(level, reasons, overrides)
    package = of_a_package(row)
    step_row_missing = False
    set_by: LevelInForce | None = None
    for op_id, _step, step_answer in _step_answers(
        steps or (), package=package, high_risk=high_risk
    ):
        # A step of a step with no stored row counts as such a step too.
        step_row_missing = step_row_missing or _MISSING_IN_PACKAGE in step_answer.reasons
        if LEVELS.index(step_answer.level) > LEVELS.index(level):
            level = step_answer.level
            set_by = step_answer
            reasons.append(f"highest_step:{op_id}")
            if step_answer is _UNKNOWN:
                reasons.append("unknown_is_destructive")
        if step_answer.always_waits and not always_waits:
            always_waits = True
            reasons.append(f"step_always_waits:{op_id}")
    set_by_missing = set_by is not None and _MISSING_IN_PACKAGE in set_by.reasons
    if package and (set_by_missing or (step_row_missing and level == "dangerous")):
        reasons.append(_MISSING_IN_PACKAGE)
    elif set_by is not None and set_by.level == "dangerous":
        reasons.extend([rule for rule in _STEP_RULES if rule in set_by.reasons][:1])
    raised_by = _high_risk_reason(row, high_risk=high_risk)
    if raised_by is not None and level != "destructive":
        level = "destructive"
        reasons.append(raised_by)
    if row.source_kind == "ingested" and row.changes_rights is True and level != "destructive":
        level = "destructive"
        reasons.append("imported_changes_rights")
    return LevelInForce(level, tuple(reasons), always_waits)
