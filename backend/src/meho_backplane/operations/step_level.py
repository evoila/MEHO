# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The level one step of a multi-step operation is checked at.

:func:`step_check` is the one place that works it out. Two callers:

* the step gate
  (:func:`~meho_backplane.operations.composite.enforce_subop_policy`), when
  the step is about to run. It passes the level and the approval flag the
  handler declares for the step, and the step's params;
* the level in force of a multi-step operation
  (:func:`~meho_backplane.operations.call_level.call_level`), for each
  declared step, before anything runs. So the approval card of the
  operation shows the level its steps are checked at.

The check, in the order of the step gate:

1. the row of the step, built in memory
   (:func:`~meho_backplane.operations.write_steps.step_gate_row`);
2. the override rows of the step's operation
   (:func:`~meho_backplane.operations.op_policy.apply_step_policy`), and
   the rules of the params, when there are params;
3. the rows the step rule reads: the row of the step itself;
4. the level in force of the row, with the stored facts of the step's
   operation (:func:`~meho_backplane.operations.call_level.call_level`).

The level of the check is the highest of these
(:func:`~meho_backplane.operations.run_step_rules.checked_level`).

Before a step runs, nobody knows what its handler will declare for it. Then
the stored row of the step's operation stands in (:func:`_stand_in`): its
level, its approval flag and its parameter schema. A write step counts at
least at :data:`~meho_backplane.operations.write_steps.WRITE_STEP_LEVEL`,
and so does a step with no stored row. So where MEHO cannot tell, the step
counts at the higher level. When the step runs, the stored row still
counts next to what the handler declares: the higher level and either
approval flag (#7998). So the step gate never checks below the preview.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, NamedTuple

from meho_backplane.operations import run_step_rules
from meho_backplane.operations.attribute_rules import LEVELS
from meho_backplane.operations.call_level import (
    LevelInForce,
    call_level,
    raised_when_called,
    stored_row_of,
    with_stored_facts,
)
from meho_backplane.operations.op_policy import apply_step_policy
from meho_backplane.operations.wait_when_set import raise_descriptor_for_params
from meho_backplane.operations.write_steps import WRITE_STEP_LEVEL, is_write_step, step_gate_row

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.db.models import EndpointDescriptor
    from meho_backplane.operations.ingest.schemas import SafetyLevel

__all__ = ["StepCheck", "step_check", "stricter_step_check"]

#: The rules of the call itself after which every call of a step waits for its own approval.
_OWN_APPROVAL_RULES = frozenset({"credential_call", "per_call_approval"})


class StepCheck(NamedTuple):
    """What one step is checked with, and the level it is checked at.

    *row* is the row of the step after policy; the step gate decides with
    it. *rule_rows* are the rows the step rule reads, *in_force* is the
    level in force of *row*, and *stored* says whether the step's operation
    has a stored row. *rules* names the rules that set the level of a step
    nobody has run yet (``step_raised_when_called``, ``declared_write_step``).
    """

    row: EndpointDescriptor
    rule_rows: list[EndpointDescriptor]
    in_force: LevelInForce
    stored: bool
    rules: tuple[str, ...] = ()

    @property
    def level(self) -> SafetyLevel:
        """The level the step is checked at: the highest of its rows and its level in force."""
        level = run_step_rules.checked_level(self.rule_rows, self.in_force.level)
        return level if level in LEVELS else "destructive"

    @property
    def own_approval(self) -> bool:
        """True when every call of the step waits for its own approval: no card covers it.

        That is a credential call, and a step its own connector marked "a
        person approves each call".
        """
        by_the_call = not _OWN_APPROVAL_RULES.isdisjoint(self.in_force.reasons)
        return by_the_call or run_step_rules.is_credential_step(self.rule_rows)

    @property
    def answer(self) -> LevelInForce:
        """The check as an answer of the level code, at :attr:`level`.

        When a row the step rule reads raises the step above its level in
        force, the answer names ``stored_step_level``.
        """
        raised = LEVELS.index(self.level) > LEVELS.index(self.in_force.level)
        reasons = (*self.in_force.reasons, *self.rules, *(("stored_step_level",) if raised else ()))
        return LevelInForce(self.level, reasons, self.in_force.always_waits)


def _stand_in(
    row: EndpointDescriptor,
    stored: EndpointDescriptor | None,
    *,
    write: bool,
    declared: tuple[str, bool] | None = None,
) -> None:
    """Give *row* the values of the step's stored row, merged with what its handler declares.

    The level, the approval flag and the parameter schema of *stored*, the
    stored row of the step's operation. A step with no stored row, and
    before the step runs a write step, count at least at
    :data:`~meho_backplane.operations.write_steps.WRITE_STEP_LEVEL`. A
    level that is not one of the four counts as ``destructive``.

    *declared* is the level and the approval flag the handler declares when
    the step runs. Then the higher level counts and either flag makes the
    step wait, so the live step gate never checks below the preview (#7998).
    The handler's parameter schema stays.
    """
    levels: list[str] = [WRITE_STEP_LEVEL] if write or stored is None else []
    approval = False
    if declared is not None:
        levels.append(declared[0])
        approval = bool(declared[1])
    if stored is not None:
        levels.append(stored.safety_level)
        approval = approval or bool(stored.requires_approval)
        if declared is None:
            row.parameter_schema = stored.parameter_schema or {}
    row.requires_approval = approval
    known = [level if level in LEVELS else "destructive" for level in levels]
    row.safety_level = max(known, key=LEVELS.index)


def _rules(
    resolved: EndpointDescriptor, stored: EndpointDescriptor | None, *, write: bool
) -> tuple[str, ...]:
    """The rules that set the level of a step nobody has run yet; see :class:`StepCheck`.

    Read before policy, from the values of the stored row that stand in.
    """
    if stored is None:
        return ()
    rules: list[str] = []
    if raised_when_called(resolved):
        rules.append("step_raised_when_called")
    below = stored.safety_level in LEVELS and LEVELS.index(stored.safety_level) < LEVELS.index(
        WRITE_STEP_LEVEL
    )
    if write and below:
        rules.append("declared_write_step")
    return tuple(rules)


async def step_check(
    tenant_id: Any,
    connector_id: str,
    op_id: str,
    target: Any,
    *,
    machine: bool,
    declared: tuple[str, bool] | None = None,
    params: dict[str, Any] | None = None,
    session: AsyncSession | None = None,
    seen: frozenset[str] = frozenset(),
) -> StepCheck:
    """Check the step *op_id* of *connector_id* on *target*; see the module text.

    *declared* is the level and the approval flag the handler declares for
    the step. The step gate passes them, with the step's *params*; the
    stored row of the step's operation still counts, and the higher level
    wins (#7998). With ``None`` the step has not run yet, and the stored
    row stands in. *machine* is true for an agent, a service login and a hosted
    agent run. *session* is a database session to read with; without one
    each read opens its own. *seen* holds the operations on the way to the
    step, for a walk over declared steps.
    """
    row = step_gate_row(connector_id, op_id, *(declared or ()))
    resolved = await with_stored_facts(tenant_id, row, session=session)
    stored = stored_row_of(resolved)
    rules: tuple[str, ...] = ()
    if declared is None:
        write = await is_write_step(tenant_id, connector_id, op_id, session=session)
        _stand_in(row, stored, write=write)
        rules = _rules(resolved, stored, write=write)
    else:
        _stand_in(row, stored, write=False, declared=declared)
    await apply_step_policy(tenant_id=tenant_id, step=row, session=session)
    if params is not None:
        # Some params make a step wait for a person, as for a called operation.
        raise_descriptor_for_params(row, params)
    rule_rows = [row]
    in_force = await call_level(
        tenant_id,
        resolved,
        target,
        params,
        machine=machine,
        session=session,
        seen=seen | {op_id},
    )
    return StepCheck(row, rule_rows, in_force, stored is not None, rules)


async def stricter_step_check(
    tenant_id: Any,
    list_connector_id: str,
    call_connector_id: str,
    op_id: str,
    target: Any,
    *,
    machine: bool,
    session: AsyncSession | None = None,
    seen: frozenset[str] = frozenset(),
) -> tuple[list[StepCheck], bool]:
    """The checks of a declared step, the stricter first, and whether it always waits.

    The step is checked on the connector its list names and on the
    connector of the call
    (:mod:`~meho_backplane.operations.governed_subops`).
    The check with the higher level counts, and on the same level the check
    that waits on every call counts
    (:mod:`~meho_backplane.operations.governed_subops`);
    else the one on the list's connector. Each check keeps its own answer
    and its own stored row (:mod:`~meho_backplane.operations.governed_subops`).
    The flag is true only when the step waits for its own approval on every
    connector it is checked on. The level walk of a
    multi-step operation and the preview of its steps both ask here.
    """
    checks = [
        await step_check(
            tenant_id, connector_id, op_id, target, machine=machine, session=session, seen=seen
        )
        for connector_id in dict.fromkeys((list_connector_id, call_connector_id))
    ]
    checks.sort(
        key=lambda found: (LEVELS.index(found.level), found.answer.always_waits), reverse=True
    )
    return checks, all(found.own_approval for found in checks)
