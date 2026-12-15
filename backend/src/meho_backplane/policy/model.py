# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Run or wait: the answer of the policy model for one call.

:func:`decide` reads only what it gets: the level in force
(:mod:`meho_backplane.policy.level`), the caller column, the role, the
admin's agent rules as cells, the outer limits, an operation rule and a
cover. It names the rule that decided. :func:`~meho_backplane.operations.decide_call.decide_call`
calls it on every request, using :func:`cells_for_call` so per-role and
per-connector ``agents`` rules apply directly at call time.

The grid, in this order (the first step that fits decides):

0. A stored ``approvals`` part that cannot be read makes every call wait
   (``model:policy_not_readable_waits``), also a ``safe`` read.
1. ``destructive`` waits (``model:destructive_waits``). Nothing below
   changes it.
   A call whose level in force always waits (*always_waits*, an imported
   operation with no preview) waits too (``model:always_waits``): no cell
   and no cover lets it run.
2. An operation rule (``approvals.operations``) waits
   (``model:operation_waits``).
3. ``safe`` runs (``model:safe_runs``).
4. A person in the web console runs ``caution`` (``model:person_runs_caution``).
5. A person waits at ``dangerous`` (``model:waits_for_person``).
6. An agent column at ``caution`` or ``dangerous`` reads its cell. A cell
   ``run`` counts only at or below the column's outer limit and the role
   limit (``model:agent_cell_runs``); above a limit the call waits
   (``model:above_limit_waits``).
7. A ``service_agent`` call that would wait runs with a cover: a standing
   grant (``model:standing_grant_runs``) or a run approval
   (``model:run_approval_runs``).
8. Else the call waits (``model:waits_for_person``).

Role refusals are not part of this function: ``policy_gate`` runs them
first. A ``runner`` keeps its own path (:func:`column_of` gives ``None``).
The kind ``system`` uses the ``personal_agent`` column. A hosted agent run
asks twice and takes :func:`stricter`.

:func:`cells_of` reads the cells, the limits and the stricter approvals
from the stored policy files. It reads only the parts ``agents``,
``limits`` and ``approvals``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal, NamedTuple

from meho_backplane.operations.attribute_rules import LEVELS
from meho_backplane.policy.agent_rules import ROLE_LIMITS as RULE_ROLE_LIMITS
from meho_backplane.policy.agent_rules import AgentRule, rule_for, rules_from_document
from meho_backplane.policy.approvals_part import (
    OperationRule,
    Role,
    Stricter,
    stricter_approvals,
)
from meho_backplane.policy.limits import LIMIT_LEVELS, agent_limit

__all__ = [
    "AGENT_COLUMNS",
    "CELL_LEVELS",
    "POLICY_NOT_READABLE_WAITS",
    "ROLE_LIMITS",
    "AgentLimits",
    "CallerColumn",
    "Cell",
    "Cover",
    "ModelAnswer",
    "PolicyCells",
    "cells_for_call",
    "cells_of",
    "column_of",
    "decide",
    "stricter",
]

CallerColumn = Literal["person", "personal_agent", "service_agent"]
AgentColumn = Literal["personal_agent", "service_agent"]
Cell = Literal["wait", "run"]
Cover = Literal["standing_grant", "run_approval"]
Answer = Literal["run", "wait"]

#: The caller columns that read the admin's agent rules.
AGENT_COLUMNS: Final[tuple[AgentColumn, ...]] = ("personal_agent", "service_agent")

#: The rule of a call that waits because a stored part of the policy cannot be read.
POLICY_NOT_READABLE_WAITS: Final[str] = "model:policy_not_readable_waits"

#: The levels an agent rule can let run. ``safe`` always runs, ``destructive`` always waits.
CELL_LEVELS: Final[tuple[str, ...]] = ("caution", "dangerous")

#: How far a call may run without a person, by the caller's role.
ROLE_LIMITS: Final[Mapping[Role, str]] = {
    "Reader": "safe",
    "Operator": "caution",
    "Admin": "dangerous",
    "Platform Admin": "dangerous",
}


@dataclass(frozen=True)
class PolicyCells:
    """For each agent column and each of ``caution`` and ``dangerous``: wait or run."""

    personal_agent_caution: Cell = "wait"
    personal_agent_dangerous: Cell = "wait"
    service_agent_caution: Cell = "wait"
    service_agent_dangerous: Cell = "wait"

    @classmethod
    def default(cls) -> PolicyCells:
        """The default policy: every cell waits."""
        return cls()

    def cell(self, column: AgentColumn, level: str) -> Cell:
        """The cell of *column* at *level* (``caution`` or ``dangerous``)."""
        value: Cell = getattr(self, f"{column}_{level}")
        return value


@dataclass(frozen=True)
class AgentLimits:
    """The install's outer limit for each kind of agent. The default is ``safe``."""

    personal_agent: str = "safe"
    service_agent: str = "safe"


class ModelAnswer(NamedTuple):
    """``run`` or ``wait``, and the rule that decided."""

    answer: Answer
    rule: str


def column_of(caller_kind: str) -> CallerColumn | None:
    """The column of a kind of caller. ``system`` reads ``personal_agent``; a runner has none."""
    if caller_kind == "system":
        return "personal_agent"
    if caller_kind in ("person", "personal_agent", "service_agent"):
        return caller_kind  # type: ignore[return-value]
    return None


def _at_or_below(level: str, limit: str) -> bool:
    return LIMIT_LEVELS.index(level) <= LIMIT_LEVELS.index(limit)


def _agent_answer(
    level: str, column: AgentColumn, role: Role, cells: PolicyCells, limits: AgentLimits
) -> ModelAnswer:
    if cells.cell(column, level) == "wait":
        return ModelAnswer("wait", "model:waits_for_person")
    if _at_or_below(level, getattr(limits, column)) and _at_or_below(level, ROLE_LIMITS[role]):
        return ModelAnswer("run", "model:agent_cell_runs")
    return ModelAnswer("wait", "model:above_limit_waits")


def decide(
    level: str,
    column: CallerColumn,
    role: Role,
    cells: PolicyCells,
    limits: AgentLimits,
    op_rule: OperationRule | None,
    cover: Cover | None,
    *,
    always_waits: bool,
) -> ModelAnswer:
    """Run or wait for one call; see the grid in the module docstring.

    A *level* that is not one of the four counts as ``destructive``.
    *always_waits* is :attr:`~meho_backplane.policy.level.LevelInForce.always_waits`.
    It has no default: every caller must say it.
    """
    if op_rule is not None and op_rule.not_readable:
        # A stored part that cannot be read counts as the strictest part there could be.
        return ModelAnswer("wait", POLICY_NOT_READABLE_WAITS)
    if level not in LEVELS or level == "destructive":
        return ModelAnswer("wait", "model:destructive_waits")
    if always_waits:
        return ModelAnswer("wait", "model:always_waits")
    if op_rule is not None:
        return ModelAnswer("wait", "model:operation_waits")
    if level == "safe":
        return ModelAnswer("run", "model:safe_runs")
    if column == "person":
        if level == "caution":
            return ModelAnswer("run", "model:person_runs_caution")
        return ModelAnswer("wait", "model:waits_for_person")
    answer = _agent_answer(level, column, role, cells, limits)
    if answer.answer == "wait" and column == "service_agent" and cover is not None:
        return ModelAnswer("run", f"model:{cover}_runs")
    return answer


def stricter(a: ModelAnswer, b: ModelAnswer) -> ModelAnswer:
    """The stricter of two answers: ``wait`` wins; on a tie, *a*."""
    return b if a.answer == "run" and b.answer == "wait" else a


def _cell_runs(rules: list[AgentRule], level: str) -> bool:
    """True when the rules let every role that can reach *level* run it, on every connector.

    The cells have no role and no connector. So a rule that names
    connectors only counts when it is stricter.
    """
    roles = [role for role, limit in RULE_ROLE_LIMITS.items() if _at_or_below(level, limit)]
    for role in roles:
        of_role = [rule for rule in rules if role in rule.roles]
        general = [rule for rule in of_role if not rule.connectors]
        if not general or any(not _at_or_below(level, rule.up_to) for rule in of_role):
            return False
    return bool(roles)


def cells_of(
    install_document: Any, tenant_document: Any
) -> tuple[PolicyCells, AgentLimits, Stricter]:
    """The global cells, the outer limits and the stricter approvals of the stored policies.

    *install_document* is the install's stored policy, *tenant_document*
    the tenant's (``None`` when it has none). The rules (``agents``) come
    from the tenant's file, the limits from the install's file, the
    stricter approvals from both.
    """
    rules = rules_from_document(tenant_document)
    cells = {
        f"{column}_{level}": "run"
        if _cell_runs([r for r in rules if r.caller == column], level)
        else "wait"
        for column in AGENT_COLUMNS
        for level in CELL_LEVELS
    }
    limits = AgentLimits(
        personal_agent=agent_limit(install_document, "personal_agent"),
        service_agent=agent_limit(install_document, "service_agent"),
    )
    return (
        PolicyCells(**cells),  # type: ignore[arg-type]
        limits,
        stricter_approvals(install_document, tenant_document),
    )


def cells_for_call(
    install_document: Any,
    tenant_document: Any,
    *,
    role: Role,
    connector_id: str | None,
) -> tuple[PolicyCells, AgentLimits]:
    """Resolve the effective agent cells and limits for one call's *role* and *connector_id*.

    Uses :func:`~meho_backplane.policy.agent_rules.rule_for` per caller
    column so connector-scoped and single-role ``agents`` rules take effect
    directly at call time, while keeping outer limits, role limits, and
    ``destructive`` waits enforced by :func:`decide`. Fails closed
    (returns :meth:`PolicyCells.default`) when *connector_id* is missing or
    blank so an unknown connector can never bypass a stricter connector rule.
    """
    limits = AgentLimits(
        personal_agent=agent_limit(install_document, "personal_agent"),
        service_agent=agent_limit(install_document, "service_agent"),
    )
    conn = connector_id.strip() if isinstance(connector_id, str) else ""
    if not conn:
        return PolicyCells.default(), limits
    rules = rules_from_document(tenant_document)
    cells: dict[str, Cell] = {}
    for column in AGENT_COLUMNS:
        matched = rule_for(rules, role, conn, caller=column)
        for level in CELL_LEVELS:
            cells[f"{column}_{level}"] = (
                "run" if matched is not None and _at_or_below(level, matched.up_to) else "wait"
            )
    return PolicyCells(**cells), limits
