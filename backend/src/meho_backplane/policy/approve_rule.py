# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Who may approve one waiting request.

:func:`may_approve` is pure. The approve and the reject of a waiting request
and the approve of a run approval ask it
(:func:`~meho_backplane.operations.approval_queue.check_may_decide`).
:func:`roles_that_may_approve` asks it for every role: it is the one list of
who may approve that ``meho policy explain`` and the web console show.

* A Reader approves nothing (``approve:reader_never``), also with the
  ``approver`` flag.
* An Operator approves ``safe``, ``caution`` and ``dangerous``
  (``approve:operator_up_to_dangerous``).
* An Admin and a Platform Admin approve every level (``approve:admin_all``).

The relation of the person who approves to the request (their own request,
their own agent's, any agent's, another person's) does not change the
table. A request whose requester is not known needs the higher of two roles:
the role for its own level and the role for ``destructive``, each with the
stricter entries.
A stricter entry of the policy file (:mod:`meho_backplane.policy.approvals_part`)
raises the role that is needed (``approve:stricter_level``,
``approve:stricter_operation``). It never lowers it.

A stored part of the policy file that cannot be read is neither a stricter
entry nor "no entry": MEHO cannot tell what it says, so it acts as if the
part said the strictest thing. Only a Platform Admin may approve, reject or
turn down (``approve:policy_not_readable``), until a Platform Admin stores
the policy file again.

A machine login is not a role here: ``_check_reviewer_role`` in
:mod:`meho_backplane.operations.approval_queue` keeps refusing it.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final, Literal, NamedTuple

from meho_backplane.operations.attribute_rules import LEVELS
from meho_backplane.policy.approvals_part import (
    DEFAULT_APPROVER,
    ROLES,
    Role,
    Stricter,
)

__all__ = [
    "POLICY_NOT_READABLE_RULE",
    "RELATIONS",
    "ApproveAnswer",
    "Relation",
    "may_approve",
    "role_with_article",
    "roles_in_words",
    "roles_that_may_approve",
]

#: The rule of a "no" when a stored part of the policy file cannot be read.
POLICY_NOT_READABLE_RULE: Final[str] = "approve:policy_not_readable"

Relation = Literal["own", "own_agent", "any_agent", "other_person", "unknown_requester"]

#: Every relation, in the order the docs list them.
RELATIONS: Final[tuple[Relation, ...]] = (
    "own",
    "own_agent",
    "any_agent",
    "other_person",
    "unknown_requester",
)

#: The rule of the default table for each role.
_TABLE_RULE: Final[dict[Role, str]] = {
    "Reader": "approve:reader_never",
    "Operator": "approve:operator_up_to_dangerous",
    "Admin": "approve:admin_all",
    "Platform Admin": "approve:admin_all",
}


class ApproveAnswer(NamedTuple):
    """Yes or no, and the rule that decided."""

    yes: bool
    rule: str


def _needed_for(level: str, role: Role, stricter: Stricter | None) -> tuple[Role, str]:
    """The role needed for *level* with the level entry, and the rule that set it."""
    needed, rule = DEFAULT_APPROVER[level], _TABLE_RULE[role]
    by_level = stricter.levels.get(level) if stricter is not None else None
    if by_level is not None and ROLES.index(by_level) > ROLES.index(needed):
        needed, rule = by_level, "approve:stricter_level"
    return needed, rule


def may_approve(
    role: Role, level: str, *, relation: Relation, stricter: Stricter | None = None
) -> ApproveAnswer:
    """True when *role* may approve a request at *level*.

    A *level* that is not one of the four counts as ``destructive``. When
    *relation* is ``unknown_requester``, the role needed is the higher of the
    role for *level* and the role for ``destructive``, each with the stricter
    entries.
    """
    if stricter is not None and stricter.not_readable_in:
        # A Platform Admin passes every stricter entry the part could hold;
        # everybody else, a Reader too, is refused by this rule.
        return ApproveAnswer(role == "Platform Admin", POLICY_NOT_READABLE_RULE)
    if role == "Reader":
        return ApproveAnswer(False, "approve:reader_never")
    if level not in LEVELS:
        level = "destructive"
    needed, rule = _needed_for(level, role, stricter)
    if relation == "unknown_requester":
        worst, worst_rule = _needed_for("destructive", role, stricter)
        if ROLES.index(worst) > ROLES.index(needed):
            needed, rule = worst, worst_rule
    if stricter is not None:
        operation = stricter.operation
        if operation is not None and ROLES.index(operation.approver) > ROLES.index(needed):
            needed, rule = operation.approver, "approve:stricter_operation"
    return ApproveAnswer(ROLES.index(role) >= ROLES.index(needed), rule)


def roles_that_may_approve(
    level: str, *, relation: Relation, stricter: Stricter | None = None
) -> tuple[Role, ...]:
    """The roles that may approve a request at *level*, the lowest first.

    Every role :func:`may_approve` answers yes for. A Platform Admin is in
    every list, and a Reader in none.
    """
    return tuple(
        role for role in ROLES if may_approve(role, level, relation=relation, stricter=stricter).yes
    )


def role_with_article(role: str) -> str:
    """``an Operator``, ``an Admin``, ``a Platform Admin``."""
    return f"an {role}" if role[:1] in "AO" else f"a {role}"


def roles_in_words(roles: Sequence[str]) -> str:
    """``an Operator, an Admin or a Platform Admin``; ``nobody`` for no role."""
    if not roles:
        return "nobody"
    names = [role_with_article(role) for role in roles]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " or " + names[-1]
