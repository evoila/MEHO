# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval side of the policy evaluator: may this person approve this request?

:func:`may_approve` answers in the order of
:func:`~meho_backplane.operations.approval_rights.approve_right`:

1. **Floor:** only a person approves. Agents, services and runners never do.
2. A ``read_only`` person without the approver flag cannot decide.
3. Only a pending request can be approved.
4. **Floor:** only an admin approves a change of rights, and only with a
   click in the web interface. A change of a login's or a group's rights
   also follows the rules on who the change is for (``grant_refusal``).
5. The one approve rule
   (:func:`~meho_backplane.policy.approve_rule.may_approve`), with the
   person's role in the tenant, the level, the relation to the request and
   the stricter entries of the stored policy files that the decision
   loaded (:attr:`ApprovalAsk.stricter`). This module only asks it.
6. The role floor of the operation.

It does not check what the approve checks at the moment of the click: the
sign-in age, the deadline, the params and the preview binding.

The function is pure. It is part of the old policy evaluator: no code of
MEHO calls it, and it decides nothing (:mod:`meho_backplane.policy.shadow`).
"""

from __future__ import annotations

from dataclasses import dataclass

from meho_backplane.auth.operator import TenantRole
from meho_backplane.operations.role_floors import role_floor_denial
from meho_backplane.policy.approvals_part import Role, Stricter
from meho_backplane.policy.approve_rule import Relation
from meho_backplane.policy.approve_rule import may_approve as approve_rule
from meho_backplane.policy.evaluate import Asker, RuleRef, RuleSource

__all__ = ["ApprovalAsk", "may_approve"]


@dataclass(frozen=True)
class ApprovalAsk:
    """The facts of one approval request that the answer depends on.

    ``risk`` and ``waits_because`` are what the dispatcher stamped on the
    request. ``rights_change`` is the rights-change mark. ``grant_refusal``
    is the refusal text of today's check of who a login or group change is
    for, or ``None``. No code reads ``break_glass``.
    """

    requester_sub: str
    op_id: str
    risk: str | None
    pending: bool = True
    waits_because: str | None = None
    rights_change: bool = False
    grant_refusal: str | None = None
    break_glass: bool = False
    #: The casefolded subs of the people behind the agent, service or
    #: runner login that asked (:mod:`meho_backplane.operations.people_behind`).
    people_behind: frozenset[str] = frozenset()
    #: A machine login asked and MEHO knows nobody behind it.
    requester_unknown: bool = False
    #: The stricter entries of the stored policy files for this request, as
    #: the decision loaded them. ``None`` asks the default table only.
    stricter: Stricter | None = None


def _no(rule_id: str, text: str, *, source: RuleSource = "default") -> tuple[bool, RuleRef]:
    return False, RuleRef(source=source, rule_id=rule_id, text=text)


def _is_admin(asker: Asker) -> bool:
    is_admin = asker.tenant_role is TenantRole.TENANT_ADMIN or "platform_admin" in asker.roles
    return is_admin and asker.tenant_chosen


def _rights_change_refusal(asker: Asker) -> tuple[bool, RuleRef] | None:
    if not _is_admin(asker):
        return _no("rights_change", "only an admin approves a change of rights", source="floor")
    if asker.via != "web":
        return _no(
            "rights_change",
            "approve this change of rights in the web console",
            source="floor",
        )
    return None


def _platform_admin(asker: Asker) -> bool:
    return "platform_admin" in asker.roles and asker.tenant_chosen


def _tenant_role(asker: Asker) -> TenantRole:
    """The role the asker approves with: a platform admin is ``tenant_admin`` in every tenant."""
    return TenantRole.TENANT_ADMIN if _platform_admin(asker) else asker.tenant_role


def _role(asker: Asker) -> Role:
    """The asker's role in the tenant, in the words of the approve rule."""
    if _tenant_role(asker) is TenantRole.TENANT_ADMIN:
        return "Platform Admin" if "platform_admin" in asker.roles else "Admin"
    if asker.tenant_role is TenantRole.OPERATOR:
        return "Operator"
    return "Reader"


def _relation(asker: Asker, ask: ApprovalAsk) -> Relation:
    mine = asker.sub.casefold()
    if mine == ask.requester_sub.casefold():
        return "own"
    if ask.requester_unknown:
        return "unknown_requester"
    if mine in ask.people_behind:
        return "own_agent"
    return "other_person"


def _group_rule(asker: Asker, ask: ApprovalAsk) -> tuple[bool, RuleRef]:
    if ask.rights_change and (refusal := _rights_change_refusal(asker)) is not None:
        return refusal
    if ask.grant_refusal is not None:
        return _no("grant_change", ask.grant_refusal, source="floor")
    risk, relation = ask.risk or "destructive", _relation(asker, ask)
    answer = approve_rule(_role(asker), risk, relation=relation, stricter=ask.stricter)
    return answer.yes, RuleRef(source="default", rule_id=answer.rule, text=answer.rule)


def may_approve(asker: Asker, ask: ApprovalAsk) -> tuple[bool, RuleRef]:
    """Return whether *asker* may approve the request *ask*, and the rule that decided."""
    if asker.kind != "person":
        return _no(
            "only_a_person_approves", "agents, services and runners never approve", source="floor"
        )
    if _tenant_role(asker) is TenantRole.READ_ONLY and "approver" not in asker.roles:
        return _no("no_approval_access", "read_only without the approver flag")
    if not ask.pending:
        return _no("not_pending", "only a pending request can be approved")
    allowed, rule = _group_rule(asker, ask)
    if not allowed:
        return allowed, rule
    denial = role_floor_denial(ask.op_id, _tenant_role(asker))
    if denial is not None:
        return _no("role_floor", denial, source="role_floor")
    return allowed, rule
