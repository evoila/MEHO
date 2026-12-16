# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Which roles may decide a waiting request: the one list every surface shows.

:func:`deciders_of` answers for a request, with the stored policy files:
which roles may approve it, as a second person with a click in the web
console. ``meho policy explain`` shows this list, the request window of the
web console shows it, and the refusal of a person whose role is too low
names its lowest role.

The list asks the function that the approve and the reject ask
(:func:`~meho_backplane.operations.approval_queue.may_decide`), once per
role, with a second person who clicks in the web console
(:func:`~meho_backplane.operations.approval_queue.second_person`). So the
list names exactly the roles whose click goes through: the change of
rights, the change in MEHO's own login realm, the one approve rule and the
role the operation needs all decide it, as at the click.

The list names no role, and says why, for a request whose status is
``expired``, for a stored approval card that is not an object
(:data:`CANNOT_TELL`), and for a change of rights whose login or group is
not known.

:func:`who_may_decide` asks first the two checks that the approve asks for
every person, in the order of the approve: has the deadline of the request
passed, and can the change still run
(:func:`~meho_backplane.operations.grant_approval.nobody_approves_reason`)?
When the deadline has passed, no role may decide, and the answer holds the
expiry reason. When the change cannot run, no role may decide, and the
answer holds the stored refusal. When a part fails, the answer is "no role"
too: MEHO never names an approver it is not sure of.

The answer is about roles. What the approve checks for one person stays
with the approve: the person's own request, the person's own login, the
sign-in and the place of the click.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

import structlog

from meho_backplane.db.models import ApprovalRequestStatus
from meho_backplane.operations.approval_queue import (
    EXPIRED_REASON_MESSAGES,
    ApprovalExpiredReason,
    ApproveDecision,
    ApprovePolicy,
    SelfApprovalForbiddenError,
    UnauthorizedApprovalError,
    _deadline_has_passed,
    _now,
    _resolve_default_ttl,
    approval_risk_level,
    may_decide,
    second_person,
)
from meho_backplane.operations.grant_approval import (
    RIGHTS_OF_A_LOGIN_RULE,
    nobody_approves_reason,
    unknown_login_or_group,
)
from meho_backplane.policy.approvals_part import ROLES, Role
from meho_backplane.policy.approve_rule import may_approve, role_with_article, roles_in_words

if TYPE_CHECKING:
    from meho_backplane.db.models import ApprovalRequest

__all__ = [
    "CANNOT_TELL",
    "Deciders",
    "deciders_of",
    "who_may_decide",
]

_log = structlog.get_logger(__name__)

#: The refusal when MEHO cannot work out who may decide a request.
CANNOT_TELL: Final[str] = (
    "MEHO cannot tell who may approve this request. It cannot be approved. Send a new request."
)


@dataclass(frozen=True)
class Deciders:
    """The roles that may decide a request, and the rule that says so.

    ``roles`` is empty when no role may decide; ``refusal`` then says why,
    in the words the approve uses. ``rule`` is the rule that sets the
    lowest role (``None`` with a stored refusal of the operation's own
    check, with a deadline that has passed, and when MEHO cannot tell).
    With no role, the approve is off for every person, and a person who
    may decide the request can still reject it.
    """

    roles: tuple[Role, ...]
    rule: str | None = None
    refusal: str | None = None

    @property
    def lowest(self) -> Role | None:
        """The lowest role that may decide, or ``None`` when no role may."""
        return self.roles[0] if self.roles else None

    @property
    def lowest_in_words(self) -> str | None:
        """``an Admin`` or ``a Platform Admin``; ``None`` when no role may decide."""
        return role_with_article(self.roles[0]) if self.roles else None

    @property
    def in_words(self) -> str:
        """``an Operator, an Admin or a Platform Admin``; ``nobody`` for no role."""
        return roles_in_words(self.roles)


def deciders_of(
    request: ApprovalRequest, policy: ApprovePolicy, *, roles: tuple[Role, ...] = ROLES
) -> Deciders:
    """The roles that may decide *request* as a second person in the web console.

    *policy* is the stored policy files
    (:func:`~meho_backplane.operations.approval_queue.load_approve_policy`).
    *roles* are the roles to ask about, lowest first; the default is every
    role. It reads nothing and writes nothing. See the module text for the
    parts. When a part fails, no role is named (:data:`CANNOT_TELL`).
    """
    try:
        return _deciders_of(request, policy, roles)
    except Exception:
        _log.warning("deciders_cannot_tell", op_id=request.op_id, exc_info=True)
        return Deciders((), None, CANNOT_TELL)


def _deciders_of(
    request: ApprovalRequest, policy: ApprovePolicy, roles: tuple[Role, ...]
) -> Deciders:
    if not isinstance(request.proposed_effect, dict):
        return Deciders((), None, CANNOT_TELL)
    if request.status == ApprovalRequestStatus.EXPIRED.value:
        return Deciders((), None, EXPIRED_REASON_MESSAGES[ApprovalExpiredReason.DEADLINE_PASSED])
    unknown = unknown_login_or_group(request)
    if unknown is not None:
        return Deciders((), RIGHTS_OF_A_LOGIN_RULE, f"{unknown}.")
    allowed: list[ApproveDecision] = []
    refused: dict[Role, str | None] = {}
    for role in roles:
        try:
            allowed.append(may_decide(second_person(role, request), request, policy))
        except (UnauthorizedApprovalError, SelfApprovalForbiddenError) as exc:
            refused[role] = exc.rule
    if not allowed:
        return Deciders((), None, CANNOT_TELL)
    lowest = allowed[0]
    return Deciders(
        tuple(decision.role for decision in allowed), _rule_of(lowest, refused, request, policy)
    )


def _rule_of(
    lowest: ApproveDecision,
    refused: dict[Role, str | None],
    request: ApprovalRequest,
    policy: ApprovePolicy,
) -> str | None:
    """The rule that sets the lowest role that may decide.

    The approve rule's own rule, unless the approve rule lets the role just
    below approve and another check refuses it (a change of rights, the
    login realm or the role the operation needs): then that check's rule.
    """
    index = ROLES.index(lowest.role)
    below = ROLES[index - 1] if index > 0 else None
    if below is None or below not in refused:
        return lowest.rule
    level = approval_risk_level(request)
    stricter = policy.stricter(request.op_id)
    if not may_approve(below, level, relation=lowest.relation, stricter=stricter).yes:
        return lowest.rule
    return refused[below]


async def who_may_decide(request: ApprovalRequest, policy: ApprovePolicy) -> Deciders:
    """:func:`deciders_of`, after the deadline check and the check that the change can still run.

    The approve asks both for every person before it asks who may decide,
    in this order. Call it for a request that waits. When the deadline has
    passed, no role may decide it, and ``refusal`` is the expiry reason
    (the deadline check is the one the approve uses, so it also holds
    before the background job marks the request as expired). When the
    change cannot run, no role may decide it, and ``refusal`` is the stored
    refusal. When MEHO cannot work out the answer, no role is named either
    (:data:`CANNOT_TELL`).
    """
    try:
        if _deadline_has_passed(request, _now(), _resolve_default_ttl()):
            expired = EXPIRED_REASON_MESSAGES[ApprovalExpiredReason.DEADLINE_PASSED]
            return Deciders((), None, expired)
        cannot_run = await nobody_approves_reason(
            request.op_id, request.proposed_effect, request.params, request.tenant_id, stored=True
        )
    except Exception:
        _log.warning("who_may_decide_cannot_tell", op_id=request.op_id, exc_info=True)
        return Deciders((), None, CANNOT_TELL)
    if cannot_run is not None:
        return Deciders((), None, cannot_run)
    return deciders_of(request, policy)
