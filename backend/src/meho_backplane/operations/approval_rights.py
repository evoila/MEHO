# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""May this person approve this request? The answer the surfaces show.

The command line (``meho approvals list`` / ``show``, through the REST
fields ``may_approve`` and ``may_approve_reason``) and the web interface
(the sign, the Approve button and the Deny button in the request window)
show, for each request, whether the person may approve it and why not.

:func:`approve_right` asks the function that
:func:`~meho_backplane.operations.approval_queue.approve_request` and
:func:`~meho_backplane.operations.approval_queue.reject_request` ask
(:func:`~meho_backplane.operations.approval_queue.check_may_decide`), so
the sign never says something else than the approve or the reject does:

1. A machine login never approves (:func:`_check_reviewer_role`).
2. A ``read_only`` person without the ``approver`` flag cannot decide.
   :func:`decide_refusal` gives these first two answers.
3. Only a ``pending`` request can be approved.
4. Who may decide (``check_may_decide``): a change of rights only for an
   admin, with a click in the web interface; then
   :func:`~meho_backplane.policy.approve_rule.may_approve` with the
   person's role, the level in force, the person's relation to the request
   and the stricter entries of the stored policy files; then the role
   floor of the operation. The caller loads the policy files once
   (:func:`~meho_backplane.operations.approval_queue.load_approve_policy`)
   and passes them for every request it asks about.

A person who may not approve a request may not reject it: the reject asks
the same function. So the answer also says whether the person may reject.

The answer is about the person and the request. It does not check what
the approve checks at the moment of the click: the sign-in age, the
deadline, the params and the preview binding. Those can change between
the read and the click, and the approve still checks them.

The answer is a read. It writes nothing.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from enum import StrEnum

import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations.approval_deciders import CANNOT_TELL
from meho_backplane.operations.approval_queue import (
    POLICY_NOT_READABLE_RULE,
    ApprovalCardUnreadableError,
    ApprovalGroupForbiddenError,
    ApprovalRoleFloorError,
    ApproveDecision,
    ApprovePolicy,
    NonHumanApprovalError,
    RightsChangeApprovalError,
    SelfApprovalForbiddenError,
    UnauthorizedApprovalError,
    _check_reviewer_role,
    check_may_decide,
)
from meho_backplane.operations.grant_approval import nobody_approves_on_policy

__all__ = [
    "WEB_APPROVAL_HINT",
    "ApproveRight",
    "ApproveRightReason",
    "approve_right",
    "approve_right_any_status",
    "approve_right_on_list",
    "cannot_run_on_list",
    "decide_refusal",
    "refusal_when_change_cannot_run",
    "right_when_card_cannot_be_read",
    "self_approval_confirmation",
]

_log = structlog.get_logger(__name__)

#: Ends every approve refusal, on the command line and in the web interface.
WEB_APPROVAL_HINT = (
    "The web interface is the normal place to approve: "
    "it shows for each request whether you may approve it."
)


class ApproveRightReason(StrEnum):
    """Why a person may or may not approve a request.

    The value is sent as ``may_approve_reason`` on the REST views.

    * ``ok`` — another person's change; this person may approve it.
    * ``own_change`` — the person's own change, or their own agent's. With
      ``may_approve`` true the approve rule allows it; with false, it
      refuses it.
    * ``wrong_group`` — another person's or an agent's change, and the
      approve rule does not let the person's role approve it.
    * ``role_too_low`` — the operation needs a higher role from the person
      who approves it.
    * ``rights_change`` — a change of rights, and the person is the
      requester or not an admin.
    * ``no_approval_access`` — a ``read_only`` person without the
      ``approver`` flag.
    * ``not_a_person`` — an AI tool or another machine login.
    * ``not_pending`` — the request is already decided, expired or
      withdrawn.
    * ``cannot_tell`` — the stored approval card cannot be read, so MEHO
      cannot tell who may approve. Only the request window of the web
      console gives it (:func:`right_when_card_cannot_be_read`).
    * ``policy_not_readable`` — a stored part of the policy cannot be read,
      so only a Platform Admin may approve until a Platform Admin stores
      the policy again.
    * ``cannot_run`` — the change cannot run any more, so nobody can
      approve it: for example a policy import whose stored policy changed
      after it was asked for. Only the approvals list and the "approve in
      order" window give it (:func:`approve_right_on_list`).
    """

    OK = "ok"
    OWN_CHANGE = "own_change"
    WRONG_GROUP = "wrong_group"
    ROLE_TOO_LOW = "role_too_low"
    RIGHTS_CHANGE = "rights_change"
    NO_APPROVAL_ACCESS = "no_approval_access"
    NOT_A_PERSON = "not_a_person"
    NOT_PENDING = "not_pending"
    CANNOT_TELL = "cannot_tell"
    POLICY_NOT_READABLE = "policy_not_readable"
    CANNOT_RUN = "cannot_run"


@dataclass(frozen=True)
class ApproveRight:
    """The answer of :func:`approve_right`.

    ``rule`` is the :class:`ApproveDecision` that would allow the approval,
    or ``None`` when the person may not approve. ``message`` is plain text
    for the web interface. For a refusal it is the text the approve shows
    when it refuses: for an own change, who may approve it and where to ask.
    """

    may_approve: bool
    reason: ApproveRightReason
    rule: ApproveDecision | None
    message: str

    @property
    def self_approval(self) -> bool:
        """``True`` when the person may approve, and it is their own change."""
        return self.rule is not None and self.rule.self_approval


def _allowed(decision: ApproveDecision) -> ApproveRight:
    """Build the answer for a person the checks allow."""
    if decision.self_approval:
        message = (
            f"This is your own change. You may approve it (rule {decision.rule}). "
            "The audit log records it as a self-approval."
        )
        reason = ApproveRightReason.OWN_CHANGE
    else:
        message = "You may approve this change."
        reason = ApproveRightReason.OK
    return ApproveRight(may_approve=True, reason=reason, rule=decision, message=message)


def _reason_of(rule: str | None, otherwise: ApproveRightReason) -> ApproveRightReason:
    """``policy_not_readable`` for a refusal by that rule, else *otherwise*."""
    if rule == POLICY_NOT_READABLE_RULE:
        return ApproveRightReason.POLICY_NOT_READABLE
    return otherwise


def _refused(reason: ApproveRightReason, message: str) -> ApproveRight:
    """Build the answer for a person the checks refuse."""
    return ApproveRight(may_approve=False, reason=reason, rule=None, message=message)


def self_approval_confirmation(rule: ApproveDecision | None) -> str | None:
    """Return the confirmation line after a self-approval, else ``None``.

    *rule* is the :class:`ApproveDecision` that allowed the approval. The
    web interface shows this line after the click.
    """
    if rule is None or not rule.self_approval:
        return None
    return (
        f"You approved your own change (rule {rule.rule}). "
        "The audit log records it as a self-approval."
    )


def approve_right(
    operator: Operator, request: ApprovalRequest, *, policy: ApprovePolicy
) -> ApproveRight:
    """Return whether *operator* may approve *request*, and why not.

    Asks :func:`~meho_backplane.operations.approval_queue.check_may_decide`,
    as the approve and the reject do, and turns each refusal into an
    answer. Raises nothing. A person who may not approve may not reject
    either. *policy* is the stored policy files
    (:func:`~meho_backplane.operations.approval_queue.load_approve_policy`),
    loaded once by the caller, so the answer matches the click. The caller
    must pass it: the files can hold stricter entries.
    """
    return _right(operator, request, policy, check_pending=True)


def approve_right_any_status(
    operator: Operator, request: ApprovalRequest, *, policy: ApprovePolicy
) -> ApproveRight:
    """Like :func:`approve_right`, but without the "still pending" check.

    The push messages (:mod:`meho_backplane.web_push.recipients`) ask who
    may approve a request also after it was decided: its decision message
    goes to the same people as its first message.
    """
    return _right(operator, request, policy, check_pending=False)


def approve_right_on_list(
    operator: Operator, request: ApprovalRequest, *, policy: ApprovePolicy
) -> ApproveRight:
    """:func:`approve_right`, and no approve for a request that cannot run now.

    The approvals list and the "approve in order" window ask it for each row.
    A request whose operation says, from the stored policy files in *policy*,
    that it cannot run (a policy import planned against a policy that changed
    since) is refused for every person, with that reason in plain words
    (``cannot_run``). *policy* is read once for the whole list, so the list
    reads nothing per row. When the check fails, MEHO cannot tell, and the
    answer is a refusal too. The approve still runs the whole check at the
    click. A refusal the approve gives before it reads the request stays.

    The request window does not ask it: there a person who may decide a
    request that cannot run can still reject it.
    """
    right = approve_right(operator, request, policy=policy)
    if right.reason in _BEFORE_THE_REQUEST:
        return right
    refusal = cannot_run_on_list(request, operator.tenant_id, policy)
    if refusal is None:
        return right
    return _refused(ApproveRightReason.CANNOT_RUN, refusal)


def cannot_run_on_list(
    request: ApprovalRequest, tenant_id: uuid.UUID, policy: ApprovePolicy
) -> str | None:
    """Why nobody can approve *request* now, from the stored policy files, or ``None``.

    *policy* is the stored policy files of *tenant_id*, read once for the
    whole list. A request of another tenant, or a check that fails, gives
    :data:`~meho_backplane.operations.approval_deciders.CANNOT_TELL`: MEHO
    never offers an approve it is not sure of. Reads nothing.
    """
    try:
        # *policy* holds the stored policy of *tenant_id* only.
        if request.tenant_id != tenant_id:
            raise ValueError("the request is not of the tenant whose policy was read")
        return nobody_approves_on_policy(request, policy.install, policy.tenant)
    except Exception:
        _log.warning("cannot_run_on_list_cannot_tell", op_id=request.op_id, exc_info=True)
        return CANNOT_TELL


#: The refusals the approve gives before it reads anything of the request.
_BEFORE_THE_REQUEST: frozenset[ApproveRightReason] = frozenset(
    {
        ApproveRightReason.NOT_A_PERSON,
        ApproveRightReason.NO_APPROVAL_ACCESS,
        ApproveRightReason.NOT_PENDING,
    }
)


def refusal_when_change_cannot_run(right: ApproveRight, refusal: str) -> ApproveRight:
    """The refusal *right* with the text *refusal*, for a request nobody can approve.

    *right* is the answer of :func:`approve_right` for a person it refuses.
    *refusal* is the reason of
    :func:`~meho_backplane.operations.approval_deciders.who_may_decide`
    when it names no role (the change cannot run any more, the deadline
    has passed, or MEHO cannot tell): nobody can approve. So the sign shows it
    and names no approver, where the refusal of the role check would send
    the person to a role that cannot approve either. An answer that allows
    the person stays as it is (the caller shows the refusal next to it: the
    person can still reject). So does a refusal the approve gives before it
    reads the request: a machine login, no approval access, a request that
    is not pending. And so does a refusal that already holds *refusal*: the
    approve itself says it to this person.
    """
    if right.may_approve or right.reason in _BEFORE_THE_REQUEST or refusal in right.message:
        return right
    return _refused(right.reason, refusal)


def right_when_card_cannot_be_read(operator: Operator, refusal: str) -> ApproveRight:
    """The refusal for a request whose stored approval card cannot be read.

    The approve and the reject read the card, and they cannot read this
    one. So nobody can approve the request, and nobody can reject it:
    *refusal* says so and names no approver. A refusal the approve gives
    before it reads the request stays (:func:`decide_refusal`).
    """
    return decide_refusal(operator) or _refused(ApproveRightReason.CANNOT_TELL, refusal)


def decide_refusal(operator: Operator) -> ApproveRight | None:
    """The refusal of the check the approve runs first, or ``None`` when *operator* may decide.

    A machine login never approves, and a ``read_only`` person without the
    ``approver`` flag cannot decide. The approve refuses these before it
    reads anything of the request.
    """
    try:
        _check_reviewer_role(operator)
    except NonHumanApprovalError:
        return _refused(
            ApproveRightReason.NOT_A_PERSON,
            "Only a person can approve. AI tools and other machine logins never approve.",
        )
    except UnauthorizedApprovalError:
        return _refused(
            ApproveRightReason.NO_APPROVAL_ACCESS,
            "Your role is too low to decide approval requests.",
        )
    return None


def _right(
    operator: Operator, request: ApprovalRequest, policy: ApprovePolicy, *, check_pending: bool
) -> ApproveRight:
    refusal = decide_refusal(operator)
    if refusal is not None:
        return refusal
    if check_pending and request.status != ApprovalRequestStatus.PENDING.value:
        return _refused(
            ApproveRightReason.NOT_PENDING,
            f"This request is {request.status}. Only a pending request can be approved.",
        )
    try:
        decision = check_may_decide(operator, request, policy)
    except ApprovalCardUnreadableError as exc:
        return _refused(ApproveRightReason.CANNOT_TELL, exc.reason_text)
    except SelfApprovalForbiddenError as exc:
        return _refused(_reason_of(exc.rule, ApproveRightReason.OWN_CHANGE), exc.reason_text)
    except ApprovalGroupForbiddenError as exc:
        return _refused(_reason_of(exc.rule, ApproveRightReason.WRONG_GROUP), exc.reason_text)
    except RightsChangeApprovalError as exc:
        return _refused(ApproveRightReason.RIGHTS_CHANGE, exc.reason_text)
    except ApprovalRoleFloorError as exc:
        return _refused(ApproveRightReason.ROLE_TOO_LOW, exc.reason_text)
    return _allowed(decision)
