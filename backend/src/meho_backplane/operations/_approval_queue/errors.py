"""The errors of the approval queue.

Every error that :mod:`meho_backplane.operations.approval_queue` raises,
and the fixed refusal texts they carry. The queue imports them back, so
``from meho_backplane.operations.approval_queue import ApprovalError``
keeps working.
"""

from __future__ import annotations

import uuid
from typing import Final

from meho_backplane.operations.grant_approval import RIGHTS_CHANGE_REFUSAL, RIGHTS_CHANGE_RULE
from meho_backplane.policy.fixed_rules import AGENT_NEVER_APPROVES


class ApprovalError(Exception):
    """Base class for approval queue failures."""


class ApprovalNotFoundError(ApprovalError):
    """No :class:`ApprovalRequest` row exists for the requested id.

    Raised by :func:`approve_request` / :func:`reject_request` when the id
    does not resolve or belongs to a different tenant. The two cases are
    indistinguishable to callers (tenant isolation); the route layer maps
    this to 404.
    """

    def __init__(self, request_id: uuid.UUID) -> None:
        self.request_id = request_id
        super().__init__(f"no approval_request row for id {request_id}")


class ApprovalRequestAlreadyDecidedError(ApprovalError):
    """The approval request is already in a terminal state.

    Raised when :func:`approve_request` / :func:`reject_request` is
    called on a row that is not ``pending``. The route layer maps this to
    409 (conflict).
    """

    def __init__(self, request_id: uuid.UUID, status: str) -> None:
        self.request_id = request_id
        self.status = status
        super().__init__(f"approval_request {request_id} is already in terminal state {status!r}")


class ApprovalRequestExpiredError(ApprovalError):
    """The pending request's deadline has passed; it cannot be approved.

    Raised by :func:`approve_request` when a still-``pending`` row is past
    its ``expires_at`` deadline at decision time (security F12 / #274). The
    deadline is re-checked on the approve path rather than trusting the
    background expiry sweep (:mod:`~meho_backplane.operations.approval_expiry`),
    whose default cadence is 300s and whose per-tick failures are
    swallowed to keep the loop alive: an overdue intent must be
    un-approvable *immediately*, not only after the next successful sweep.
    The row is left ``pending`` for the sweeper to transition to
    ``expired`` with its decision audit row — this exception only refuses
    the approval. The route layer maps it to 409 (conflict), the same
    class as an already-decided row.
    """

    def __init__(self, request_id: uuid.UUID) -> None:
        self.request_id = request_id
        super().__init__(f"approval_request {request_id} deadline has passed")


class ParamsMismatchError(ApprovalError):
    """The params hash does not match the stored hash on the request.

    Raised by :func:`approve_request` when the caller-supplied params
    hash against a value that differs from the stored
    :attr:`~meho_backplane.db.models.ApprovalRequest.params_hash`. This
    guards against param-substitution between queue and approve time.
    The route layer maps this to 422.
    """

    def __init__(self, request_id: uuid.UUID) -> None:
        self.request_id = request_id
        super().__init__(
            f"params hash mismatch on approval_request {request_id}; "
            "original params must be supplied unchanged"
        )


class NoPersonWaitsError(ApprovalError):
    """No person and no agent session waits for this call, and the stored policy cannot be read.

    Raised by :func:`create_pending_request` for a call of a login that
    MEHO's own code builds with no person behind it, or of a runner login,
    that waits by ``model:policy_not_readable_waits``. Such a caller would
    store a new request on every run while the policy cannot be read, so the
    call is refused instead and nothing is stored.
    """

    #: The reason code of the refusal.
    code = "policy_not_readable"


#: The answer to a call that no person waits for while the stored policy cannot be read.
NO_PERSON_WAITS_TEXT: Final[str] = (
    "the stored policy cannot be read, and no person waits for this call: MEHO stores no "
    "approval request; the call runs when a Platform Admin has stored a readable policy"
)


class IdempotencyKeyConflictError(ApprovalError):
    """An ``idempotency_key`` is already used by a different call (#3486).

    Raised by :func:`create_pending_request` when the same principal sends a
    key that a live (``pending`` or ``approved``) request already holds, but
    the new call is not the same call: a different ``op_id``,
    ``connector_id``, target, params, ``preview_hash`` or ``work_ref``.
    Returning the old request would tell the caller that the wrong call is
    waiting for approval, so the new call is refused and nothing is parked.
    """

    def __init__(self, request_id: uuid.UUID) -> None:
        self.request_id = request_id
        super().__init__(
            f"idempotency_key is already used by approval_request {request_id} "
            "for a different call; send the identical call to get that request "
            "back, or use a new key"
        )


class PreviewBindingMissingError(ApprovalError):
    """A ``destructive`` request is missing its preview-result-hash binding.

    Raised by :func:`approve_request` (via :func:`_load_pending_for_approval`)
    when a ``destructive``-tier request — identified by
    ``proposed_effect.safety_level == "destructive"`` — carries no
    ``preview_hash``. The dispatcher refuses to *park* a destructive op
    without a verified binding (#3197, decision requirement 2), so a
    well-formed pending row always has one; this is the fail-closed
    re-verification at *approve* time, extending the existing
    :class:`ParamsMismatchError` swap-defence to the preview binding. The
    route layer maps it to 422. It fires only if a destructive row reached
    the queue through some path that bypassed the dispatcher's park gate —
    the approval is refused rather than clearing an unbound destructive op.
    """

    def __init__(self, request_id: uuid.UUID) -> None:
        self.request_id = request_id
        super().__init__(
            f"approval_request {request_id} is destructive-tier but carries no "
            "preview_hash binding; approval refused (the preview-result-hash "
            "binding is mandatory for the destructive tier, #3197)"
        )


class ApprovalAskerBlockedError(ApprovalError):
    """The login that asked is blocked, so its request is not approved.

    :func:`approve_request` refuses before anything is stored, also when the
    block list cannot be read (*unavailable*). The request waits: a person
    approves it after the block is lifted, or rejects it. The REST doors
    answer ``409`` with ``principal_blocked``, the console shows a banner.
    """

    def __init__(self, request_id: uuid.UUID, *, unavailable: bool) -> None:
        self.request_id = request_id
        self.unavailable = unavailable
        why = (
            "MEHO cannot read the block list" if unavailable else "the login that asked is blocked"
        )
        super().__init__(
            f"approval_request {request_id}: {why}, so it is not approved. The request "
            "waits: approve it when the block is lifted, or reject it"
        )


class ApprovalSignInTooOldError(ApprovalError):
    """The sign-in is too old to approve the person's own change of rights.

    A person who approves their own change of rights needs a sign-in at
    most ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old
    (:func:`fresh_sign_in_missing`). ``max_age_seconds`` is that limit. The
    REST layer answers ``401`` with the fresh sign-in challenge and that
    ``max_age``. No other approve raises it.
    """

    def __init__(self, request_id: uuid.UUID, *, max_age_seconds: int) -> None:
        self.request_id = request_id
        self.max_age_seconds = max_age_seconds
        super().__init__(
            f"approval_request {request_id}: the sign-in is older than "
            f"{max_age_seconds} seconds; approving your own change of rights, or an edit "
            "that turns approval off or lowers a risk level, needs a newer one"
        )


class ApprovalTouchRequiredError(ApprovalError):
    """The approve needs a passkey touch that names the request (#6216, #6220).

    With ``APPROVAL_PRESENCE_TOUCH=required``, a ``dangerous`` or
    ``destructive`` request, and a change of rights at any risk level, is
    approved only with the proof of a passkey touch made for it
    (:func:`touch_missing`). ``touch_url`` is the path of the console page
    where the person makes the touch. REST answers ``401`` with it; the
    console shows the touch card.
    """

    def __init__(self, request_id: uuid.UUID) -> None:
        self.request_id = request_id
        self.touch_url = f"/ui/approvals/{request_id}/touch"
        super().__init__(
            "A dangerous or destructive approval, or an approval of a change of rights, "
            "needs a passkey touch for this request. "
            f"Approve it in the web console with your passkey: {self.touch_url}"
        )


class SelfApprovalForbiddenError(ApprovalError):
    """The approve rule refuses the person's own request, or their own agent's.

    Raised by :func:`approve_request` when the relation of the approver to
    the request is ``own`` or ``own_agent`` and the one approve rule
    (:func:`~meho_backplane.policy.approve_rule.may_approve`) says no.
    *reason_text* names the rule and the role that may approve. The route
    layer maps this to 403.

    :func:`reject_request` raises it too: the same rule decides who may
    reject. The person who asked takes their own request back with
    :func:`withdraw_request`.
    """

    def __init__(
        self,
        request_id: uuid.UUID,
        *,
        principal_sub: str,
        reason_text: str,
        behind: bool,
        rule: str | None = None,
    ) -> None:
        self.request_id = request_id
        self.principal_sub = principal_sub
        self.behind = behind
        #: The rule id of the approve rule that refused.
        self.rule = rule
        #: The plain refusal text, without ids, for the web interface.
        self.reason_text = reason_text
        super().__init__(
            f"operator {principal_sub!r} may not approve approval_request "
            f"{request_id}: {self.reason_text}"
        )


class UnauthorizedApprovalError(ApprovalError):
    """The operator lacks the access required to approve / reject a request.

    Raised when the operator's ``tenant_role`` is ``read_only`` **and** it
    does not carry the orthogonal ``approver`` capability (#3243). An
    ``operator``-or-higher principal, or a ``read_only`` principal with
    ``approver=true``, passes. The route layer maps this to 403.
    """

    #: The rule id of the refusal, when it has one.
    rule: str | None = None

    def __init__(
        self,
        *,
        operator_sub: str,
        role: str,
        message: str | None = None,
        rule: str | None = None,
    ) -> None:
        self.operator_sub = operator_sub
        self.role = role
        self.rule = rule
        super().__init__(
            message
            if message is not None
            else (
                f"operator {operator_sub!r} with role {role!r} may not "
                "approve/reject an approval request (requires at least 'operator')"
            )
        )


#: The refusal when MEHO cannot tell who may approve a request.
CANNOT_TELL: Final[str] = (
    "MEHO cannot tell who may approve this request. It cannot be approved. Send a new request."
)


class ApprovalCardUnreadableError(UnauthorizedApprovalError):
    """The stored approval card of a request is not an object.

    MEHO cannot tell who may decide the request, so nobody may approve or
    reject it (:func:`may_decide`). The list of who may approve names no
    role for it either
    (:func:`~meho_backplane.operations.approval_deciders.deciders_of`).
    Subclasses :class:`UnauthorizedApprovalError`, so the route layer
    answers 403. *reason_text* is :data:`CANNOT_TELL`.
    """

    def __init__(self, request_id: uuid.UUID, *, operator_sub: str, role: str) -> None:
        self.request_id = request_id
        #: The plain refusal text, for the web interface.
        self.reason_text = CANNOT_TELL
        super().__init__(operator_sub=operator_sub, role=role, message=CANNOT_TELL)


class ApprovalGroupForbiddenError(UnauthorizedApprovalError):
    """The approve rule refuses the person for another person's or an agent's request.

    Raised by :func:`approve_request` when the one approve rule
    (:func:`~meho_backplane.policy.approve_rule.may_approve`) says no for
    the approver's role at the request's level in force. *reason* names the
    rule and the role that may approve. Subclasses
    :class:`UnauthorizedApprovalError`, so every handler of that error still
    answers 403; the approve routes catch this one first to show its text.
    """

    def __init__(
        self,
        request_id: uuid.UUID,
        *,
        operator_sub: str,
        role: str,
        safety_level: str,
        reason: str,
        rule: str | None = None,
    ) -> None:
        self.request_id = request_id
        self.safety_level = safety_level
        #: The plain refusal text, without ids, for the web interface.
        self.reason_text = reason
        super().__init__(
            operator_sub=operator_sub,
            role=role,
            message=(
                f"operator {operator_sub!r} may not approve approval_request "
                f"{request_id}: {self.reason_text}"
            ),
            rule=rule,
        )


class NonHumanApprovalError(UnauthorizedApprovalError):
    """A machine (non-human) principal tried to decide an approval request.

    Approving / rejecting / deciding a parked op is a **human** decision
    (v0.1-spec §7). Raised by :func:`_check_reviewer_role`
    when ``operator.principal_kind`` is a machine kind (agent / service /
    runner), independent of tenant role or the ``approver`` capability — an
    agent principal is minted ``tenant_admin``, so a role/approver check
    alone would admit it.

    Subclasses :class:`UnauthorizedApprovalError` so the existing
    ``except UnauthorizedApprovalError`` handlers in the REST and console
    routes still map it to HTTP 403. This service-layer refusal is the
    transport-independent backstop behind the REST human-principal
    dependency (:func:`~meho_backplane.auth.rbac.require_human_principal`):
    a caller reaching the service directly (agent runtime, tests) sees the
    same human-only policy.
    """

    #: The fixed rule of this refusal, as ``source:rule_id``.
    rule = f"floor:{AGENT_NEVER_APPROVES}"

    def __init__(self, *, operator_sub: str, principal_kind: str) -> None:
        self.operator_sub = operator_sub
        self.principal_kind = principal_kind
        # ``role`` is populated for base-class compatibility (nothing reads
        # it apart from the message); the refusal is kind-based, not role-
        # based, so mirror the kind into it rather than a tenant role.
        self.role = principal_kind
        # Skip ``UnauthorizedApprovalError.__init__`` (its message talks about
        # roles); build the kind-aware message off the shared base instead.
        ApprovalError.__init__(
            self,
            f"principal {operator_sub!r} of kind {principal_kind!r} may not "
            "decide an approval request — approval is a human decision "
            f"(v0.1-spec §7; rule {self.rule})",
        )


class ApprovalRoleFloorError(UnauthorizedApprovalError):
    """The approver's role is below the role floor of the parked operation.

    Raised by :func:`approve_request` when the operation needs a role from
    the person who runs it (:mod:`meho_backplane.operations.role_floors`)
    and the approver's ``tenant_role`` is below it. The approver is read as
    recorded at the decision, on whichever resume path wins, so the person
    who approves must hold the role the operation needs.
    Checked before any state change: the request stays ``pending`` and no
    decision audit row is written. Subclasses
    :class:`UnauthorizedApprovalError`, so every handler of that error still
    answers 403; the decision routes catch this one first to show its text.
    *rule* is the rule id of the check that refused. Every refusal has one,
    and the audit row of the attempt names it
    (:func:`refusal_rule_on_audit_row`).

    :func:`reject_request` raises it too (*decision* is ``reject``): a
    person who may not approve the request may not reject it.
    """

    def __init__(
        self,
        request_id: uuid.UUID,
        *,
        operator_sub: str,
        role: str,
        denial: str,
        rule: str,
        decision: str = "approve",
    ) -> None:
        self.request_id = request_id
        #: The plain refusal text, without ids, for the web interface.
        self.reason_text = f"You cannot {decision} this change: {denial}."
        super().__init__(
            operator_sub=operator_sub,
            role=role,
            message=(
                f"operator {operator_sub!r} may not {decision} approval_request "
                f"{request_id}: {denial}"
            ),
            rule=rule,
        )


class RightsChangeApprovalError(ApprovalRoleFloorError):
    """The person may not approve this change of rights.

    Raised by :func:`approve_request` when the request carries the
    rights-change mark and the person is not an admin
    (:meth:`~meho_backplane.auth.operator.Operator.may_approve_rights_change`),
    or approves on the command line or over REST instead of with a click in
    the web console. *reason* is :data:`RIGHTS_CHANGE_REFUSAL` or
    :data:`~meho_backplane.operations.grant_approval.RIGHTS_CHANGE_CONSOLE_ONLY`.
    Subclasses :class:`ApprovalRoleFloorError`, so every decision route
    answers 403 with its text.

    :func:`reject_request` raises it too (*decision* is ``reject``), with
    the reject texts of the same two reasons.
    """

    def __init__(
        self,
        request_id: uuid.UUID,
        *,
        operator_sub: str,
        role: str,
        reason: str = RIGHTS_CHANGE_REFUSAL,
        decision: str = "approve",
    ) -> None:
        super().__init__(
            request_id,
            operator_sub=operator_sub,
            role=role,
            denial=reason,
            rule=RIGHTS_CHANGE_RULE,
            decision=decision,
        )
        self.reason_text = reason


class ResultAccessForbiddenError(ApprovalError):
    """A principal other than the request owner tried to read its result.

    Raised by :func:`read_approval_result` when
    ``operator.sub != request.principal_sub``. The approved re-dispatch's
    result is surfaced only to the **originating** principal — the consumer
    that parked the op (#3209) — so it can resume a non-idempotent parked op
    (VCF ``bringup.start``) by poll instead of a second submit. Any other
    principal, including an operator who could approve the request, is refused;
    the route layer maps this to 403. Tenant isolation is handled upstream by
    :func:`get_request` (a cross-tenant id is a 404, never reaching this guard).
    """

    def __init__(self, *, request_id: uuid.UUID, principal_sub: str) -> None:
        self.request_id = request_id
        self.principal_sub = principal_sub
        super().__init__(
            f"principal {principal_sub!r} is not the owner of approval_request "
            f"{request_id}; its result is readable only by the originating principal"
        )


class WithdrawForbiddenError(ApprovalError):
    """A principal other than the sender tried to withdraw a request (#4987).

    Raised by :func:`withdraw_request` when
    ``operator.sub != request.principal_sub``. Only the principal that sent
    the request may take it back; an approver may not. The route layer maps
    this to 403.
    """

    def __init__(self, *, request_id: uuid.UUID, principal_sub: str) -> None:
        self.request_id = request_id
        self.principal_sub = principal_sub
        super().__init__(
            f"principal {principal_sub!r} did not send approval_request {request_id}; "
            "only the sender can withdraw it"
        )


class DelegatedReasonInvalidError(ApprovalError):
    """A decision reason names an instructing human but is incomplete.

    Raised by :func:`parse_delegation` (called from :func:`approve_request`
    and :func:`reject_request`) when the reason carries an
    ``Instructed-by:`` line but the trailer block at its end is missing
    ``Instruction:`` or ``Refs:``, has an empty value, repeats a key, or is
    not one contiguous block of ``Key: value`` lines (#3692). Fail-closed:
    a delegated decision that cannot say who instructed, what they wrote,
    and where it is tracked is refused, not recorded half-way. The route
    layer maps this to 422.
    """

    def __init__(self, problem: str) -> None:
        self.problem = problem
        super().__init__(
            f"delegated decision reason is invalid: {problem}. End the reason "
            "with a block of three lines: 'Instructed-by: <who>', "
            "'Instruction: \"<their words>\"', 'Refs: <issue or change ref>'"
        )


class DelegatedDecisionForbiddenError(ApprovalError):
    """A delegated decision was made on an install without test mode.

    Raised by :func:`approve_request` and :func:`reject_request` when the
    decision ``reason`` carries a valid delegation block (#3692) and test
    mode (``YOLO_MODE``, :mod:`meho_backplane.yolo_mode`) is off. On
    every other install an approve or reject must be the approver's own
    call, not one made on another person's instruction. Test mode is read
    from the environment at boot, so no request field can change the
    outcome. The route layer maps this to 403.
    """

    def __init__(self, request_id: uuid.UUID, *, operator_sub: str, instructed_by: str) -> None:
        self.request_id = request_id
        self.operator_sub = operator_sub
        self.instructed_by = instructed_by
        super().__init__(
            f"operator {operator_sub!r} may not decide approval_request "
            f"{request_id} on the instruction of {instructed_by!r}: delegated "
            "decisions are allowed only while test mode is on "
            "(YOLO_MODE=true). Decide on your own "
            "judgement, without the Instructed-by: block"
        )
