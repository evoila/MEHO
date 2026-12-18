# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size — pre-existing >600-line durable approval
# queue module; #3290 is a surgical guard fix, not a split.

"""Durable approval queue for ``requires_approval`` dispatches.

Initiative #803 (G11.2 Agent permission model), Task #817 (T4). When the
G11.2-T3 policy gate resolves
:attr:`~meho_backplane.db.models.PermissionVerdict.NEEDS_APPROVAL` for a
dispatch (an agent principal on a ``requires_approval`` / caution /
dangerous op), the dispatcher creates an
:class:`~meho_backplane.db.models.ApprovalRequest` row (via
:func:`create_pending_request`) instead of executing the op. The row
parks the call durably so a process restart cannot lose the pending
request. Two REST endpoints (``/api/v1/approvals/{id}/approve`` and
``…/reject``) let authorized reviewers decide; approval re-dispatches the
original call with the original params
(``dispatch(..., _approved=True)``). The approval is not asked for again;
the run checks again what can change while the call waits
(:mod:`~meho_backplane.operations.approved_run_rights`).

Audit invariant
---------------

Every mutation writes a synchronous audit row in the **same transaction**:

* :func:`create_pending_request` writes a ``"request"`` audit row
  (``method='APPROVAL'``, ``path='approval.request'``) alongside the
  pending :class:`~meho_backplane.db.models.ApprovalRequest` insert.
* :func:`approve_request` / :func:`reject_request` /
  :func:`expire_stale_requests` write a ``"decision"`` audit row
  (``path='approval.decision'``) inside the same transaction as the
  status update. The decision row does **not** land until the status
  commit succeeds — mirroring the dispatcher's synchronous-audit
  invariant. An approval isn't "granted" until its decision row
  commits.

Session-replay lineage (#2086)
------------------------------

Every lifecycle audit row is linked into the G8.2 session-replay graph.
The parked row persists ``agent_session_id`` (resolved at creation on
the requester's task) and ``request_audit_id`` (the "request" audit
row's pre-generated id); :func:`_write_audit_row` stamps both onto the
rows it writes, and :func:`resume_dispatch_after_approval` re-binds them
(plus ``work_ref``) around the re-dispatch. The result is one replay
subtree — the ``approval.request`` row anchored on the originating
session, with the decision row and the executed dispatch's row as its
children — where previously every row in the chain was invisible to
``GET /api/v1/audit/sessions/{id}/replay``.

Transaction discipline
----------------------

Every mutating function takes an open
:class:`~sqlalchemy.ext.asyncio.AsyncSession`, flushes its changes, and
returns — the **caller** owns the commit. This lets the dispatcher
compose the approval-row insert with the audit row in one transaction.
:func:`expire_stale_requests` follows the same contract; the CLI / task
scheduler calls it inside its own transaction.

Resume path
-----------

:func:`approve_request` re-dispatches the original call by calling
:func:`~meho_backplane.operations.dispatcher.dispatch` with the stored
``connector_id`` / ``op_id`` / ``target_id`` / ``params``. The caller
must pass the **original params** (not a re-hash); the service re-hashes
them and rejects if the hash does not match the stored ``params_hash``
(:class:`ParamsMismatchError`). This guards against a substitution attack
where a malicious approver swaps the params between the "request" and the
"approve" call.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import uuid
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from enum import StrEnum
from typing import Any, Final, Literal, NamedTuple, cast

import structlog
from sqlalchemy import CursorResult, and_, exists, func, or_, select, text, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from meho_backplane.auth.approval_sign_in import ApprovalAuth, approval_method
from meho_backplane.auth.caller_kind import caller_kind
from meho_backplane.auth.caller_record import (
    CALLER_KIND_KEY,
    apply_caller_block,
    caller_columns,
    caller_record_on,
)
from meho_backplane.auth.client_identity import (
    CLIENT_PAYLOAD_KEY,
    apply_client_block,
    build_client_block,
    channel_of,
    clean_client_text,
    client_identity_enabled,
)
from meho_backplane.auth.current_tenant import tenant_role_source_payload
from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.display_name import principal_display_name
from meho_backplane.auth.fresh_sign_in import CLOCK_SKEW_SECONDS
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole, is_human_principal
from meho_backplane.auth.principal_block import (
    BLOCK_CACHE_SECONDS,
    BLOCK_SCOPE_ALL,
    PrincipalBlockUnavailableError,
    checking_logins_for_steps,
    is_principal_blocked,
)
from meho_backplane.auth.secret_read_as import current_secret_read_as
from meho_backplane.auth.sign_in_use import SIGN_IN_LOCK_SCOPE
from meho_backplane.auth.tenant_admins import only_admin_note
from meho_backplane.broadcast.events import (
    HIDDEN_PARAM_MARKER,
    classify_op,
    holds_hidden_param_values,
    scrub_secret_named_values,
)
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestKey,
    ApprovalRequestStatus,
    AuditEventClass,
    AuditLog,
)
from meho_backplane.op_classes import (
    SECRET_REQUEST_OP_CLASSES,
    hidden_stored_map_values,
    hidden_stored_param,
)
from meho_backplane.operations._audit import (
    SESSION_FROM_CLIENT_KEY,
    agent_session_id_var,
    client_session_id_var,
    parent_audit_id_var,
    policy_decision_var,
    policy_rule_columns,
    policy_rule_payload,
    policy_rule_var,
    resolve_audit_session_id,
    run_id_var,
    session_is_from_client,
    step_id_var,
    work_ref_var,
)
from meho_backplane.operations._errors import (
    result_already_resumed,
    result_denied,
    result_object_changed_since_approval,
    result_preview_changed_since_approval,
    result_release_changed_while_waiting,
    result_resume_params_unavailable,
    result_target_changed_since_approval,
    result_target_gone_since_approval,
    result_target_not_recorded,
)
from meho_backplane.operations._principal_block_gate import (
    refuse_if_principal_blocked,
    unavailable_refusal,
)
from meho_backplane.operations._secret_values import split_reveal_secret, with_reveal_secret
from meho_backplane.operations._target_connector_limit import (
    restored_connector_limit,
    stored_connector_limit,
)
from meho_backplane.operations._validate import (
    compute_audit_params_hash,
    params_hash_candidates,
    params_hash_matches,
)
from meho_backplane.operations.approval_card_inputs import (
    approved_card,
    card_for_store,
    card_with_call_facts,
    stored_card_cleaned,
)
from meho_backplane.operations.approval_handoff import (
    ApprovalHandoffError,
)
from meho_backplane.operations.approval_handoff import (
    consume as consume_handoff,
)
from meho_backplane.operations.approval_handoff import (
    discard as discard_handoff,
)
from meho_backplane.operations.approval_handoff import (
    store as store_handoff,
)
from meho_backplane.operations.approval_object_check import object_changed_since_request
from meho_backplane.operations.approval_outcome import with_approval_guidance
from meho_backplane.operations.approval_parent_check import (
    parent_can_run,
    parent_check_value,
    row_parent,
)
from meho_backplane.operations.approval_resume_checks import (
    BROKEN,
    CALL_TARGET_KEY,
    RecordedTarget,
    apply_recorded_host,
    card_of,
    named_host,
    park_time_target_hash,
    preview_changed_since_request,
    recorded_parent_target,
    recorded_request_target,
    target_changed_since_record,
    target_hash_of,
)
from meho_backplane.operations.approval_state_pin import state_changed_since_request
from meho_backplane.operations.approval_stored_call import stored_call_cannot_run
from meho_backplane.operations.approved_reveal import (
    result_waiting_for_requester,
    waits_for_requester,
    without_secret_values,
)
from meho_backplane.operations.audit_changed_target import card_target_id
from meho_backplane.operations.deciding_person import DecidingPerson
from meho_backplane.operations.grant_approval import (
    ASKED_IN_WEB_CONSOLE,
    RIGHTS_CHANGE_REFUSAL,
    RIGHTS_CHANGE_RULE,
    asker_never_approves,
    change_is_for_login,
    check_grant_approval,
    check_rights_change_approval,
    grant_audit_fields,
    grant_changed_since_request,
    grant_facts,
    is_rights_change,
    same_login,
)
from meho_backplane.operations.op_class_of import request_op_class
from meho_backplane.operations.people_behind import (
    behind_subs,
    find_people_behind,
    is_person_behind,
    people_behind_unknown,
    whys_of,
)
from meho_backplane.operations.reducer import handle_owner_sub_var
from meho_backplane.operations.role_floors import role_floor_denial
from meho_backplane.operations.shutdown_drain import is_draining, shutting_down_result
from meho_backplane.operations.uncertain_outcome import envelope_is_uncertain
from meho_backplane.policy.approvals_part import (
    Role,
    Stricter,
    not_readable_in,
    operation_rule_for,
    stricter_approvals,
)
from meho_backplane.policy.approve_rule import (
    POLICY_NOT_READABLE_RULE,
    Relation,
    may_approve,
    roles_in_words,
    roles_that_may_approve,
)
from meho_backplane.policy.fixed_rules import AGENT_NEVER_APPROVES
from meho_backplane.redaction.address_secret import hide_address_secrets, holds_address_secret
from meho_backplane.redaction.secret_text import hide_secret_text_leaves
from meho_backplane.targets.caller_view import asker_view
from meho_backplane.version import running_release_id
from meho_backplane.work_ref import work_ref_filter_values
from meho_backplane.yolo_mode import TEST_MODE_ROBOT_RULE, is_test_mode_robot

__all__ = [
    "CANNOT_TELL",
    "EXPIRED_REASON_MESSAGES",
    "EXPIRY_OPERATOR_SUB",
    "MAX_REASON_LENGTH",
    "POLICY_NOT_READABLE_RULE",
    "ROLE_FLOOR_RULE",
    "TOUCH_RISK_LEVELS",
    "ApprovalAskerBlockedError",
    "ApprovalCardUnreadableError",
    "ApprovalError",
    "ApprovalExpiredReason",
    "ApprovalGroupForbiddenError",
    "ApprovalListOrder",
    "ApprovalNotFoundError",
    "ApprovalRequestAlreadyDecidedError",
    "ApprovalRequestExpiredError",
    "ApprovalResultState",
    "ApprovalRoleFloorError",
    "ApprovalSignInTooOldError",
    "ApprovalTouchRequiredError",
    "ApproveDecision",
    "ApprovePolicy",
    "ChainPosition",
    "ClaimRowWriter",
    "DelegatedDecisionForbiddenError",
    "DelegatedReasonInvalidError",
    "Delegation",
    "IdempotencyKeyConflictError",
    "NoPersonWaitsError",
    "NonHumanApprovalError",
    "ParamsMismatchError",
    "PreviewBindingMissingError",
    "ResultAccessForbiddenError",
    "RightsChangeApprovalError",
    "RunTargets",
    "SelfApprovalForbiddenError",
    "UnauthorizedApprovalError",
    "WithdrawForbiddenError",
    "approval_expired_reason",
    "approval_relation",
    "approval_release_changed",
    "approval_result_state",
    "approval_risk_level",
    "approve_request",
    "approve_rule_refusal",
    "approver_role",
    "approver_role_of",
    "asker_agent_name",
    "asker_not_blocked",
    "check_may_decide",
    "checks_as_the_asker",
    "claim_is_free",
    "claim_resume",
    "composite_resume_binding",
    "consume_remote_write_approval",
    "count_pending",
    "create_pending_request",
    "end_approved_requests_of_blocked_login",
    "expire_older_release_requests",
    "expire_stale_requests",
    "expiry_operator",
    "failed_start_without_input",
    "find_remote_write_approval",
    "get_decision_delegation",
    "get_request",
    "is_self_approval",
    "list_pending",
    "load_approve_policy",
    "parse_delegation",
    "pending_chain_positions",
    "read_approval_result",
    "reader_refusal_rule",
    "record_approval_step_event",
    "refusal_if_claim_lost_to_a_block",
    "refusal_rule_on_audit_row",
    "refuse_resume_if_asker_blocked",
    "refuse_resume_if_call_host_differs",
    "refuse_resume_if_parent_changed",
    "refuse_resume_if_preview_changed",
    "refuse_resume_if_release_changed",
    "refuse_resume_if_step_has_no_parent",
    "refuse_resume_if_target_changed",
    "registered_level",
    "rehydrate_resume_target",
    "rehydrate_run_target",
    "reject_request",
    "result_state_of_envelope",
    "resume_dispatch_after_approval",
    "rights_change_note",
    "second_person_relation",
    "stop_signal_result",
    "take_approval_lock",
    "tenant_role_of",
    "touch_missing",
    "touch_needed",
    "withdraw_request",
]


def _log() -> Any:
    # Resolved per call, not held as a module-level proxy. Production sets
    # ``cache_logger_on_first_use=True`` in ``configure_logging``, and a
    # cached logger keeps the processor list it was built with. A later
    # ``structlog.configure(...)`` replaces that list, so test capture such
    # as ``structlog.testing.capture_logs`` cannot reach a cached logger.
    # Same precedent as ``meho_backplane.auth.jwt``.
    return structlog.get_logger(__name__)


#: Synthetic status code used for approval audit rows. Mirrors the
#: ``status_code_for_result`` convention: ``202`` means "accepted / pending".
_APPROVAL_STATUS_CODE: int = 202
_DECISION_STATUS_CODE_APPROVED: int = 200
_DECISION_STATUS_CODE_REJECTED: int = 403
_DECISION_STATUS_CODE_EXPIRED: int = 410
#: Audit ``status_code`` for an approved run MEHO refused before it ran:
#: MEHO was updated while the request waited (#5030), or the target changed
#: or no longer resolves (:func:`refuse_resume_if_target_changed`).
_RESUME_REFUSED_STATUS_CODE: int = 409


@dataclass(frozen=True)
class ApproveDecision:
    """Why a person may approve one request: the answer of the one approve rule.

    ``rule`` is the rule id of
    :func:`~meho_backplane.policy.approve_rule.may_approve` (for example
    ``approve:operator_up_to_dangerous``); it is recorded as
    ``approval_rule`` on the decision audit row and on the
    ``approval.approved`` step event. ``role`` is the approver's role in the
    words of the rule and ``relation`` the approver's relation to the
    request (:func:`approval_relation`).
    """

    rule: str
    role: Role
    relation: Relation

    def __str__(self) -> str:
        return self.rule

    @property
    def self_approval(self) -> bool:
        """``True`` when the person approves their own request or their own agent's."""
        return self.relation in _OWN_RELATIONS


#: The relations that count as the person's own change.
_OWN_RELATIONS: Final[frozenset[str]] = frozenset({"own", "own_agent"})

#: The rule of a refusal by the role the operation needs
#: (:func:`_check_approver_role_floor`), as ``source:rule_id``. The audit row
#: of the refused attempt names it.
ROLE_FLOOR_RULE: Final[str] = "approve:operation_role"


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


def _no_person_waits(operator: Operator) -> bool:
    """True when the call waits by the unreadable policy and no person or agent session waits.

    A login that MEHO's own code builds for a caller with no person
    (:attr:`~meho_backplane.auth.operator.Operator.in_code_kind` ``system``
    or ``runner``, for example a connector's own call) and a runner login.
    A person, a person's tool and an agent session wait. The starters of
    unattended work (the Sensor tick, the work for a satellite runner, a
    scheduled agent run) start nothing while the stored policy cannot be
    read; this refusal is the backstop.
    """
    from meho_backplane.auth.delegation import resolve_actor_sub
    from meho_backplane.operations._audit import policy_rule_var
    from meho_backplane.policy.model import POLICY_NOT_READABLE_WAITS

    rule = policy_rule_var.get()
    if rule is None or f"{rule.source}:{rule.rule_id}" != POLICY_NOT_READABLE_WAITS:
        return False
    if resolve_actor_sub() is not None:
        return False
    return (
        operator.in_code_kind in ("system", "runner")
        or operator.principal_kind is PrincipalKind.RUNNER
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


#: Upper bound on a decision ``reason``, shared by the REST bodies and the
#: console form. The audit row stores the reason verbatim; the bound keeps a
#: paste accident from landing a huge free-text blob on the ledger.
MAX_REASON_LENGTH: Final[int] = 2000


@dataclass(frozen=True, slots=True)
class Delegation:
    """Who told the approver to decide, in their own words (#3692).

    Parsed from the git-trailer-style block at the end of a decision
    ``reason`` by :func:`parse_delegation`. The approver still decides under
    their **own** identity (``reviewed_by``); this records the other human
    whose written instruction they acted on. Not related to the RFC 8693
    ``principal_act`` pair, which describes the *requester's* delegation.
    """

    instructed_by: str
    instruction: str
    refs: tuple[str, ...]

    def to_payload(self) -> dict[str, Any]:
        """Return the JSON shape stored on the decision audit row."""
        return {
            "instructed_by": self.instructed_by,
            "instruction": self.instruction,
            "refs": list(self.refs),
        }


#: A reason is delegated iff any line starts with ``Instructed-by:``.
_INSTRUCTED_BY_LINE = re.compile(r"^[ \t]*instructed-by[ \t]*:", re.IGNORECASE | re.MULTILINE)
#: One ``Key: value`` trailer line (git trailer shape).
_TRAILER_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)[ \t]*:[ \t]*(.*)$")
#: Quote pairs stripped from the ``Instruction:`` value.
_QUOTE_PAIRS: Final[tuple[tuple[str, str], ...]] = (('"', '"'), ("\u201c", "\u201d"))


def _trailer_block(reason: str) -> dict[str, str] | None:
    """Parse the last paragraph of *reason* as ``Key: value`` trailers.

    Returns a lower-cased-key dict, or ``None`` when any line of the last
    paragraph is not a trailer line. Raises on a repeated key.
    """
    block: list[str] = []
    for line in reversed(reason.strip().splitlines()):
        if not line.strip():
            break
        block.append(line.strip())
    trailers: dict[str, str] = {}
    for line in reversed(block):
        match = _TRAILER_LINE.match(line)
        if match is None:
            return None
        key = match.group(1).lower()
        if key in trailers:
            raise DelegatedReasonInvalidError(f"the {match.group(1)}: line appears more than once")
        trailers[key] = match.group(2).strip()
    return trailers


def _unquote(value: str) -> str:
    for opening, closing in _QUOTE_PAIRS:
        if len(value) >= 2 and value.startswith(opening) and value.endswith(closing):
            return value[1:-1].strip()
    return value


def parse_delegation(reason: str) -> Delegation | None:
    """Parse the delegated-decision trailers out of a decision *reason*.

    Pure and deterministic (#3692). Returns ``None`` when no line starts
    with ``Instructed-by:`` (keys are case-insensitive) -- an ordinary
    decision. Otherwise the last paragraph of the reason must be a block of
    ``Key: value`` lines carrying non-empty ``Instructed-by:``,
    ``Instruction:`` and ``Refs:`` (comma-separated). Other trailer keys in
    the block are ignored. Surrounding double quotes on the instruction are
    removed; the words inside are kept verbatim.

    Raises:
        DelegatedReasonInvalidError: The marker is present but the block is
            missing, malformed, or incomplete.
    """
    if not reason or not _INSTRUCTED_BY_LINE.search(reason):
        return None
    trailers = _trailer_block(reason)
    if trailers is None or "instructed-by" not in trailers:
        raise DelegatedReasonInvalidError(
            "the Instructed-by:, Instruction: and Refs: lines must be one block "
            "of 'Key: value' lines at the end of the reason, after a blank line"
        )
    instructed_by = trailers["instructed-by"]
    instruction = _unquote(trailers.get("instruction", ""))
    refs = tuple(ref.strip() for ref in trailers.get("refs", "").split(",") if ref.strip())
    missing = [
        name
        for name, value in (
            ("Instructed-by", instructed_by),
            ("Instruction", instruction),
            ("Refs", refs),
        )
        if not value
    ]
    if missing:
        raise DelegatedReasonInvalidError(f"missing or empty: {', '.join(missing)}")
    return Delegation(instructed_by=instructed_by, instruction=instruction, refs=refs)


def _record_delegation(
    extra: dict[str, Any],
    delegation: Delegation | None,
    *,
    request: ApprovalRequest,
    operator: Operator,
    decision: str,
) -> None:
    """Add the structured delegation block to *extra* and log it (#3692).

    No-op for an ordinary decision. The block rides the decision audit
    row's payload (no column, no migration -- the #2087 break-glass
    precedent), and the WARNING event makes a delegated decision visible
    in the log stream the way ``approval_self_approval_break_glass`` does.
    """
    if delegation is None:
        return
    extra["delegation"] = delegation.to_payload()
    _log().warning(
        "approval_delegated_decision",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        decision=decision,
        reviewed_by=operator.sub,
        instructed_by=delegation.instructed_by,
        tenant_id=str(operator.tenant_id),
    )


def _check_delegated_allowed(
    delegation: Delegation | None,
    *,
    request: ApprovalRequest,
    operator: Operator,
    decision: str,
) -> None:
    """Refuse a delegated decision unless test mode is on (#3693).

    An ordinary decision (*delegation* is ``None``) always passes. A
    delegated one passes only while test mode (``YOLO_MODE``) is on.

    Raises:
        DelegatedDecisionForbiddenError: Delegated decision on an install
            with test mode off.
    """
    if delegation is None:
        return

    from meho_backplane.yolo_mode import yolo_mode_active

    if yolo_mode_active():
        return
    _log().warning(
        "approval_delegated_decision_refused",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        decision=decision,
        operator_sub=operator.sub,
        instructed_by=delegation.instructed_by,
        tenant_id=str(operator.tenant_id),
    )
    raise DelegatedDecisionForbiddenError(
        request.id, operator_sub=operator.sub, instructed_by=delegation.instructed_by
    )


class ApprovalResultState(StrEnum):
    """Whether an approved request has run yet (#3486).

    Read off the row, never stored. ``status`` keeps its closed four-state
    contract; this field adds the run phase next to it, so a client that
    lists or shows requests can tell "approved, not run yet" from
    "approved and run" without polling the owner-only ``/result`` read.

    * :attr:`NOT_STARTED` -- approved, and no resumer has claimed the run
      yet (``resumed_at IS NULL``).
    * :attr:`STARTED` -- a resumer claimed the run (``resumed_at`` is set),
      but no result is stored. Either the op is still running, or the run
      ended without a stored result: the result write is best-effort, and a
      re-dispatch that raised instead of returning an envelope stores
      nothing. Both resume paths (operator surfaces and the in-process
      agent waiter) store the envelope they get back.
    * :attr:`EXECUTED` -- the stored result has ``status == "ok"``.
    * :attr:`FAILED` -- a result is stored and its ``status`` is not ``ok``.
    * :attr:`UNCERTAIN` -- a result is stored, its ``status`` is not ``ok``,
      and it says MEHO does not know if the change happened
      (``extras.execution_outcome == "uncertain"``). This covers a lost
      vendor answer after the request was sent, a failed audit write, and an
      approved run that MEHO lost in a restart. MEHO never runs it again, and
      every view says: do not run it again, check the target first.
    """

    NOT_STARTED = "not_started"
    STARTED = "started"
    EXECUTED = "executed"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


def result_state_of_envelope(envelope: Mapping[str, Any]) -> ApprovalResultState:
    """The run state a stored result envelope stands for (#5025).

    The one rule every approval view uses: ``ok`` is ``executed``, an error
    that says the outcome is unknown is ``uncertain``, any other result is
    ``failed``.
    """
    if envelope.get("status") == "ok":
        return ApprovalResultState.EXECUTED
    if envelope_is_uncertain(envelope):
        return ApprovalResultState.UNCERTAIN
    return ApprovalResultState.FAILED


def approval_result_state(request: ApprovalRequest) -> ApprovalResultState | None:
    """Return the run phase of *request*, or ``None`` when it is not approved (#3486)."""
    if request.status != ApprovalRequestStatus.APPROVED.value:
        return None
    if request.resume_result is not None:
        return result_state_of_envelope(request.resume_result)
    if request.resumed_at is not None:
        return ApprovalResultState.STARTED
    return ApprovalResultState.NOT_STARTED


class ApprovalExpiredReason(StrEnum):
    """Why an ``expired`` request expired (#5030).

    Read off the row, never stored, like :class:`ApprovalResultState`.

    * :attr:`DEADLINE_PASSED` -- the request waited past ``expires_at``
      without a decision.
    * :attr:`RELEASE_CHANGED` -- MEHO started with a different release
      while the request waited (:func:`expire_older_release_requests`).
      Only this path expires a request before its deadline, so an
      ``expired`` row with ``decided_at < expires_at`` is this case.
    """

    DEADLINE_PASSED = "deadline_passed"
    RELEASE_CHANGED = "release_changed"


#: What the requester reads for each expiry reason (#5030), on every surface.
EXPIRED_REASON_MESSAGES: Final[dict[ApprovalExpiredReason, str]] = {
    ApprovalExpiredReason.DEADLINE_PASSED: (
        "The time for this request ran out before the operation ran. "
        "Ask again if the change is still needed."
    ),
    ApprovalExpiredReason.RELEASE_CHANGED: (
        "MEHO was updated while the request waited, and an approval covers "
        "one exact release. Ask again."
    ),
}


def approval_expired_reason(request: ApprovalRequest) -> ApprovalExpiredReason | None:
    """Return why *request* expired, or ``None`` when it is not ``expired`` (#5030)."""
    if request.status != ApprovalRequestStatus.EXPIRED.value:
        return None
    if (
        request.decided_at is not None
        and request.expires_at is not None
        and _as_utc(request.decided_at) < _as_utc(request.expires_at)
    ):
        return ApprovalExpiredReason.RELEASE_CHANGED
    return ApprovalExpiredReason.DEADLINE_PASSED


def approval_release_changed(request: ApprovalRequest) -> bool:
    """True when *request* was made under another release than the running one (#5030).

    A request saved before MEHO recorded the release (``release_id IS
    NULL``) counts as an older release. When the running build has no
    release identity (a local development run), nothing is bound and this
    is always ``False``.
    """
    running = running_release_id()
    return running is not None and request.release_id != running


#: Statuses in which a request still holds its ``idempotency_key`` (#3486).
#: Must match the partial unique index predicate of migration ``0105``.
_IDEMPOTENT_LIVE_STATUSES: Final[tuple[str, ...]] = (
    ApprovalRequestStatus.PENDING.value,
    ApprovalRequestStatus.APPROVED.value,
)


@dataclass(frozen=True)
class _Asker:
    """What the approve checks read about who asked, as one call sends it.

    *kind* is the kind of login, *people* the casefolded subs of the people
    behind it (:func:`behind_subs`, the compare of the self-approval rule),
    *reveal_secret* the choice to reveal secret values, *act* the acting
    agent (``principal_act``, ``None`` for a call with none), *run_id*
    the agent run (``None`` for a call outside a run) and *profile* the MCP
    profile of the session (``None`` for a session with none). A waiting
    request is given back to a call only when all six are the same.

    The run of a request looks at targets with the profile the request
    records. So two sessions of one login with different profiles never
    share a request (:func:`_records_profile`).
    """

    kind: str | None
    people: frozenset[str]
    reveal_secret: bool
    act: str | None
    run_id: uuid.UUID | None
    profile: str | None

    def asked(self, request: ApprovalRequest) -> bool:
        """True when *request* was asked the same way: all six values are the same."""
        return (
            request.principal_kind == self.kind
            and bool(request.reveal_secret) == self.reveal_secret
            and behind_subs(request.people_behind) == self.people
            and request.principal_act == self.act
            and request.run_id == self.run_id
            and _records_profile(request, self.profile)
        )


def _records_profile(request: ApprovalRequest, profile: str | None) -> bool:
    """True when *request* records *profile* as the MCP profile of the session that asked.

    Read from the record of who asked (:func:`requester_of`), the record the
    run of the request uses. A request with no such record, or whose record
    holds no profile (made before the profile was recorded), is the request
    of no session: a call never gets it back.
    """
    from meho_backplane.operations.secondary_target_policy import MCP_PROFILE_KEY

    record = requester_of(request).subject
    if record is None or MCP_PROFILE_KEY not in record:
        return False
    recorded: object = record[MCP_PROFILE_KEY]
    return recorded == profile


async def _key_holders(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    idempotency_key: str,
) -> list[ApprovalRequest]:
    """Return every live request of this login that *idempotency_key* gets back.

    Scoped to the tenant **and** the principal, so a key never matches
    another tenant's or another requester's request. The request that holds
    the key in its own column comes first, then the requests the key is
    linked to (:class:`ApprovalRequestKey`), newest first.

    ``populate_existing`` refreshes a row the session already holds. The
    retry loop in :func:`_resolve_idempotent_request` calls this again after
    its locked re-read missed; by then the row may have been approved on
    another connection. Without the refresh the session would keep the
    cached ``pending`` state, treat the row as overdue again, and loop.

    A key is linked to a request by a same-call reuse, or by a call that
    got its own request for a key another request holds.
    """
    live_for_caller = (
        ApprovalRequest.tenant_id == tenant_id,
        ApprovalRequest.principal_sub == principal_sub,
        ApprovalRequest.status.in_(_IDEMPOTENT_LIVE_STATUSES),
    )
    held = (
        select(ApprovalRequest)
        .where(ApprovalRequest.idempotency_key == idempotency_key, *live_for_caller)
        .execution_options(populate_existing=True)
    )
    linked = (
        select(ApprovalRequest)
        .join(ApprovalRequestKey, ApprovalRequestKey.approval_request_id == ApprovalRequest.id)
        .where(ApprovalRequestKey.idempotency_key == idempotency_key, *live_for_caller)
        .order_by(ApprovalRequest.created_at.desc())
        .execution_options(populate_existing=True)
    )
    found: list[ApprovalRequest] = []
    for stmt in (held, linked):
        found.extend((await session.execute(stmt)).scalars())
    return found


async def _find_idempotent_request(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    idempotency_key: str,
    asker: _Asker,
) -> ApprovalRequest | None:
    """Return the live request that holds *idempotency_key* for this caller.

    A request of :func:`_key_holders` counts only when *asker* asked it: the
    same kind of login, the same people behind the login, the same choice
    to reveal secret values, the same acting agent, the same agent run and
    the same MCP profile of the session
    (:meth:`_Asker.asked`). A request asked otherwise is not returned, so
    the call gets its own request.
    """
    holders = await _key_holders(
        session,
        tenant_id=tenant_id,
        principal_sub=principal_sub,
        idempotency_key=idempotency_key,
    )
    return next((found for found in holders if asker.asked(found)), None)


async def _refuse_key_held_for_another_call(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    idempotency_key: str,
    is_this_call: Callable[[ApprovalRequest], bool],
) -> None:
    """Refuse the call when *idempotency_key* gets back a request of another call.

    Runs before the call gets a request back for the key or stores its own.
    Every live request the key gets back is checked: the one that holds the
    key in its own column and every linked one, asked the same way or
    another way (:class:`_Asker`). One that holds the key for another call
    (*is_this_call* is false) refuses the call.

    A ``pending`` request past its deadline does not count, but only after
    a locked re-read (:func:`_holds_key_after_lock`): an approve that
    started before the deadline holds the row lock until it commits, and
    the approved request keeps the key.

    Raises:
        IdempotencyKeyConflictError: a live request of another call holds
            the key.
    """
    holders = await _key_holders(
        session,
        tenant_id=tenant_id,
        principal_sub=principal_sub,
        idempotency_key=idempotency_key,
    )
    for holder in holders:
        if is_this_call(holder):
            continue
        if _is_overdue_pending(holder) and not await _holds_key_after_lock(session, holder):
            continue
        raise IdempotencyKeyConflictError(holder.id)


async def _holds_key_after_lock(session: AsyncSession, request: ApprovalRequest) -> bool:
    """Lock *request*, read it again, and say whether it still holds its key.

    ``SELECT ... FOR UPDATE`` waits for a decision that holds the row lock
    (:func:`_load_for_tenant` with ``for_update``) to commit. The request holds
    its key when it is ``approved``, or ``pending`` within its deadline.
    """
    stmt = (
        select(ApprovalRequest)
        .where(ApprovalRequest.id == request.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    locked = (await session.execute(stmt)).scalars().first()
    return (
        locked is not None
        and locked.status in _IDEMPOTENT_LIVE_STATUSES
        and not _is_overdue_pending(locked)
    )


async def _link_reuse_key(
    session: AsyncSession, request: ApprovalRequest, idempotency_key: str | None
) -> None:
    """Link *idempotency_key* to *request*, so a later retry finds it.

    *request* is a reused request, or a request that got its own row while
    a request of another asker holds the key in its own column.

    Nothing to do without a key, or when the row already holds this key.
    The insert runs in a savepoint: when a call that arrives at the same
    moment already linked the same key, the duplicate is dropped and the
    outer transaction stays usable.
    """
    if idempotency_key is None or request.idempotency_key == idempotency_key:
        return
    try:
        async with session.begin_nested():
            session.add(
                ApprovalRequestKey(
                    approval_request_id=request.id,
                    idempotency_key=idempotency_key,
                    created_at=_now(),
                )
            )
            await session.flush()
    except IntegrityError:
        _log().info(
            "approval_request_reuse_key_already_linked",
            approval_request_id=str(request.id),
        )


#: Status code of the ``approval.reuse`` row of a retry that got a request a
#: person already approved. Only a waiting request has 202.
_REUSE_APPROVED_STATUS_CODE: int = 200


def _found_request_state(request: ApprovalRequest) -> str:
    """The state of *request* as the ``approval.reuse`` row says it.

    ``waiting``, or ``approved_`` plus the run phase
    (:class:`ApprovalResultState`): ``approved_not_started``,
    ``approved_started``, ``approved_executed``, ``approved_failed`` or
    ``approved_uncertain``.
    """
    phase = approval_result_state(request)
    return "waiting" if phase is None else f"approved_{phase.value}"


async def _write_reuse_audit_row(
    session: AsyncSession,
    operator: Operator,
    request: ApprovalRequest,
    params: dict[str, Any],
    *,
    say_state: bool = False,
) -> None:
    """Write the ``approval.reuse`` audit row of a call that got *request*.

    Same transaction as the call. The row names the reused request and the
    caller's own session. Its payload has the ``params_hash`` of the call's
    own *params* (:func:`compute_audit_params_hash`, so secret values are
    masked before the hash). Its id is kept in ``request._reuse_audit_id``,
    so the answer's ``audit_id`` is this row and not the first call's
    ``approval.request`` row.

    With *say_state* (a retry with the same key), the payload also has
    ``request_state`` (see :func:`_found_request_state`). The status code is
    202 for a waiting request and 200 for an approved one.
    """
    audit_id = uuid.uuid4()
    payload: dict[str, Any] = {"params_hash": compute_audit_params_hash(params)}
    status_code = _APPROVAL_STATUS_CODE
    if say_state:
        state = _found_request_state(request)
        payload["request_state"] = state
        if state != "waiting":
            status_code = _REUSE_APPROVED_STATUS_CODE
    await _write_audit_row(
        session,
        audit_id=audit_id,
        event_class=AuditEventClass.POLICY_DECISION,
        operator=operator,
        request=request,
        path=_REUSE_PATH,
        status_code=status_code,
        duration_ms=0.0,
        extra_payload=payload,
        caller_session=True,
    )
    request._reuse_audit_id = audit_id  # type: ignore[attr-defined]


async def _reuse_for_key_retry(
    session: AsyncSession,
    operator: Operator,
    reused: ApprovalRequest,
    params: dict[str, Any],
) -> ApprovalRequest:
    """Give a retry with the same key its own audit row when the switch is on.

    Needs ``APPROVAL_RETRY_OWN_AUDIT_ROW``. The row is the same
    ``approval.reuse`` row that the same-call path writes. With the switch
    off, the retry writes no row and the answer is the first call's.
    """
    from meho_backplane.settings import get_settings

    if get_settings().approval_retry_own_audit_row:
        await _write_reuse_audit_row(session, operator, reused, params, say_state=True)
    return reused


def _session_profile(operator: Operator, requester: ResumeRequester | None) -> str | None:
    """The MCP profile the new request will record for the session that asked.

    *operator*'s own profile, or for a request made for an earlier requester
    the profile of that requester's record (``None`` when it holds none).
    The same value :func:`_with_requester_record` stores, so the compare of
    :class:`_Asker` and the stored request never differ.
    """
    from meho_backplane.operations.secondary_target_policy import MCP_PROFILE_KEY

    if requester is None:
        return operator.mcp_tool_profile
    recorded = (requester.subject or {}).get(MCP_PROFILE_KEY)
    return recorded if isinstance(recorded, str) else None


def _is_composite_step() -> bool:
    """True when this call is a step a multi-step operation sent through ``dispatch_child``."""
    from meho_backplane.operations.composite import COMPOSITE_DEPTH_TOP_LEVEL, composite_depth_var

    return composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL


def _same_call_reuse_applies(
    run_id: uuid.UUID | None,
    resume_parent: dict[str, Any] | None,
    requester: ResumeRequester | None,
    allow_same_call_reuse: bool = True,
) -> bool:
    """True when a direct call may get the waiting request of the same call.

    Needs the switch ``APPROVAL_SAME_CALL_REUSE``. A call inside an agent
    run, a step of a multi-step operation (one sent through
    ``dispatch_child``, or one saved to restart after approval), a step
    checked by ``enforce_subop_policy`` (*allow_same_call_reuse* false), or a
    re-run for an earlier requester always gets its own request.
    """
    from meho_backplane.settings import get_settings

    if not allow_same_call_reuse:
        return False
    if run_id is not None or resume_parent is not None or requester is not None:
        return False
    if _is_composite_step():
        return False
    return get_settings().approval_same_call_reuse


async def _own_people_behind(
    session: AsyncSession, operator: Operator
) -> list[dict[str, Any]] | None:
    """The people behind the caller's own login (``None`` for a person)."""
    return await find_people_behind(
        session,
        tenant_id=operator.tenant_id,
        sub=operator.sub,
        client_id=operator.client_id,
        kind=operator.principal_kind.value,
        runner_id=operator.runner_id,
    )


async def _find_same_call_pending_request(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    op_id: str,
    connector_id: str,
    target_id: uuid.UUID | None,
    params: dict[str, Any],
    preview_hash: str | None,
    asker: _Asker,
    principal_act: str | None,
    call_host: str | None,
    target_hash: str | None,
) -> ApprovalRequest | None:
    """Return the waiting request of this login for the same call, or ``None``.

    Used only with ``APPROVAL_SAME_CALL_REUSE`` on. Scoped to the tenant and
    the login, so a caller never learns about the request of another person.
    Only a ``pending`` request inside its deadline counts: an approved one
    may have run, and an overdue one can no longer be approved. Nothing is
    expired here. A request of an agent run or of a step of a multi-step
    operation (``resume_parent`` set, or ``composite_step`` not false) never
    counts: approving it runs that run or that step, not this direct call. A
    request made before migration 0183 has ``composite_step`` NULL, so it
    never counts either. The match
    is the same as for a retry key: same operation, connector, target, params,
    ``preview_hash`` and ``work_ref``, plus the same *asker*: the kind of
    login, the people behind it, the ``reveal_secret`` choice and the MCP
    profile of the session
    (:class:`_Asker`). The approval checks read only the kind and the list
    stored on the request. The acting agent (*principal_act*, ``None`` for a
    direct call) must be the same too, and so must the per-call host the
    call named for its target, read from a record of an allowed shape
    (:func:`_asked_for_target`). The request must also hold *target_hash*: the
    hash of the connection settings of this call's target, the same hash the
    run after the approval compares (:func:`target_hash_of`). A request asked
    before a change of the port, the host or another connection setting is
    not given out: its run would be refused with
    ``target_changed_since_approval``.
    """
    stmt = (
        select(ApprovalRequest)
        .where(
            ApprovalRequest.tenant_id == tenant_id,
            ApprovalRequest.principal_sub == principal_sub,
            ApprovalRequest.principal_act == principal_act
            if principal_act is not None
            else ApprovalRequest.principal_act.is_(None),
            ApprovalRequest.op_id == op_id,
            ApprovalRequest.connector_id == connector_id,
            ApprovalRequest.target_id == target_id
            if target_id is not None
            else ApprovalRequest.target_id.is_(None),
            ApprovalRequest.status == ApprovalRequestStatus.PENDING.value,
            ApprovalRequest.run_id.is_(None),
        )
        .order_by(ApprovalRequest.created_at)
        .execution_options(populate_existing=True)
    )
    for existing in (await session.execute(stmt)).scalars():
        # Checked here, not in SQL: a JSON column can hold JSON ``null``
        # instead of SQL NULL for a direct call.
        if (
            existing.resume_parent is None
            # NULL is a request made before migration 0183: it may be a step.
            and existing.composite_step is False
            and params_hash_matches(params, existing.params_hash)
            and existing.preview_hash == preview_hash
            and existing.work_ref == work_ref_var.get()
            and _asked_for_target(existing, target_id, call_host)
            and existing.target_hash == target_hash
            and asker.asked(existing)
            and not _is_overdue_pending(existing)
            # A request whose card cannot run now is not given out again.
            and await stored_call_cannot_run(existing) is None
        ):
            return existing
    return None


def _reuse_idempotent_request(
    existing: ApprovalRequest,
    *,
    op_id: str,
    connector_id: str,
    target_id: uuid.UUID | None,
    params: dict[str, Any],
    preview_hash: str | None,
    call_host: str | None,
) -> ApprovalRequest:
    """Return *existing* for a retry, or refuse when the call differs (#3486).

    The retry must be the identical call: its *params* must match the
    stored ``params_hash`` (:func:`params_hash_matches`). ``work_ref`` is
    compared too, so two runs under different change tickets never share
    one request.
    """
    if not _is_same_keyed_call(
        existing,
        op_id=op_id,
        connector_id=connector_id,
        target_id=target_id,
        params=params,
        preview_hash=preview_hash,
        call_host=call_host,
    ):
        raise IdempotencyKeyConflictError(existing.id)
    _log().info(
        "approval_request_reused",
        approval_request_id=str(existing.id),
        op_id=op_id,
        connector_id=connector_id,
        principal_sub=existing.principal_sub,
        tenant_id=str(existing.tenant_id),
    )
    existing._reused = True  # type: ignore[attr-defined]
    return existing


def _asked_for_target(
    existing: ApprovalRequest, target_id: uuid.UUID | None, call_host: str | None
) -> bool:
    """True when the target record of *existing* names *target_id* and the host *call_host*.

    Read through :func:`~meho_backplane.operations.approval_resume_checks.recorded_target`:
    a broken record is never given back to a call.
    """
    record = recorded_request_target(existing)
    if record is None:
        return target_id is None and call_host is None
    return record is not BROKEN and (record.id, record.fqdn) == (target_id, call_host)


def _is_same_keyed_call(
    existing: ApprovalRequest,
    *,
    op_id: str,
    connector_id: str,
    target_id: uuid.UUID | None,
    params: dict[str, Any],
    preview_hash: str | None,
    call_host: str | None,
) -> bool:
    """True when *existing* was asked for this call: what a retry key compares.

    The same operation, connector, target, params (:func:`params_hash_matches`),
    ``preview_hash``, ``work_ref`` and per-call host; the target and the
    host from a record of an allowed shape (:func:`_asked_for_target`).
    """
    return (
        _asked_for_target(existing, target_id, call_host)
        and existing.op_id == op_id
        and existing.connector_id == connector_id
        and params_hash_matches(params, existing.params_hash)
        and existing.preview_hash == preview_hash
        and existing.work_ref == work_ref_var.get()
    )


async def _insert_idempotent_request(
    session: AsyncSession, request: ApprovalRequest, *, idempotency_key: str, asker: _Asker
) -> ApprovalRequest | None:
    """Insert *request* in a savepoint; return the winner if a racer got there first.

    The partial unique index (migration ``0105``) makes the second of two
    racing inserts fail. That insert's savepoint rolls back, the outer
    transaction stays usable, and the row the other request committed is
    returned. Returns ``None`` when *request* itself was inserted.

    The index also refuses the insert when a request of another *asker*
    holds the key (:func:`_find_idempotent_request` does not return it).
    Then *request* keeps the key in :class:`ApprovalRequestKey` instead of
    its own column. The caller holds the key lock
    (:func:`_take_idempotency_key_lock`), so a second call with this key
    looks it up only after this one commits, and finds this request.
    """
    try:
        async with session.begin_nested():
            session.add(request)
            await session.flush()
    except IntegrityError:
        existing = await _find_idempotent_request(
            session,
            tenant_id=request.tenant_id,
            principal_sub=request.principal_sub,
            idempotency_key=idempotency_key,
            asker=asker,
        )
        if existing is not None:
            return existing
        request.idempotency_key = None
        session.add(request)
        await session.flush()
        await _link_reuse_key(session, request, idempotency_key)
    return None


async def _take_idempotency_key_lock(
    session: AsyncSession, *, tenant_id: uuid.UUID, principal_sub: str, idempotency_key: str
) -> None:
    """Take the lock of one retry key of one login, until the transaction ends.

    Every call with a retry key takes it before it looks the key up. So two
    calls with the same key never look it up and store a request at the same
    moment: the second one looks the key up only after the first one
    committed, and finds the request the first one stored or linked. That
    holds also when the request that held the key is decided in between.
    """
    await take_approval_lock(
        session, "idempotency-key", f"{tenant_id}\0{principal_sub}\0{idempotency_key}"
    )


#: The acting identity for every expiry: the sweeper and the late-retry path
#: of :func:`create_pending_request`. A stable synthetic sub makes expiries
#: filterable in audit queries and distinct from operator-driven decisions,
#: the same pattern the topology scheduler (``system:topology-scheduler``)
#: and connector system contexts use.
EXPIRY_OPERATOR_SUB: Final = "system:approval-expiry"


def expiry_operator(tenant_id: uuid.UUID) -> Operator:
    """Build the synthetic per-tenant operator that expires requests.

    ``raw_jwt`` is the empty string: an expiry forwards no token
    downstream. ``OPERATOR`` role satisfies the ``>= operator`` floor
    :func:`expire_stale_requests` enforces on the acting identity.
    """
    return Operator(
        sub=EXPIRY_OPERATOR_SUB,
        name=None,
        email=None,
        raw_jwt="",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        in_code_kind="system",
    )


def _is_overdue_pending(existing: ApprovalRequest) -> bool:
    """True when *existing* is ``pending`` and past its deadline (#3486)."""
    if existing.status != ApprovalRequestStatus.PENDING.value:
        return False
    return _deadline_has_passed(existing, _now(), _resolve_default_ttl())


async def _lock_and_expire_pending(
    session: AsyncSession, existing: ApprovalRequest
) -> ApprovalRequest | None:
    """Lock the overdue *existing* row and expire it; ``None`` if it changed (#3486).

    The sweeper may not have run yet (or may be off). An overdue ``pending``
    row can no longer be approved, so a retry must not get it back. It is
    locked and expired here, in the caller's transaction, the same way
    :func:`expire_stale_requests` does it and under the same
    :func:`expiry_operator` identity, so the decision audit row names the
    system, not the requester. That frees the key for a new request.

    Returns ``None`` when the locked re-read finds no ``pending`` row with
    this id: a concurrent sweep, reject, approve, or another retry changed
    it between the caller's first read and this lock. The caller must then
    look the key up again instead of using the stale row.
    """
    cutoff = _now()
    default_ttl = _resolve_default_ttl()
    stmt = (
        select(ApprovalRequest)
        .where(
            ApprovalRequest.id == existing.id,
            ApprovalRequest.status == ApprovalRequestStatus.PENDING.value,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    locked = (await session.execute(stmt)).scalars().first()
    if locked is None:
        return None
    await _expire_request(
        session,
        locked,
        operator=expiry_operator(locked.tenant_id),
        cutoff=cutoff,
        default_ttl=default_ttl,
    )
    return locked


async def _resolve_idempotent_request(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    idempotency_key: str,
    asker: _Asker,
) -> tuple[ApprovalRequest | None, ApprovalRequest | None]:
    """Find what *idempotency_key* holds right now: ``(live, expired)`` (#3486).

    * ``(row, None)``: a usable request holds the key (``approved``, or
      ``pending`` within its deadline). The caller returns it for the retry.
    * ``(None, row)``: the key was held by an overdue ``pending`` request.
      This call expired it; the caller parks a new request with the key.
    * ``(None, None)``: the key is free.

    When the locked re-read in :func:`_lock_and_expire_pending` misses, the
    row changed under us: a sweep or reject freed the key, an approve kept
    it live, or another retry already expired the row and parked its
    replacement. The key is looked up again so the caller gets that current
    state (the replacement, for example), never the stale first read. Each
    repeat follows a committed change to the row it saw, so the loop ends.
    """
    while True:
        existing = await _find_idempotent_request(
            session,
            tenant_id=tenant_id,
            principal_sub=principal_sub,
            idempotency_key=idempotency_key,
            asker=asker,
        )
        if existing is None:
            return None, None
        if not _is_overdue_pending(existing):
            return existing, None
        expired = await _lock_and_expire_pending(session, existing)
        if expired is not None:
            return None, expired
        _log().info(
            "approval_request_idempotency_key_rechecked",
            approval_request_id=str(existing.id),
            principal_sub=principal_sub,
            tenant_id=str(tenant_id),
        )


def _now() -> datetime:
    """Return the current UTC datetime. Isolated for testing."""
    return datetime.now(UTC)


def _resolve_default_ttl() -> timedelta:
    """The configured default approval TTL as a :class:`~datetime.timedelta`.

    Read lazily off :func:`~meho_backplane.settings.get_settings` so the
    queue module stays decoupled from settings at import time.
    """
    from meho_backplane.settings import get_settings

    return timedelta(seconds=get_settings().approval_default_ttl_seconds)


def _bounded_expires_at(
    created_at: datetime,
    requested: datetime | None,
    default_ttl: timedelta,
) -> datetime:
    """Resolve the deadline a parked approval is stamped with (#2322).

    The TTL lifecycle is inert unless every parked row carries a concrete
    ``expires_at`` for the sweep to act on, so a ``None`` request defaults
    to ``created_at + default_ttl``. An explicit caller deadline is
    honoured but **capped** at that same ceiling — the single configured
    TTL doubles as the upper bound, so no surface can park an
    unbounded-lived approval, while a shorter (e.g. preflight-probe) or
    already-past deadline the caller asked for is respected as-is. There
    is deliberately no lower bound / per-op policy (substrate minimalism,
    #1177).
    """
    ceiling = created_at + default_ttl
    if requested is None:
        return ceiling
    return min(requested, ceiling)


def _policy_rule_fields() -> dict[str, Any]:
    """``policy_rule`` and ``policy_version`` of a new request, from ``policy_rule_var``."""
    stamp = policy_rule_var.get()
    if stamp is None:
        return {}
    return {"policy_rule": stamp.as_json(), "policy_version": stamp.policy_version}


#: Audit path of a call that gets an existing request. The call writes this
#: row, not a second ``approval.request`` row. Two calls write it: a call that
#: gets the waiting request of the same call (``APPROVAL_SAME_CALL_REUSE``),
#: and a retry with the same key (``APPROVAL_RETRY_OWN_AUDIT_ROW``).
_REUSE_PATH = "approval.reuse"

#: Audit paths written on the task of the call that waits.
_CALLER_PATHS = frozenset({"approval.request", _REUSE_PATH})

#: Audit paths that carry the runbook run and step of the call.
_RUNBOOK_STEP_PATHS = frozenset({*_CALLER_PATHS, "approval.result"})


def _request_row_columns() -> dict[str, Any]:
    """The columns the rows of ``_CALLER_PATHS`` take from the waiting call's task.

    The matched policy rule, and the login a secret store accepted
    for the parking call so far (``secret_read_as``), for example the read of
    the sink secret for the approval card of ``secret.move``.
    """
    return {**policy_rule_columns(), "secret_read_as": current_secret_read_as()}


async def _write_audit_row(
    session: AsyncSession,
    *,
    audit_id: uuid.UUID,
    event_class: AuditEventClass,
    operator: Operator,
    request: ApprovalRequest,
    path: str,
    status_code: int,
    duration_ms: float,
    extra_payload: dict[str, Any] | None = None,
    caller_session: bool = False,
) -> None:
    """Insert one ``audit_log`` row for an approval queue event.

    *event_class* (#3733) is declared by each caller:
    ``policy_decision`` for the ``approval.request`` row (the gate decided
    the call needs approval), ``approval_decision`` for an approve, reject
    or expiry ``approval.decision`` row and for the ``approval.withdraw``
    row, and ``legacy_request`` for the
    ``approval.result`` read row.

    Uses ``method='APPROVAL'`` and the provided *path* (``'approval.request'``
    or ``'approval.decision'``). The payload carries the
    ``approval_request_id``, ``op_id``, and ``connector_id`` so audit
    queries can surface the request context without joining the
    ``approval_request`` table.

    Session-replay lineage (#2086): ``agent_session_id`` and
    ``parent_audit_id`` are read off *request* (the durable copies
    captured at park time), not off this task's contextvars — the
    "request" row and the "decision" rows are written on different
    tasks (requester vs approver / expiry sweep). The "request" row
    itself is the one stored as ``request.request_audit_id``, so it
    parent-links to the contextvar value instead of self-parenting;
    decision rows parent-link to the stored id.

    *caller_session* is ``True`` for the ``approval.reuse`` row: it is
    written on the task of the call that got the waiting request, so it
    names that call's own session, not the session stored on *request*.
    """
    payload: dict[str, Any] = {
        "approval_request_id": str(request.id),
        "op_id": request.op_id,
        "connector_id": request.connector_id,
        # Two pairs, each id next to the name of the same person:
        # ``principal_sub`` / ``principal_name`` is the person who acted on
        # this row (the row's ``operator_sub``), ``requester_sub`` /
        # ``requester_name`` is the person who asked for the operation.
        "principal_sub": operator.sub,
        "requester_sub": request.principal_sub,
        "result_status": path.split(".")[-1],  # "request" | "decision"
    }
    if request.principal_name:
        payload["requester_name"] = request.principal_name
    # The class of the operation that waits, as the approval request stores
    # it (the stored class of an ingested row counts). Only on the "request" row.
    op_class = card_of(request).get("op_class")
    if path == "approval.request" and isinstance(op_class, str):
        payload["op_class"] = op_class
    # Hoist the acting operator's display name so the name-aware audit views
    # resolve the approval row's ``operator_sub`` to a human name (#3300) --
    # the same ``payload['principal_name']`` shape the MCP wrapper rows (#1212)
    # and the DISPATCH run rows (#4029) carry.
    # ``operator`` is the requester on a "request" row / the reviewer on a
    # "decision" row, so the name always pairs with ``operator_sub``. Omitted
    # when there is no name (resolver fails open to the raw sub); display
    # name only, email is never widened onto this surface. An agent token
    # has no ``name`` claim: its registered name or client id is used (#3885).
    principal_name = await principal_display_name(session, operator)
    if principal_name:
        payload["principal_name"] = principal_name
    # #5239: the role of a platform admin without a group in this tenant.
    payload.update(tenant_role_source_payload(operator))
    # The group kind the policy file's bindings gave the person who acted on
    # this row. The login path sets none, so the key is left out.
    if operator.bound_kind is not None:
        payload["bound_kind"] = operator.bound_kind.value
    # The login client of the person who acted on this row (the requester on
    # a "request" row, the reviewer on a "decision" row), when
    # AUDIT_CLIENT_IDENTITY is on.
    apply_client_block(payload, operator)
    # The login client and tool of a personal agent who acted. An approval
    # row is never the row of an audit query, also when it is about one.
    apply_caller_block(payload, operator, audit_query=False)
    # The group kinds and the routing entry that an older request stores.
    # MEHO stamps neither on a new request.
    if request.approver_rule is not None:
        payload["approver_rule"] = request.approver_rule
        payload["approver_roles"] = request.approver_roles
    # The runbook run and step of a check that waits or reads its result
    # (the "request" and "result" rows). Both rows are written on the task
    # of the runbook step, so the vars are bound. A "decision" row is written
    # on the approver's task and gets neither.
    run_id: uuid.UUID | None = None
    step_id: str | None = None
    if path in _RUNBOOK_STEP_PATHS:
        run_id = run_id_var.get()
        step_id = step_id_var.get()
        if run_id is not None:
            payload["run_id"] = str(run_id)
        if step_id is not None:
            payload["step_id"] = step_id
    if extra_payload:
        payload.update(extra_payload)
    # A request parked from the CLI stores the CLI login session as its
    # session id. The decision rows are written later, on the approver's or
    # the expiry sweep's task, so the listener that marks CLI rows does not
    # see them: mark them here from the stored flag.
    agent_session_id = request.agent_session_id
    from_client = bool(request.session_from_client)
    if caller_session:
        agent_session_id = resolve_audit_session_id()
        from_client = session_is_from_client()
    if from_client:
        payload[SESSION_FROM_CLIENT_KEY] = True
    # The reviewer's name next to ``reviewed_by`` on an approve or reject row.
    if principal_name and payload.get("reviewed_by") == operator.sub:
        payload["reviewed_by_name"] = principal_name
    # policy-gate verdict (#130). The parked "request" row is written on the
    # requester's task, where the dispatcher (or, for a step inside a
    # multi-step operation, the step gate ``composite.enforce_subop_policy``,
    # #4646) bound ``policy_decision_var`` to ``needs-approval`` before
    # parking, so the var carries the verdict here.
    # A "decision" row is written on the *approver's* task (var unset) and on
    # a path where no gate ran, so it correctly stays NULL — the operator's
    # approve/reject is recorded via ``result_status``, not a gate verdict.
    # ``hasattr`` guard mirrors ``write_audit_row``: the column lands in ``0051``.
    policy_kwargs: dict[str, Any] = {}
    if hasattr(AuditLog, "policy_decision"):
        policy_kwargs["policy_decision"] = policy_decision_var.get()
    # The matched policy rule (#6044), only on the "request" row. A
    # "decision" row can be written on the task of another call: a retry
    # that expires an old overdue request writes that request's decision
    # row while the retry's own rule is bound.
    if path in _CALLER_PATHS:
        policy_kwargs.update(_request_row_columns())
        payload.update(policy_rule_payload())
    # Session-replay lineage (#2086), off the request row — the durable
    # source of truth, same discipline as ``work_ref`` below. The
    # "request" row and the "decision" rows are written on *different*
    # tasks (requester vs approver / expiry sweep), so reading the
    # contextvars here would drop the originating session on every
    # decision row; the row keeps them aligned with the values the
    # request was parked under.
    #
    # * ``agent_session_id`` — the parking session, so every lifecycle
    #   row anchors in the originating session's replay tree.
    # * ``parent_audit_id`` — the ``approval.request`` audit row's id
    #   (``request.request_audit_id``) for decision rows, which is what
    #   links park → decide into one subtree. The "request" row itself
    #   is the one being written under that id (``audit_id`` equals it),
    #   so it must not self-parent; it takes ``parent_audit_id_var``
    #   instead (NULL for a top-level dispatch; a composite parent's id
    #   when a composite child parked).
    stored_parent = request.request_audit_id
    parent_audit_id: uuid.UUID | None
    if stored_parent is not None and stored_parent != audit_id:
        parent_audit_id = stored_parent
    else:
        parent_audit_id = parent_audit_id_var.get()
    row = AuditLog(
        id=audit_id,
        audit_query=False,
        occurred_at=_now(),
        operator_sub=operator.sub,
        tenant_id=operator.tenant_id,
        # A request with no target of its own can name, on its card, the
        # target the call changes.
        target_id=request.target_id or card_target_id(request.op_id, request.proposed_effect),
        parent_audit_id=parent_audit_id,
        agent_session_id=agent_session_id,
        event_class=event_class,
        method="APPROVAL",
        path=path,
        status_code=status_code,
        request_id=None,
        duration_ms=Decimal(str(round(duration_ms, 2))),
        payload=payload,
        # work_ref I2-T1 (#1659): stamp the authorising change-ticket ref
        # straight off the request row rather than re-reading work_ref_var.
        # The approval-request and decision audit rows are written from the
        # request's own lifecycle (create, then a later approve/reject on a
        # different operator's task whose var is unset), so the row is the
        # durable source of truth -- it keeps both audit rows aligned with
        # the value the request was parked under.
        work_ref=request.work_ref,
        run_id=run_id,
        step_id=step_id,
        **policy_kwargs,
        # The kind of caller of who acted on this row.
        **caller_columns(operator),
    )
    session.add(row)
    await session.flush()


class ResumeRequester(NamedTuple):
    """The requester of an approval request, as saved on its row (#4217).

    Bound in :data:`resume_requester_var` while an approved composite step is
    re-run, so a later step that waits again is saved for this requester.
    """

    sub: str
    act: str | None
    name: str | None
    #: The requester's ``principal_kind`` (#3885). ``None`` on a row parked
    #: before migration 0149.
    kind: str | None = None
    #: The requester's ``client`` block from the stored effect
    #: (AUDIT_CLIENT_IDENTITY). ``None`` when the request has none.
    client: dict[str, Any] | None = None
    #: MEHO's own record of who asked (:func:`requester_of`), so a re-park
    #: keeps it (#6314). ``None`` when the card has none.
    subject: dict[str, Any] | None = None
    #: The people behind the requester (:mod:`~meho_backplane.operations.people_behind`),
    #: so a re-park keeps the list of the first request. ``None`` for a person.
    people_behind: list[dict[str, Any]] | None = None
    #: The requester's kind of caller from the stored effect
    #: (``proposed_effect["caller_kind"]``). ``None`` when the
    #: request has none.
    caller_kind: str | None = None


#: Where the card keeps the requester record (#3898, #6314).
_PERMISSION_PREFLIGHT_KEY = "permission_preflight"
_REQUESTER_KEY = "requester"

#: The requester of the approval request whose call is being re-run
#: (#4217). Bound by :func:`composite_resume_binding` on both resume paths
#: (the reviewer's and the agent's). A step of the step gate or a child call
#: (``dispatch_child``) that waits during the re-run is saved for this
#: requester, so the new request belongs to whoever started the operation,
#: whoever runs the re-run. ``None`` outside such a re-run.
resume_requester_var: ContextVar[ResumeRequester | None] = ContextVar(
    "resume_requester",
    default=None,
)


# code-quality-allow: already over the 100-line limit on main before #1481
# (105 lines); the principal_act source fix adds a handful of lines, not the
# bulk — splitting the row-build + audit-write is out of scope for this fix.
async def create_pending_request(
    session: AsyncSession,
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    run_id: uuid.UUID | None = None,
    proposed_effect: dict[str, Any] | None = None,
    expires_at: datetime | None = None,
    preview_hash: str | None = None,
    resume_parent: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
    requester: ResumeRequester | None = None,
    reveal_secret: bool = False,
    rights_change: bool = False,
    wait_reason: str | None = None,
    allow_same_call_reuse: bool = True,
    op_class: str | None = None,
) -> ApprovalRequest:
    """Insert a pending :class:`ApprovalRequest` row + one audit row.

    Both the request row and the audit row are inserted in the same
    session / transaction — the caller owns the commit. Until the commit
    lands, no external observer sees the pending request, preserving the
    synchronous-audit invariant.

    Args:
        session: Open :class:`AsyncSession`; flushed, not committed.
        operator: The authenticated operator whose dispatch triggered
            the approval gate.
        connector_id: The full ``<impl_id>-<version>`` string passed to
            the dispatcher.
        op_id: The operation id.
        target: The dispatch target (or ``None`` for tenant-wide ops).
            ``target.id`` is extracted when present.
        params: The original dispatch params. Stored verbatim on the row
            (#1503) so an approval surface that holds only the request id
            (REST ``/decide``) can re-dispatch a parked direct operator op
            with the stored params, and also used to verify hash consistency.
        params_hash: Pre-computed
            :func:`~meho_backplane.operations._validate.compute_params_hash`
            of *params* (the full approval hash, not the audit hash).
            Stored for resume-path verification.
        run_id: The ``agent_run.id`` this request belongs to; ``None``
            for non-agent-run dispatches.
        proposed_effect: Human-readable summary for the reviewer.
            Defaults to ``{"op_id": op_id, "connector_id": connector_id}``.
        expires_at: Optional caller deadline (#2322). ``None`` defaults to
            ``created_at + APPROVAL_DEFAULT_TTL``; an explicit value is
            honoured but capped at that ceiling. The row is never parked
            with a null deadline — the TTL sweep depends on it.
        preview_hash: The preview-result-hash binding for the
            ``destructive`` tier (#3197). Stored verbatim on the row and
            re-verified at approve time. ``None`` for every non-destructive
            request (the binding is a destructive-tier requirement only);
            the dispatcher supplies the value it already verified against
            the recomputed preview.
        resume_parent: The parent composite to re-enter on resume when this
            park is a composite **sub-op** (#3351):
            ``{"op_id": <composite op_id>, "params": <composite params>}``.
            The sub-op's own ``op_id`` + identity-only gate params are not a
            dispatchable descriptor call, so
            :func:`resume_dispatch_after_approval` re-dispatches this parent
            composite ``_approved=True`` with the approved sub-op pre-cleared.
            Optional keys (#4217): ``"state"``, the JSON the composite saved
            for that re-entry, and ``"after_main_effect": true`` for a step
            that runs after the composite's main change exists.
            ``None`` for a direct-op park (the generic re-dispatch of
            ``op_id`` is used).
        idempotency_key: Optional client-chosen retry key (#3486). When the
            same login in the same tenant already has a ``pending`` or
            ``approved`` request with this key, and that request was asked
            the same way as this call (:class:`_Asker`: the kind of login,
            the people behind it, the ``reveal_secret`` choice, the acting
            agent, the agent run and the MCP profile of the session), that
            request is returned instead of
            a new one, with no new request row. Otherwise the call gets its
            own request, and the key is kept for it in
            ``approval_request_key``. When
            ``APPROVAL_RETRY_OWN_AUDIT_ROW`` is off, the retry writes no
            audit row. When it is on, the retry writes one
            ``approval.reuse`` audit row and the request carries its id as
            ``_reuse_audit_id`` (see ``_reuse_for_key_retry``). The
            returned row carries the transient attr ``_reused = True`` (and
            no ``_audit_id``), so the caller does not publish a second
            ``approval.pending`` event. A ``pending`` request already past
            its deadline is not returned: it is expired in this
            transaction and a new request is parked. The returned row
            then carries the expired one as ``_expired_request`` (else
            ``None``), so the caller can publish ``approval.expired``
            after commit. That holds also when the returned row is
            another waiting request that the call got (``_reused``).
            ``None`` keeps the old behaviour.
        requester: The requester to save on the row instead of *operator*
            (#4217). Set for a composite step that waits again while an
            approved request is re-run: the new request belongs to the
            requester of the request being re-run, not to the reviewer who
            runs it. ``None`` saves *operator* (and the bound actor) as the
            requester.
        reveal_secret: The caller asked for the hidden values of the answer
            (``reveal_secret: true``; the dispatcher refused an agent
            already). The choice is saved in its own column on the request,
            not with the params and not in the encrypted payload of a
            credential write, so every approved run returns the values,
            also the re-run of a failed credential write after the first
            run deleted the payload. It is not part of *params_hash*, so
            the retry check and the approval surfaces compare the call
            without it.
        wait_reason: Why the policy gate made the call wait. The
            ``approval.request`` audit row keeps it as ``wait_reason``.

        allow_same_call_reuse: ``False`` for the check of a step of a
            multi-step operation (``enforce_subop_policy``): the step then
            always gets its own request, whatever ``APPROVAL_SAME_CALL_REUSE``
            says.
        op_class: The class of the run row of the operation
            (:func:`~meho_backplane.operations.op_class_of.descriptor_op_class`).
            Used when *proposed_effect* is ``None`` (the effect could not be
            built), so a class stored on an ingested row still counts: the
            request stores no plain parameters of a ``credential_write``.

    Returns:
        The flushed :class:`ApprovalRequest` row (new, or reused).

    Raises:
        IdempotencyKeyConflictError: *idempotency_key* is held by a live
            request for a different call.
        NoPersonWaitsError: the stored policy cannot be read and no person
            or agent session waits for this call; nothing is stored.
    """
    if _no_person_waits(operator):
        raise NoPersonWaitsError(NO_PERSON_WAITS_TEXT)
    target_id: uuid.UUID | None = None
    raw_tid = getattr(target, "id", None) if target is not None else None
    if isinstance(raw_tid, uuid.UUID):
        target_id = raw_tid

    expired_request: ApprovalRequest | None = None

    # The per-call host the call named for its target: a waiting request is
    # given back only to a call that names the same host, or none as it did.
    call_host = named_host(target) if target_id is not None else None

    def _reuse(existing: ApprovalRequest) -> ApprovalRequest:
        reused = _reuse_idempotent_request(
            existing,
            op_id=op_id,
            connector_id=connector_id,
            target_id=target_id,
            params=params,
            preview_hash=preview_hash,
            call_host=call_host,
        )
        # A late retry can expire its old request and still get another
        # waiting request: the caller then sends the old one's expiry event.
        reused._expired_request = expired_request  # type: ignore[attr-defined]
        return reused

    # What the approve checks will read about who asked. A waiting request
    # is given back to this call only when it was asked the same way.
    if requester is not None:
        principal_kind = requester.kind
        people_behind = requester.people_behind
    else:
        principal_kind = operator.principal_kind.value
        people_behind = await _own_people_behind(session, operator)
    # The acting agent the new row stores (set below): the key path compares
    # the same value, so the compare and the stored row never differ.
    principal_act: str | None = resolve_actor_sub()
    if requester is not None:
        principal_act = requester.act
    asker = _Asker(
        principal_kind,
        behind_subs(people_behind),
        reveal_secret,
        principal_act,
        run_id,
        _session_profile(operator, requester),
    )

    if idempotency_key is not None:
        await _take_idempotency_key_lock(
            session,
            tenant_id=operator.tenant_id,
            principal_sub=operator.sub,
            idempotency_key=idempotency_key,
        )
        live, expired_request = await _resolve_idempotent_request(
            session,
            tenant_id=operator.tenant_id,
            principal_sub=operator.sub,
            idempotency_key=idempotency_key,
            asker=asker,
        )
        await _refuse_key_held_for_another_call(
            session,
            tenant_id=operator.tenant_id,
            principal_sub=operator.sub,
            idempotency_key=idempotency_key,
            is_this_call=lambda held: _is_same_keyed_call(
                held,
                op_id=op_id,
                connector_id=connector_id,
                target_id=target_id,
                params=params,
                preview_hash=preview_hash,
                call_host=call_host,
            ),
        )
        if live is not None:
            return await _reuse_for_key_retry(session, operator, _reuse(live), params)

    if _same_call_reuse_applies(run_id, resume_parent, requester, allow_same_call_reuse):
        same_call = await _find_same_call_pending_request(
            session,
            tenant_id=operator.tenant_id,
            principal_sub=operator.sub,
            op_id=op_id,
            connector_id=connector_id,
            target_id=target_id,
            params=params,
            preview_hash=preview_hash,
            asker=asker,
            principal_act=resolve_actor_sub(),
            call_host=call_host,
            target_hash=target_hash_of(target) if target_id is not None else None,
        )
        if same_call is not None:
            reused = _reuse(same_call)
            await _link_reuse_key(session, reused, idempotency_key)
            await _write_reuse_audit_row(session, operator, reused, params)
            return reused

    if proposed_effect is None:
        proposed_effect = {
            "op_id": op_id,
            "connector_id": connector_id,
        }
        if op_class is not None:
            proposed_effect["op_class"] = op_class
        if target_id is not None:
            proposed_effect["target_id"] = str(target_id)
    # The requester's login client and channel (AUDIT_CLIENT_IDENTITY), so
    # every approval surface can say through which tool the change was asked
    # for. A re-park on behalf of an earlier requester keeps that requester's
    # block: *operator* is then the reviewer, not the requester.
    if client_identity_enabled():
        client = build_client_block(operator) if requester is None else requester.client
        if client is not None:
            proposed_effect = {**proposed_effect, CLIENT_PAYLOAD_KEY: client}
    proposed_effect = _with_caller_kind(proposed_effect, operator, requester)
    proposed_effect = _with_requester_record(proposed_effect, operator, requester)
    # The steps of the card that may ask for their own approval; no note on a
    # card made in a run that goes on after an approval.
    from meho_backplane.operations.card_ask_again import with_ask_again

    proposed_effect = await with_ask_again(
        session, operator.tenant_id, proposed_effect, op_id, connector_id, note=requester is None
    )
    # The steps the card shows: one approval covers these steps and no other.
    from meho_backplane.operations.approved_run_rights import with_card_steps

    proposed_effect = with_card_steps(proposed_effect, op_id, connector_id)
    # The connection settings of the call's target, with the per-call host
    # of the call when it named one. The card records that host, and every
    # run after the approval uses it.
    target_hash, call_host = await park_time_target_hash(
        session, tenant_id=operator.tenant_id, target=target if target_id is not None else None
    )
    proposed_effect = {**proposed_effect, CALL_TARGET_KEY: {"fqdn": call_host}}
    # The stored card shows no secret part of an address and not the param a
    # connector hides. A preview that this changes stays, as it was built,
    # in the encrypted one-time handoff for the approved run.
    cleaned_card, built_preview = await asyncio.to_thread(
        card_for_store,
        proposed_effect,
        op_id=op_id,
        params=params,
        resume_parent=resume_parent,
    )
    proposed_effect = cleaned_card

    # RFC 8693 ``act`` (#1481): the agent principal acting on the human
    # subject's behalf on a delegated run, read from the same
    # ``actor_delegation`` contextvar the synchronous audit log resolves
    # (``resolve_actor_sub``). Keeps the row's ``principal_sub`` +
    # ``principal_act`` lineage in lock-step with the audit log; a direct
    # human / autonomous-agent call (no delegation bound) resolves to
    # ``None``. The prior ``getattr(operator, "identity_act", None)`` was
    # dead code — ``Operator`` has no such field, so it was always ``None``.
    if requester is not None:
        principal_sub = requester.sub
        principal_name = requester.name
    else:
        principal_sub = operator.sub
        principal_name = await principal_display_name(session, operator)

    # External change-ticket ref (work_ref I2-T1 #1659): read from the
    # same request-time ContextVar the audit writers read (bound at the
    # transport/agent boundary, #1657), so the parked request, its
    # decision audit row, and the re-dispatched op all carry one ref.
    # NULL when nothing bound it.
    #
    # Session-replay lineage (#2086): the "request" audit row's id is
    # generated *before* the row insert so it can be persisted as
    # ``request_audit_id`` — the anchor every later lifecycle audit row
    # (decision, resumed dispatch) parent-links to. ``agent_session_id``
    # is resolved here, on the requester's task, where the session
    # context (agent run var, or the MCP transport's session binding)
    # is still live; the approve / resume surfaces run on a different
    # operator's task and re-hydrate it from the row.
    # Stamp the approval-TTL deadline (#2322): default to
    # ``created_at + APPROVAL_DEFAULT_TTL`` and cap any caller override at
    # that ceiling, so every parked row — REST, MCP, and run-bound — leaves
    # the queue with a concrete ``expires_at`` for the sweeper to act on.
    request_audit_id = uuid.uuid4()
    created_at = _now()
    bounded_expires_at = _bounded_expires_at(created_at, expires_at, _resolve_default_ttl())
    handoff_payload: dict[str, Any] | None = None
    stored_params: dict[str, Any] | None = params
    stored_resume_parent = resume_parent
    # A credential write or use, a step of a multi-step operation that is a
    # credential write or use, a call whose param a connector hides (the
    # manifest of a k8s.apply of a Secret), a call whose params or parent's
    # params hold a value under a secret name, and a call whose params,
    # parent or card preview hold a secret part of an address, keep their
    # params and the parent's params only in the encrypted one-time handoff:
    # the row never holds them, also not when the request is approved and
    # never runs.
    parent_op_id = resume_parent.get("op_id") if resume_parent is not None else None
    if (
        request_op_class(op_id, proposed_effect) in SECRET_REQUEST_OP_CLASSES
        or (
            isinstance(parent_op_id, str) and classify_op(parent_op_id) in SECRET_REQUEST_OP_CLASSES
        )
        or (params is not None and hidden_stored_param(op_id, params) is not None)
        or await params_hold_secret_named_value(params, resume_parent)
        or await asyncio.to_thread(holds_address_secret, [params, resume_parent])
        or built_preview is not None
    ):
        handoff_payload = {"params": params, "resume_parent": resume_parent}
        if built_preview is not None:
            handoff_payload["preview"] = built_preview
        stored_params = None
        if resume_parent is not None:
            stored_resume_parent = row_parent(resume_parent)
        # The approve checks still decide on the call as the caller sent it.
        proposed_effect = card_with_call_facts(cleaned_card, op_id=op_id, params=params)
    request = ApprovalRequest(
        id=uuid.uuid4(),
        tenant_id=operator.tenant_id,
        run_id=run_id,
        principal_sub=principal_sub,
        principal_act=principal_act,
        # Requester display name hoisted at park time (#3300) so every
        # approvals surface renders a name alongside ``principal_sub``: the
        # JWT ``name`` claim, else for a machine token the registered agent
        # name or the client id (#3885). ``None`` when there is none --
        # fail-open to the raw sub. Same pattern as audit_log.principal_name.
        principal_name=principal_name,
        principal_kind=principal_kind,
        people_behind=people_behind,
        op_id=op_id,
        connector_id=connector_id,
        target_id=target_id,
        params_hash=params_hash,
        preview_hash=preview_hash,
        params=stored_params,
        proposed_effect=proposed_effect,
        status=ApprovalRequestStatus.PENDING.value,
        created_at=created_at,
        expires_at=bounded_expires_at,
        work_ref=work_ref_var.get(),
        agent_session_id=resolve_audit_session_id(),
        session_from_client=session_is_from_client(),
        request_audit_id=request_audit_id,
        resume_parent=stored_resume_parent,
        resume_parent_params_hash=parent_check_value(resume_parent),
        idempotency_key=idempotency_key,
        release_id=running_release_id(),
        target_hash=target_hash,
        reveal_secret=reveal_secret,
        composite_step=_is_composite_step(),
        allowed_connectors=stored_connector_limit(),
        **_policy_rule_fields(),
    )
    if rights_change or is_rights_change(request):
        request.rights_change = True
        # Who asked where: in MEHO's own login realm only a request asked
        # with a click in the web console is approved by the login that asked.
        asked_in_console = (
            requester is None and operator.web_session and is_human_principal(operator)
        )
        request.proposed_effect = {
            **(request.proposed_effect or {}),
            ASKED_IN_WEB_CONSOLE: asked_in_console,
        }
    if idempotency_key is None:
        session.add(request)
        await session.flush()
    else:
        winner = await _insert_idempotent_request(
            session, request, idempotency_key=idempotency_key, asker=asker
        )
        if winner is not None:
            return await _reuse_for_key_retry(session, operator, _reuse(winner), params)
    request._expired_request = expired_request  # type: ignore[attr-defined]
    if handoff_payload is not None:
        request.execution_handle = store_handoff(
            session, request.id, request.tenant_id, handoff_payload
        )
        await session.flush()

    # Synchronous "request" audit row -- same transaction.
    await _write_audit_row(
        session,
        audit_id=request_audit_id,
        event_class=AuditEventClass.POLICY_DECISION,
        operator=operator,
        request=request,
        path="approval.request",
        status_code=_APPROVAL_STATUS_CODE,
        duration_ms=0.0,
        extra_payload={"wait_reason": wait_reason} if wait_reason else None,
    )

    _log().info(
        "approval_request_created",
        approval_request_id=str(request.id),
        op_id=op_id,
        connector_id=connector_id,
        principal_sub=principal_sub,
        tenant_id=str(operator.tenant_id),
        run_id=str(run_id) if run_id else None,
    )
    # Expose the audit_id as a transient attr so callers can record the
    # ``approval.pending`` step event AFTER they commit the session.
    # A publish-before-commit would surface a phantom event if the commit
    # fails. The transient attr does not persist to the DB row.
    request._audit_id = request_audit_id  # type: ignore[attr-defined]
    return request


async def rights_change_note(request: ApprovalRequest) -> str | None:
    """The note for a waiting change of rights that no admin could approve.

    * A sure count of zero admins gives the "no admin" note for every
      waiting change of rights (:func:`is_rights_change`), also
      ``policy.apply``, ``policy.classify`` and a change in any other realm.
    * The note that MEHO found no platform admin shows only where a
      platform admin must approve: the card's ``login_realm`` fact is true
      (:func:`~meho_backplane.operations.grant_approval.grant_facts`; a
      missing realm fact counts as true). A platform admin who asked may
      approve it themselves, so one platform admin is enough. Only for a
      change that sets the password of the asker's own login
      (:func:`~meho_backplane.operations.grant_approval.asker_never_approves`)
      the note says that MEHO found no other platform admin.

    ``None`` for every other request, when a platform admin who may approve is found,
    and when MEHO cannot count the admins
    (:func:`~meho_backplane.auth.tenant_admins.only_admin_note`). The request
    is stored all the same, so an admin added later can still approve it.

    The note is extra help only. When reading it fails, the answer is
    ``None`` and the request still waits for approval as stored.
    """
    if not is_rights_change(request):
        return None
    facts = grant_facts(request)
    try:
        return await only_admin_note(
            request.tenant_id,
            request.principal_sub,
            login_realm=facts is not None and facts.login_realm,
            asker_never_approves=asker_never_approves(request),
        )
    except Exception:
        _log().warning("rights_change_note_failed", request_id=str(request.id), exc_info=True)
        return None


def _approval_lock_key(scope: str, key: str) -> int:
    """Map *key* under *scope* to a stable, non-negative 63-bit advisory-lock key.

    A blake2b digest under its own prefix, masked to 63 bits so it fits the
    ``bigint`` that ``pg_advisory_xact_lock`` takes. The same shape as the
    other advisory-lock keys in the code base.
    """
    label = f"meho:{scope}\0{key}"
    digest = hashlib.blake2b(label.encode(), digest_size=8).digest()
    return int.from_bytes(digest, "big") & 0x7FFF_FFFF_FFFF_FFFF


async def take_approval_lock(session: AsyncSession, scope: str, key: str) -> None:
    """Take the transaction-level advisory lock of an approval step.

    Two steps that use the same proof (one sign-in at an approve and at
    the removal of the person's own block, or one passkey touch) can run
    at the same moment, on two replicas. Each takes this lock first,
    so the second waits until the first commits or rolls back. PostgreSQL
    releases the lock with the transaction. On other databases (the
    single-writer SQLite test path) there is no lock.
    """
    conn = await session.connection()
    if conn.dialect.name == "postgresql":
        await session.execute(
            text("SELECT pg_advisory_xact_lock(:k)"), {"k": _approval_lock_key(scope, key)}
        )


def fresh_sign_in_missing(
    operator: Operator, request: ApprovalRequest, approval_auth: ApprovalAuth | None
) -> bool:
    """Whether *operator* needs a newer sign-in to approve *request*.

    An approve needs only a normal session. Two approves ask more: a
    person who approves their own change of rights (:func:`is_rights_change`
    and :func:`is_self_approval`), and an approve of a policy edit that
    turns approval off or lowers a risk level (:func:`_policy_edit_loosens`).
    They need a sign-in at most ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old,
    the limit of the dangerous settings
    (:mod:`meho_backplane.auth.fresh_sign_in`). *approval_auth* is the proof
    of the approve; its ``auth_time`` is the time of the sign-in. No proof
    counts as too old (fail closed). The robot login of test mode is not
    asked for its own change of rights (:func:`_is_test_mode_robot_proof`);
    for a policy edit that loosens, it is asked like every person.
    """
    loosens = _policy_edit_loosens(request)
    own_rights_change = is_rights_change(request) and is_self_approval(operator.sub, request)
    if not (own_rights_change or loosens):
        return False
    if not loosens and _is_test_mode_robot_proof(approval_auth, operator):
        return False
    if approval_auth is None:
        return True
    from meho_backplane.settings import get_settings

    age = _now().timestamp() - approval_auth.auth_time
    max_age = get_settings().per_action_sign_in_max_age_seconds
    return not -CLOCK_SKEW_SECONDS <= age <= max_age


#: The risk levels whose approve needs a passkey touch while
#: ``APPROVAL_PRESENCE_TOUCH`` is not ``off`` (#6215, #6216).
TOUCH_RISK_LEVELS: Final[frozenset[str]] = frozenset({"dangerous", "destructive"})


def touch_needed(request: ApprovalRequest) -> bool:
    """Whether the approve of *request* needs a passkey touch with the switch on ``required``.

    A ``dangerous`` or ``destructive`` request (:func:`approval_risk_level`;
    an unknown level counts as ``destructive``, #6216), and a change of
    rights at every risk level (:func:`is_rights_change`, #6220). The rule
    that a second admin approves a change of rights stays as it is.
    """
    return approval_risk_level(request) in TOUCH_RISK_LEVELS or is_rights_change(request)


def touch_missing(request: ApprovalRequest, approval_auth: ApprovalAuth | None) -> bool:
    """Whether the approve of *request* needs a passkey touch it does not have (#6216).

    Only with ``APPROVAL_PRESENCE_TOUCH=required``, and only for a request
    that needs it (:func:`touch_needed`). Then the proof must be a
    passkey touch: method ``passkey_touch``, with what Keycloak said about
    the touch, and a binding that names this request. No proof, the proof
    of a sign-in only, or a touch for another request is missing (fail
    closed). The robot login of test mode cannot touch, so it is refused
    too. ``off`` and ``observe`` never ask.
    """
    from meho_backplane.settings import get_settings

    if get_settings().approval_presence_touch != "required":
        return False
    if not touch_needed(request):
        return False
    return (
        approval_auth is None
        or approval_method(approval_auth) != "passkey_touch"
        or approval_auth.presence is None
        or approval_auth.binding is None
        or str(request.id) not in approval_auth.binding.request_ids
    )


#: The policy edits whose approved run reads the sign-in of the person who clicks.
_POLICY_EDIT_OPS: Final[frozenset[str]] = frozenset({"policy.op_edit", "policy.op_remove_override"})


def _policy_edit_loosens(request: ApprovalRequest) -> bool:
    """Whether *request* is a policy edit whose approved run needs a fresh sign-in.

    The card is the preview its park stored. Its ``needs_fresh_sign_in`` is
    the answer of the edit's own rule
    (:mod:`meho_backplane.operations.op_policy`), worked out when the edit
    was asked, so the approve and the run ask in the same cases. A card of a
    policy edit without that field needs the fresh sign-in (fail closed).
    Every other request is not a policy edit and is answered ``False`` here.
    """
    if request.op_id not in _POLICY_EDIT_OPS:
        return False
    answer = _approved_preview_body(request.proposed_effect).get("needs_fresh_sign_in")
    return answer is not False


def _is_test_mode_robot_proof(approval_auth: ApprovalAuth | None, operator: Operator) -> bool:
    """Whether *approval_auth* is a test mode robot proof that still holds.

    The console marks the proof of the robot login of test mode
    (``YOLO_MODE``). It counts only while test mode is on and *operator*
    is that login. Then no fresh sign-in is asked for the approve of the
    login's own change of rights. Any other proof keeps that check.
    """
    if approval_auth is None or not approval_auth.test_mode_robot:
        return False
    return is_test_mode_robot(operator)


def _raise_sign_in_too_old(request: ApprovalRequest, operator: Operator) -> None:
    """Log and raise :class:`ApprovalSignInTooOldError` for *request*."""
    from meho_backplane.settings import get_settings

    max_age = get_settings().per_action_sign_in_max_age_seconds
    _log().warning(
        "approval_sign_in_too_old",
        approval_request_id=str(request.id),
        operator_sub=operator.sub,
        max_age_seconds=max_age,
    )
    raise ApprovalSignInTooOldError(request.id, max_age_seconds=max_age)


#: The longest ``User-Agent`` value stored on a decision row.
_USER_AGENT_MAX_LENGTH: Final[int] = 256


def _approver_client_fields(operator: Operator, user_agent: str | None) -> dict[str, Any]:
    """Name the approver's login client on the decision row (AUDIT_CLIENT_IDENTITY).

    ``approver_azp`` and ``approver_channel`` come from the checked login.
    ``approver_user_agent`` is the ``User-Agent`` header of a REST approve,
    cleaned like every client text and cut to 256 characters. The tool sends
    it about itself and MEHO cannot check it, so it is marked
    ``"self_declared": true``. Empty when the switch is off.
    """
    if not client_identity_enabled():
        return {}
    fields: dict[str, Any] = {
        "approver_azp": operator.azp,
        "approver_channel": channel_of(operator),
    }
    cleaned = clean_client_text(user_agent, _USER_AGENT_MAX_LENGTH)
    if cleaned:
        fields["approver_user_agent"] = {"value": cleaned, "self_declared": True}
    return fields


# code-quality-allow: 101 lines but ~70 are the Args/Raises docstring documenting
# the four preconditions + the params/reason contract; the executable body is ~15
# lines. Splitting it would scatter one linear approve flow for a line-count win.
async def approve_request(
    session: AsyncSession,
    request_id: uuid.UUID,
    *,
    operator: Operator,
    params: dict[str, Any] | None = None,
    reason: str = "",
    approval_auth: ApprovalAuth | None = None,
    user_agent: str | None = None,
) -> ApprovalRequest:
    """Approve a pending request.

    Loads the :class:`ApprovalRequest` row, verifies:

    1. The row exists and belongs to ``operator.tenant_id`` (else 404).
    2. The operator may decide — ``operator``-or-higher, or a
       ``read_only`` principal carrying the ``approver`` capability
       (#3243); else 403.
    3. The row is still ``pending`` (else 409).
    4. Who may approve (:func:`check_may_decide`): the role rules of a
       change of rights, then the one approve rule
       (:func:`~meho_backplane.policy.approve_rule.may_approve`) with the
       approver's role, the request's level in force, the approver's
       relation to the request and the stricter entries of the stored
       policy files. A refusal of the approver's own request or their own
       agent's is 403, :class:`SelfApprovalForbiddenError`; any other is
       403, :class:`ApprovalGroupForbiddenError`. Both texts name the rule
       and the role that may approve. Checked before the hash check so the
       approver learns *why* they are refused rather than being told their
       params mismatch.
       When the operation carries a role floor
       (:mod:`meho_backplane.operations.role_floors`), the approver's role
       must meet it; else 403, :class:`ApprovalRoleFloorError`. The
       approver is read as recorded at the decision, so the person who
       approves must hold the role the operation needs.
    5. If *params* is supplied, it matches the stored ``params_hash``
       (:func:`params_hash_matches`; else 422, :class:`ParamsMismatchError`).
       The hash check is **skipped** when *params* is ``None`` — the
       operator-decision path (G11.2-T5 MCP/CLI surface) approves by
       request id alone and does not have the original params. The
       agent's REST path still supplies them so the swap defence applies
       on that branch.
    6. If the row is ``destructive``-tier, it carries a ``preview_hash``
       binding (else 422, :class:`PreviewBindingMissingError`). The
       preview-result-hash re-verification (#3197, decision requirement 2)
       — checked on every approve surface, independent of *params*.

    Then:

    * Flips the row to ``approved``, stamps ``reviewed_by`` + ``decided_at``.
    * Writes a synchronous "decision" audit row in the same transaction.
      Its payload carries ``reviewed_by``, ``self_approved``,
      ``approval_rule`` (the rule of the approve rule that allowed the
      approval), ``approver_role`` and ``approver_relation``. The
      ``approval.approved`` step event carries the first three.

    The **re-dispatch** (executing the approved op) happens *after* the
    caller commits this transaction. The ``POST /api/v1/approvals/{id}/
    approve`` REST route calls :func:`~meho_backplane.operations.dispatcher.dispatch`
    with ``_approved=True``: the approval is not asked for again, and the
    run checks again what can change while the call waits
    (:mod:`~meho_backplane.operations.approved_run_rights`). The MCP/CLI
    operator-decision path commits the decision without re-dispatching —
    the agent picks up execution separately. Separating the decision commit from the re-dispatch
    means the approval is durable even if the re-dispatch fails.

    Args:
        session: Open :class:`AsyncSession`; flushed, not committed.
        request_id: The pending row's id.
        operator: The authenticated reviewer.
        params: The **original** dispatch params (un-modified). Required
            on the REST path so the hash check applies; ``None`` on the
            MCP/CLI operator-decision path.
        reason: Optional human-readable approval reason (recorded in the
            audit payload). Mirrors :func:`reject_request`.
        approval_auth: The proof of the approve: a person's token of the
            approval client on REST, or the session's own sign-in in the
            web console. Recorded in the audit payload as
            ``approval_auth``. One sign-in approves any number of
            requests. Every production approve path passes it.
        user_agent: The ``User-Agent`` header of a REST approve. With
            ``AUDIT_CLIENT_IDENTITY`` on it is stored on the decision row,
            marked as what the tool says about itself. ``None`` elsewhere.

    Returns:
        The updated, flushed :class:`ApprovalRequest`.

    Raises:
        ApprovalNotFoundError: No row for *request_id* in this tenant.
        UnauthorizedApprovalError: Operator lacks approvals access
            (``read_only`` without the ``approver`` capability, #3243).
        ApprovalRequestAlreadyDecidedError: Row is not ``pending``.
        SelfApprovalForbiddenError: The approve rule refuses the
            approver's own request or their own agent's.
        ApprovalGroupForbiddenError: The approve rule refuses the approver
            for another person's or an agent's request.
        ApprovalRoleFloorError: The operation needs a role from the person
            who runs it, and the approver's role is below it.
        ParamsMismatchError: Hash of *params* != stored ``params_hash``
            (only raised when *params* is supplied).
        PreviewBindingMissingError: The row is ``destructive``-tier but
            carries no ``preview_hash`` binding (#3197).
        DelegatedReasonInvalidError: *reason* names an instructing human
            (``Instructed-by:``) but its trailer block is incomplete (#3692).
        DelegatedDecisionForbiddenError: *reason* is a valid delegated
            decision but test mode is off (#3693).
        ApprovalSignInTooOldError: The request is the approver's own
            change of rights, or a policy edit whose card says
            ``needs_fresh_sign_in``, and the sign-in is older than
            ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` (:func:`fresh_sign_in_missing`).
        ApprovalAskerBlockedError: The login that asked is blocked, by its
            id or its agent name, or the block list cannot be read. Nothing
            is stored, so no approval of a blocked asker's request exists.
        ApprovalTouchRequiredError: ``APPROVAL_PRESENCE_TOUCH=required``,
            the request is ``dangerous`` or ``destructive`` or a change of
            rights, and *approval_auth* is not a passkey touch that names it
            (:func:`touch_missing`).
    """
    request, rule = await _load_pending_for_approval(
        session, request_id, operator=operator, params=params
    )
    # The approve reads the block list fresh: another process may have blocked the asker.
    await _refuse_if_asker_blocked(request, fresh=True)
    # Validate before any state change so a bad or forbidden delegated
    # reason leaves the row pending (#3692, #3693).
    delegation = parse_delegation(reason)
    _check_delegated_allowed(delegation, request=request, operator=operator, decision="approved")
    robot = _is_test_mode_robot_proof(approval_auth, operator)
    if fresh_sign_in_missing(operator, request, approval_auth):
        _raise_sign_in_too_old(request, operator)
    if touch_missing(request, approval_auth):
        _log().warning(
            "approval_touch_required",
            approval_request_id=str(request.id),
            operator_sub=operator.sub,
            method=approval_method(approval_auth),
        )
        raise ApprovalTouchRequiredError(request.id)
    if approval_auth is not None:
        # The removal of a person's own block refuses a sign-in that already
        # approved a request, and takes this lock before it reads the audit
        # rows (auth/sign_in_use.py). So an own unblock at the same moment
        # waits until this approve commits, and then sees its row.
        await take_approval_lock(
            session, SIGN_IN_LOCK_SCOPE, approval_auth.sign_in_key(operator.sub)
        )

    now = _now()
    request.status = ApprovalRequestStatus.APPROVED.value
    request.reviewed_by = operator.sub
    # Reviewer display name hoisted from the deciding operator's JWT ``name``
    # claim (#3300), the peer of ``principal_name`` for ``reviewed_by``.
    # ``None`` when the token carried no name -- fail-open to the raw sub.
    request.reviewed_by_name = operator.name
    request.decided_at = now
    await session.flush()

    self_approved = is_self_approval(operator.sub, request)
    extra: dict[str, Any] = {
        "decision": "approved",
        "reviewed_by": operator.sub,
        "self_approved": self_approved,
        "approval_rule": rule.rule,
        "approver_role": rule.role,
        "approver_relation": rule.relation,
        # Read when the risk level of the call goes up before it runs again
        # (:mod:`~meho_backplane.operations.approved_run_rights`). It keeps its
        # meaning until the steps and the run after approval ask the approve
        # rule (#7981): the approver is an admin.
        "approver_may_approve_high_risk": _approver_is_admin(operator),
        # A platform admin may approve their own change of rights in MEHO's
        # own login realm (#7651); with ``self_approved`` this finds them.
        "approver_platform_admin": operator.platform_admin,
        **grant_audit_fields(request, operator),
        **_behind_audit_fields(operator.sub, request),
    }
    if reason:
        extra["reason"] = reason
    if approval_auth is not None:
        extra["approval_auth"] = approval_auth.audit_payload(operator.sub)
    if robot:
        extra["rule"] = TEST_MODE_ROBOT_RULE
    extra.update(_approver_client_fields(operator, user_agent))
    _record_delegation(extra, delegation, request=request, operator=operator, decision="approved")

    approve_audit_id = uuid.uuid4()
    await _write_audit_row(
        session,
        audit_id=approve_audit_id,
        event_class=AuditEventClass.APPROVAL_DECISION,
        operator=operator,
        request=request,
        path="approval.decision",
        status_code=_DECISION_STATUS_CODE_APPROVED,
        duration_ms=0.0,
        extra_payload=extra,
    )

    _log().info(
        "approval_request_approved",
        approval_request_id=str(request_id),
        op_id=request.op_id,
        reviewed_by=operator.sub,
        self_approved=self_approved,
        approval_rule=rule.rule,
        tenant_id=str(operator.tenant_id),
    )
    request._audit_id = approve_audit_id  # type: ignore[attr-defined]
    # Read by record_approval_step_event for the ``approval.approved`` event.
    request._approval_rule = rule  # type: ignore[attr-defined]
    request._test_mode_robot = robot  # type: ignore[attr-defined]
    return request


async def reject_request(
    session: AsyncSession,
    request_id: uuid.UUID,
    *,
    operator: Operator,
    reason: str = "",
    approval_auth: ApprovalAuth | None = None,
) -> ApprovalRequest:
    """Reject a pending request — the original dispatch is not executed.

    Loads the row as :func:`approve_request` does (:func:`_load_pending`:
    the role check, tenant isolation, the ``pending`` guard). Before the
    state changes it asks :func:`check_may_decide`, the function the
    approve asks: a person who may not approve the request may not reject
    it either, and the request stays ``pending``. The reject has no check
    of its own. The person who asked takes their own request back with
    :func:`withdraw_request`. Flips the row to ``rejected``, stamps
    ``reviewed_by`` + ``decided_at``, writes the decision audit row.

    Args:
        session: Open :class:`AsyncSession`; flushed, not committed.
        request_id: The pending row's id.
        operator: The authenticated reviewer.
        reason: Optional human-readable rejection reason (recorded in
            the audit payload).
        approval_auth: The proof of the robot login of test mode, from the
            web console (:func:`~meho_backplane.auth.approval_sign_in.test_mode_robot_auth`).
            While it holds, the decision row records it with the rule
            ``test_mode:robot_approval``. A reject needs no sign-in, so any
            other value records nothing.

    Returns:
        The updated, flushed :class:`ApprovalRequest`.

    Raises:
        ApprovalNotFoundError: No row for *request_id* in this tenant.
        UnauthorizedApprovalError: Operator lacks approvals access
            (``read_only`` without the ``approver`` capability, #3243).
        ApprovalRequestAlreadyDecidedError: Row is not ``pending``.
        SelfApprovalForbiddenError: The approve rule refuses the person
            for their own request or their own agent's.
        ApprovalGroupForbiddenError: The approve rule refuses the person
            for another person's or an agent's request.
        RightsChangeApprovalError: The request is a change of rights that
            the person may not approve.
        ApprovalRoleFloorError: The person is below the role the operation
            needs, or may not approve this change of a login's or group's
            rights.
        DelegatedReasonInvalidError: *reason* names an instructing human
            (``Instructed-by:``) but its trailer block is incomplete (#3692).
        DelegatedDecisionForbiddenError: *reason* is a valid delegated
            decision but test mode is off (#3693).
    """
    request = await _load_pending(session, request_id, operator)
    policy = await load_approve_policy(operator.tenant_id, session)
    with refusal_rule_on_audit_row():
        check_may_decide(operator, request, policy, decision="reject")
    delegation = parse_delegation(reason)
    _check_delegated_allowed(delegation, request=request, operator=operator, decision="rejected")

    now = _now()
    request.status = ApprovalRequestStatus.REJECTED.value
    request.reviewed_by = operator.sub
    # Reviewer display name hoisted from the deciding operator's JWT ``name``
    # claim (#3300); ``None`` fail-opens to the raw sub. See approve_request.
    request.reviewed_by_name = operator.name
    request.decided_at = now
    await end_run_input(session, request)
    await session.flush()

    extra: dict[str, Any] = {"decision": "rejected", "reviewed_by": operator.sub}
    if reason:
        extra["reason"] = reason
    robot = _is_test_mode_robot_proof(approval_auth, operator)
    if robot and approval_auth is not None:
        extra["approval_auth"] = approval_auth.audit_payload(operator.sub)
        extra["rule"] = TEST_MODE_ROBOT_RULE
    _record_delegation(extra, delegation, request=request, operator=operator, decision="rejected")

    reject_audit_id = uuid.uuid4()
    await _write_audit_row(
        session,
        audit_id=reject_audit_id,
        event_class=AuditEventClass.APPROVAL_DECISION,
        operator=operator,
        request=request,
        path="approval.decision",
        status_code=_DECISION_STATUS_CODE_REJECTED,
        duration_ms=0.0,
        extra_payload=extra,
    )

    _log().info(
        "approval_request_rejected",
        approval_request_id=str(request_id),
        op_id=request.op_id,
        reviewed_by=operator.sub,
        tenant_id=str(operator.tenant_id),
        reason=reason or None,
    )
    request._audit_id = reject_audit_id  # type: ignore[attr-defined]
    request._test_mode_robot = robot  # type: ignore[attr-defined]
    return request


async def withdraw_request(
    session: AsyncSession,
    request_id: uuid.UUID,
    *,
    operator: Operator,
    reason: str = "",
) -> ApprovalRequest:
    """The sender takes back its own pending request (#4987).

    A withdrawal is not a decision. Any kind of principal (person, agent,
    service) may withdraw, but only the one that sent the request
    (``operator.sub == request.principal_sub``). The row moves to
    ``withdrawn`` with ``withdrawn_at`` and ``withdraw_reason`` set;
    ``reviewed_by`` and ``decided_at`` stay NULL. One ``approval.withdraw``
    audit row of class ``approval_decision`` records it; the audit query
    shows its result as ``withdrawn``. The original call never runs: approve, reject
    and decide then see a closed row and refuse (409).

    Args:
        session: Open :class:`AsyncSession`; flushed, not committed.
        request_id: The pending row's id.
        operator: The authenticated sender.
        reason: Optional free-text reason, stored on the row and the
            audit row.

    Returns:
        The updated, flushed :class:`ApprovalRequest`.

    Raises:
        ApprovalNotFoundError: No row for *request_id* in this tenant.
        WithdrawForbiddenError: The caller did not send the request.
        ApprovalRequestAlreadyDecidedError: Row is not ``pending``.
    """
    # Same row lock as approve / reject: a racing decision or expiry
    # waits, then sees the closed row and refuses.
    request = await _load_for_tenant(session, request_id, operator.tenant_id, for_update=True)
    # Owner check first, so a non-sender learns nothing about the state.
    if operator.sub != request.principal_sub:
        raise WithdrawForbiddenError(request_id=request_id, principal_sub=operator.sub)
    if request.status != ApprovalRequestStatus.PENDING.value:
        raise ApprovalRequestAlreadyDecidedError(request_id, request.status)

    request.status = ApprovalRequestStatus.WITHDRAWN.value
    request.withdrawn_at = _now()
    request.withdraw_reason = reason or None
    await end_run_input(session, request)
    await session.flush()

    extra: dict[str, Any] = {"withdrawn_by": operator.sub}
    if reason:
        extra["reason"] = reason
    withdraw_audit_id = uuid.uuid4()
    await _write_audit_row(
        session,
        audit_id=withdraw_audit_id,
        # Not OPERATION_EXECUTION: the operation never ran. The row closes
        # the approval request, like a reject or an expiry row (#5717).
        event_class=AuditEventClass.APPROVAL_DECISION,
        operator=operator,
        request=request,
        path="approval.withdraw",
        status_code=_DECISION_STATUS_CODE_APPROVED,
        duration_ms=0.0,
        extra_payload=extra,
    )

    _log().info(
        "approval_request_withdrawn",
        approval_request_id=str(request_id),
        op_id=request.op_id,
        principal_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
    )
    request._audit_id = withdraw_audit_id  # type: ignore[attr-defined]
    return request


async def params_hold_secret_named_value(params: Any, resume_parent: dict[str, Any] | None) -> bool:
    """True when *params* or the parent's params hold a value under a secret name.

    :func:`holds_secret_named_value` for both, in a worker thread, as the
    answer path runs the text step: a large text param must not hold up
    other requests.
    """

    def _check() -> bool:
        return holds_secret_named_value(params) or (
            resume_parent is not None and holds_secret_named_value(resume_parent.get("params"))
        )

    return await asyncio.to_thread(_check)


def holds_secret_named_value(params: Any) -> bool:
    """True when *params* hold a value under a secret name, at any depth.

    The name rule is the one of
    :func:`~meho_backplane.broadcast.events.scrub_secret_named_values`. A
    string (also an empty one), an object or a list under such a name
    counts. A number counts only when the last word of the name names the
    secret (``password``, not ``password_max_age_days``). ``true``,
    ``false`` and ``null`` never count. A text param counts when the text
    step of the default view
    (:func:`~meho_backplane.redaction.secret_text.hide_secret_text_leaves`)
    changes it: the step that hides a secret-named field inside a JSON,
    YAML or XML text on the card and in an answer.
    """
    if not isinstance(params, Mapping):
        return False
    _, found = scrub_secret_named_values(params, hide_numbers=True, numbers_need_secret_word=True)
    return bool(found) or hide_secret_text_leaves(params) != params


def params_with_secret_fields_hidden(
    params: dict[str, Any] | None, *, op_id: str
) -> dict[str, Any] | None:
    """The stored params with each secret-named value replaced, or ``None``.

    ``None`` when *params* is ``None`` or holds no secret-named value
    (``password``, ``licenseKey``, ``client_secret``, ...; the name rule of
    :func:`~meho_backplane.broadcast.events.scrub_secret_named_values`), so
    a row without such a field is never rewritten. A number under such a
    name (a PIN, a password sent as a number) is hidden too. The param that
    *op_id* declared with
    :func:`~meho_backplane.op_classes.declare_hidden_stored_param` is
    replaced too, when its check flags the params (the manifest of a
    ``k8s.apply`` that holds a Secret). Each value of the map param that
    *op_id* named with
    :func:`~meho_backplane.op_classes.declare_hidden_stored_map_values` is
    replaced too; its key names stay (the ``extras_changes`` of
    ``targets.update``). Each secret part of an address is replaced too
    (:func:`~meho_backplane.redaction.address_secret.hide_address_secrets`).
    The other fields keep their value, as in the audit row's raw copy.
    """
    if params is None:
        return None
    hidden, found = scrub_secret_named_values(params, hide_numbers=True)
    hidden, address_found = hide_address_secrets(hidden)
    found = found or address_found
    name = hidden_stored_param(op_id, params)
    if name is not None:
        hidden = {**hidden, name: HIDDEN_PARAM_MARKER}
        found = True
    map_name = hidden_stored_map_values(op_id)
    values = hidden.get(map_name) if map_name is not None else None
    if map_name is not None and isinstance(values, dict) and values:
        hidden = {
            **hidden,
            map_name: {
                key: None if value is None else HIDDEN_PARAM_MARKER for key, value in values.items()
            },
        }
        found = found or any(value is not None for value in values.values())
    if not found:
        return None
    return cast(dict[str, Any], hidden)


def resume_parent_without_inputs(
    resume_parent: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """The parent of a step request that never runs, kept as its ``op_id`` only.

    A request that ends without a run never goes back into its multi-step
    operation, so the row needs no inputs of that operation (its params,
    saved state and finished steps). The approval pages and the runbook
    check read only ``op_id``. ``None`` when *resume_parent* holds nothing
    else, so such a row is not written.
    """
    if resume_parent is None or set(resume_parent) <= {"op_id"}:
        return None
    return {"op_id": resume_parent.get("op_id")}


async def end_run_input(session: AsyncSession, request: ApprovalRequest) -> None:
    """Drop what MEHO kept only to run *request*: the row is ending without a run.

    Deletes the encrypted custody row of a credential write
    (:func:`~meho_backplane.operations.approval_handoff.discard`) and
    replaces each secret-named value in the stored ``params`` (a password or
    a licence key inside a deployment spec) with a marker. The stored card
    of a request made by an older release gets each secret input replaced
    too (:func:`~meho_backplane.operations.approval_card_inputs.stored_card_cleaned`).
    The parent of a step of a multi-step operation keeps only its ``op_id``
    (:func:`resume_parent_without_inputs`). The caller holds
    the row lock, flushes and commits. Rejected, withdrawn and expired
    requests end here; a request that runs has its values hidden when the
    run claim is won (:func:`claim_resume`).
    """
    await discard_handoff(session, request.id, request.tenant_id)
    card = stored_card_cleaned(
        request.proposed_effect,
        op_id=request.op_id,
        params=request.params,
        resume_parent=request.resume_parent,
    )
    if card is not None:
        request.proposed_effect = card
    hidden = params_with_secret_fields_hidden(request.params, op_id=request.op_id)
    if hidden is not None:
        request.params = hidden
    parent = resume_parent_without_inputs(request.resume_parent)
    if parent is not None:
        request.resume_parent = parent


#: Writes the audit row of the try that won the one-run claim, in the
#: claim's transaction. The second argument is the outcome of the try:
#: ``run``, or the error code of a refusal that took the claim.
ClaimRowWriter = Callable[[AsyncSession, str], Awaitable[None]]


#: The row writer of the run by the one who asked, while
#: :func:`resume_dispatch_after_approval` runs its refusal checks. Set only
#: around those checks, so a refusal of another resume never writes it.
_REFUSAL_CLAIM_ROW: ContextVar[ClaimRowWriter | None] = ContextVar(
    "approval_refusal_claim_row", default=None
)


def _with_outcome(
    on_claim: ClaimRowWriter | None, outcome: str
) -> Callable[[AsyncSession], Awaitable[None]] | None:
    """*on_claim* with its outcome bound, for :func:`claim_resume`."""
    if on_claim is None:
        return None
    writer = on_claim

    async def write(session: AsyncSession) -> None:
        await writer(session, outcome)

    return write


async def _claim(
    request_id: uuid.UUID,
    on_claim: Callable[[AsyncSession], Awaitable[None]] | None,
    *,
    asker: ApprovalRequest | None = None,
) -> bool:
    """:func:`claim_resume`, with *on_claim* only when there is one.

    With *asker* the claim is won only while the login that asked for that
    request is not blocked (:func:`asker_not_blocked`), in the same statement.
    """
    if on_claim is None:
        return await claim_resume(request_id, asker=asker)
    return await claim_resume(request_id, on_claim=on_claim, asker=asker)


def asker_not_blocked(request: ApprovalRequest) -> ColumnElement[bool]:
    """True in SQL while no block holds the login that asked for *request*.

    The logins are the ``sub`` of the request and, for an agent, its agent
    name from the request's own record (:func:`asker_agent_name`), worked out
    here and bound as values: the record does not change after the request
    is stored. A block counts everywhere (scope ``*``) or in the request's
    tenant, as :func:`~meho_backplane.auth.principal_block.is_principal_blocked`
    reads it, but from the table, not from a copy.
    """
    from meho_backplane.db.models import PrincipalBlock

    logins = [request.principal_sub]
    agent_name = asker_agent_name(request)
    if agent_name is not None:
        logins.append(agent_name)
    return ~exists().where(
        PrincipalBlock.sub.in_(logins),
        PrincipalBlock.scope.in_([BLOCK_SCOPE_ALL, str(request.tenant_id)]),
    )


async def claim_resume(
    request_id: uuid.UUID,
    *,
    now: datetime | None = None,
    on_claim: Callable[[AsyncSession], Awaitable[None]] | None = None,
    asker: ApprovalRequest | None = None,
) -> bool:
    """Win the exactly-one-resumer claim for *request_id* (#2293, G0.30).

    A single conditional ``UPDATE approval_request SET resumed_at = :now
    WHERE id = :request_id AND resumed_at IS NULL AND status = 'approved'``
    -- the atomic claim every resumer of an approved op must win before it
    re-dispatches ``dispatch(..., _approved=True)``: the in-process agent
    waiter (:mod:`meho_backplane.agent.approval_wait`), the shared
    :func:`resume_dispatch_after_approval` operator path (REST ``/approve``
    + ``/decide``, UI approve), and any future resumer.
    Returns ``True`` when this caller set ``resumed_at`` (one row touched)
    and therefore owns the single execution; ``False`` when another
    resumer already claimed it, or the row is not ``approved`` (zero rows
    touched) and this caller must no-op cleanly.

    The ``status = 'approved'`` predicate (security F12 / #274) makes the
    claim require the approved state *in the same statement* as the
    single-resumer latch, so no execution can follow a losing/rejected/
    expired transition even under a race: a request that a competing
    reject or expiry won cannot be claimed for execution. Every resume
    surface already only reaches here after the decision committed
    ``approved``, so this tightens the invariant without changing the
    live control flow -- it fails closed if a resume is ever attempted
    against a non-approved row.

    Why a conditional ``UPDATE`` rather than a Python ``if`` + edit (the
    same reasoning as :func:`~meho_backplane.operations.agent_run.extend_lease`'s
    lease claim): a read-then-write would race a concurrent resumer -- the
    agent waiter that read the approved row vs. the operator surface
    that approved it -- with both reading
    ``resumed_at IS NULL`` and both dispatching the write. The predicate
    and the write commit together in one statement, so at most one resumer
    wins even across processes / pods: a concurrent claim blocks on the
    row lock, then re-evaluates the predicate after commit and loses. No
    advisory locks.

    Runs in its **own committed transaction** so the latch is durable the
    instant it is won -- the decision commit and the re-dispatch happen in
    separate sessions, and the claim must be visible to a racing resumer
    independently of either. The column is a one-way latch (never cleared),
    so a dispatch that fails after a won claim is not silently retried into
    a possible double write; the residual expiry follow-up (out of scope
    here) makes such a void approval visibly "expired".

    The winner already read the stored params into memory for its run. So
    the same transaction replaces each secret-named value in the row's
    ``params`` (a password or a licence key inside a deployment spec) with
    a marker: the row keeps them only until the run starts. A later re-run
    of a failed run needs the params sent again
    (:func:`~meho_backplane.operations.approval_rerun.rerun_failed_request`).
    The stored card of a request made by an older release gets each secret
    input replaced in the same step
    (:func:`~meho_backplane.operations.approval_card_inputs.stored_card_cleaned`).

    *on_claim* runs in the same transaction when the claim is won, before
    the commit. The run of the one who asked writes its audit row there, so
    a used approval always has the row of the try that used it.

    *asker* is the request when the claim is for a run: the same statement
    then asks that the login that asked is not blocked
    (:func:`asker_not_blocked`), so "not blocked" and "claimed" are one step.
    A claim lost that way leaves ``resumed_at`` empty
    (:func:`refusal_if_claim_lost_to_a_block`).
    """
    from meho_backplane.db.engine import get_sessionmaker

    stamp = now or _now()
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        # ``synchronize_session=False`` -- no ORM identity map to keep in
        # step, this is a bare claim probe. ``id`` is the primary key, so
        # the claim returns one row when won and none when lost.
        statement = (
            update(ApprovalRequest)
            .where(ApprovalRequest.id == request_id)
            .where(ApprovalRequest.resumed_at.is_(None))
            .where(ApprovalRequest.status == ApprovalRequestStatus.APPROVED.value)
        )
        if asker is not None:
            statement = statement.where(asker_not_blocked(asker))
        claimed = await session.execute(
            statement.values(resumed_at=stamp)
            .returning(
                ApprovalRequest.params, ApprovalRequest.op_id, ApprovalRequest.proposed_effect
            )
            .execution_options(synchronize_session=False)
        )
        row = claimed.first()
        won = row is not None
        cleaned: dict[str, Any] = {}
        if row is not None:
            hidden = params_with_secret_fields_hidden(row[0], op_id=row[1])
            if hidden is not None:
                cleaned["params"] = hidden
            card = stored_card_cleaned(row[2], op_id=row[1], params=row[0])
            if card is not None:
                cleaned["proposed_effect"] = card
        if cleaned:
            await session.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == request_id)
                .values(**cleaned)
                .execution_options(synchronize_session=False)
            )
        if won and on_claim is not None:
            await on_claim(session)
        await session.commit()
    return won


async def find_remote_write_approval(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    approval_request_id: uuid.UUID,
    asker_sub: str,
    connector_id: str,
    op_id: str,
    target_id: uuid.UUID | None,
    params: dict[str, Any],
    now: datetime | None = None,
) -> ApprovalRequest | None:
    """Find the committed approval that authorises a remote-write mint (read-only).

    The approval is the request named by *approval_request_id*. Only the
    login that asked (*asker_sub*) can use it, and it must match the
    connector. An approval past its time limit is refused.

    Mechanism 1 of the satellite write-path composed gate (#3189, design §3):
    the ``remote-write`` (caution) tier mints a capability **only** against a
    committed :class:`ApprovalRequest` for the *identical*
    ``(tenant, op, target, params)`` -- the human approval decision is the
    mint's authorization, as :func:`resume_dispatch_after_approval` runs an
    approved op without asking for the approval again
    (``dispatch(..., _approved=True)``). The ``params_hash`` predicate (any of
    :func:`params_hash_candidates` for *params*) is the swap defence
    (#1503 / #3197): a mint whose params differ from the approved ones matches
    no row and is refused.

    Read-only: it never mutates a row, so the mint can refuse fail-closed (no
    approval, or -- later -- the signing key is unavailable) **without**
    consuming an approval. The single-use consumption is a separate atomic
    step, :func:`consume_remote_write_approval`, run only once the mint is
    certain to proceed. Returns the matching un-consumed
    (``resumed_at IS NULL``) approval, or ``None``.
    """
    target_clause = (
        ApprovalRequest.target_id == target_id
        if target_id is not None
        else ApprovalRequest.target_id.is_(None)
    )
    stmt = select(ApprovalRequest).where(
        ApprovalRequest.id == approval_request_id,
        ApprovalRequest.tenant_id == tenant_id,
        ApprovalRequest.principal_sub == asker_sub,
        ApprovalRequest.connector_id == connector_id,
        ApprovalRequest.op_id == op_id,
        ApprovalRequest.params_hash.in_(params_hash_candidates(params)),
        ApprovalRequest.status == ApprovalRequestStatus.APPROVED.value,
        ApprovalRequest.resumed_at.is_(None),
        target_clause,
    )
    result = await session.execute(stmt)
    approval = result.scalars().first()
    if approval is None:
        return None
    if _deadline_has_passed(approval, now or _now(), _resolve_default_ttl()):
        return None
    return approval


async def consume_remote_write_approval(
    session: AsyncSession,
    request: ApprovalRequest,
    *,
    now: datetime | None = None,
) -> bool:
    """Atomically claim a remote-write approval as single-use, in the mint session.

    Wins the same one-way ``resumed_at`` conditional-``UPDATE`` latch the
    re-dispatch path uses (:func:`claim_resume`) and the command consume path
    mirrors (``consume_command``), but run **in the caller's mint session**
    (flushed, not committed on its own) so the approval is consumed **iff** the
    mint commits: a rolled-back mint frees the approval, and two concurrent
    mints cannot both bind the same approval (the loser touches zero rows and
    gets ``False``). A caution op destined for a runner is executed by the
    mint, so the mint is the sole consumer of ``resumed_at`` -- there is no
    competing direct re-dispatch for a runner-targeted op.

    Returns ``True`` when this caller set ``resumed_at`` (owns the single mint),
    ``False`` when a racing mint already claimed it or the request is not
    ``approved`` any more (it expired after the read).
    """
    stamp = now or _now()
    claimed = await session.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.id == request.id,
            ApprovalRequest.resumed_at.is_(None),
            ApprovalRequest.status == ApprovalRequestStatus.APPROVED.value,
            # The login that asked is not blocked, in the same statement.
            asker_not_blocked(request),
        )
        .values(resumed_at=stamp)
        .execution_options(synchronize_session=False)
    )
    await session.flush()
    if cast(CursorResult[Any], claimed).rowcount != 1:
        return False
    request.resumed_at = stamp
    _log().info(
        "remote_write_approval_bound",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        tenant_id=str(request.tenant_id),
    )
    return True


async def resume_dispatch_after_approval(
    *,
    operator: Operator,
    request: ApprovalRequest,
    params: dict[str, Any] | None = None,
    requester_fetch: bool = False,
    on_claim: ClaimRowWriter | None = None,
    console_value_page: bool = False,
) -> Any:
    """Re-hydrate the stored target and re-dispatch an approved op (#1503, G11.7-T1).

    The single execute-after-approve entry point shared by every operator
    approval surface: REST ``/approve`` and ``/decide``, and the web
    console. MCP has no approve tool. It re-runs the original dispatch under the
    committed approval decision (``dispatch(..., _approved=True)``), so a
    parked **direct** operator op is executed exactly once regardless of
    which surface granted it. The in-process agent-run resume path does
    not call this — it keeps the params in memory and re-dispatches from
    there (see :mod:`meho_backplane.agent.approval_wait`). Both paths re-enter
    a parked composite sub-op through the same
    :func:`composite_resume_binding` helper (#3421).

    *params* source:

    * REST ``/approve`` passes the caller-supplied params (already
      hash-verified against ``params_hash`` by :func:`approve_request`).
    * ``/decide`` holds only the request id, so it passes
      ``params=None`` and this helper falls back to the params
      stored on the row at park time (``request.params``, #1503). When
      the row holds no params MEHO can run with (``_stored_call``), there
      is nothing to re-dispatch: the run is refused like the release and
      target refusals (:func:`_refuse_resume`, error code
      ``approval_resume_params_unavailable``), so the request ends as a
      failed run with a reason, and the requester can re-run it with the
      params (#6064).

    Target re-hydration (G11.7-T1 #1401): the row persists only
    ``target_id``, not the full target. A write op whose handler reads
    ``target.host`` / ``target.name`` would mis-resolve (or crash) if
    re-dispatched with ``target=None``, so a concrete ``target_id`` is
    re-loaded by id (tenant-scoped, ``deleted_at IS NULL``). A target
    soft-deleted (or revoked) between request and approval resolves to
    ``None``; the re-dispatch then **fails closed** (structured ``denied``,
    never calls :func:`dispatch`) rather than executing the approved
    privileged write outside the original target scope. Tenant-wide ops
    (no original target) keep ``target_id IS NULL`` → ``None`` and
    dispatch normally.

    The re-dispatch does not ask for the approval again (``_approved=True``):
    without that, it would wait again (a human/service principal routes
    ``requires_approval`` to ``needs-approval`` per G11.7-T1; an agent
    gets ``needs-approval`` again), so the approved op would never execute.
    The rights of who asked are still checked as for a new call made now
    (:mod:`~meho_backplane.operations.approved_run_rights`).

    Exactly-one-resumer claim (#2293): every operator surface routes
    through here, and for a run-bound request the in-process agent waiter
    (:mod:`meho_backplane.agent.approval_wait`) also resumes off the
    approved row it reads. Both must win :func:`claim_resume`
    before dispatching, so the approved op executes exactly once: this
    path wins the claim right before :func:`dispatch` (after the
    fail-closed checks, so a refused resume never burns the claim) and, if
    a racing resumer already claimed it, returns a benign
    ``already_resumed`` result instead of re-dispatching the write. This
    is what lets ``/decide`` + MCP fall back to a server-side re-dispatch
    when the claim is free (covering waiter-gone -- timeout / restart /
    cancel) while the claim blocks the ``/approve`` / UI double-dispatch
    when the waiter is alive.

    Before the run, the target must still resolve and still have the
    connection settings it had when the request was made
    (:func:`refuse_resume_if_target_changed`), and a request with a preview
    hash must still build the same preview
    (:func:`refuse_resume_if_preview_changed`). Either change refuses the
    run, and the requester asks again.

    A secret reveal (``reveal_secret`` on the row), and a call whose answer
    has a field only the caller gets, do not run here on an approve
    (:func:`~meho_backplane.operations.approved_reveal.waits_for_requester`):
    the answer is :func:`result_waiting_for_requester`, and nothing is
    claimed. When the login that asked is blocked, by its id or its agent
    name, the approve is refused instead (:func:`refuse_resume_if_asker_blocked`):
    the claim is taken, so the request never runs. Only the fetch of the
    person who asked runs it
    (*requester_fetch*,
    :func:`~meho_backplane.operations.approved_reveal.fetch_approved_reveal`).
    *on_claim* runs in the transaction of a won claim (:func:`claim_resume`),
    with the outcome ``run``, or with the error code of a refusal that took
    the claim (:func:`_refuse_resume`).

    *console_value_page* goes to the dispatcher. Only the console's value
    page sets it (:mod:`~meho_backplane.operations.reveal_console_only`).
    """
    _require_operator_tenant(operator, request)
    # #5024: a stopping pod starts no new run. The claim stays free, so
    # nothing is used up and nothing was sent.
    if is_draining():
        return await _shutting_down_result_of(operator, request, on_claim, fresh=True)
    if waits_for_requester(request) and not requester_fetch:
        # A block of the asker that came after the approve refuses the
        # request here, so the approval never waits for a run by that asker.
        blocked_refusal = await refuse_resume_if_asker_blocked(operator, request, fresh=True)
        if blocked_refusal is not None:
            return blocked_refusal
        return result_waiting_for_requester(request)
    # The requester's reveal choice is on the request row, outside the
    # params and the hash (``create_pending_request``). It goes on the
    # params of the run only.
    effective_params, reveal_secret = _stored_call(request, params)
    # A refusal below takes the claim; the row of the one who asked is
    # written in its transaction (:func:`_refuse_resume`).
    row_token = _REFUSAL_CLAIM_ROW.set(on_claim)
    try:
        if effective_params is None and request.execution_handle is None:
            return await _refuse_resume_params_unavailable(operator, request)

        release_refusal = await refuse_resume_if_release_changed(operator, request)
        if release_refusal is not None:
            return release_refusal

        # Every run of an approved request, the fetch of the one who asked
        # too, reads the block list fresh right before it takes the claim.
        blocked_refusal = await refuse_resume_if_asker_blocked(operator, request, fresh=True)
        if blocked_refusal is not None:
            return blocked_refusal

        targets = await refuse_resume_if_target_changed(operator, request)
        if not isinstance(targets, RunTargets):
            return targets
    finally:
        _REFUSAL_CLAIM_ROW.reset(row_token)

    # Exactly-one-resumer claim (#2293): win the atomic conditional UPDATE
    # right before executing. A refusal above (no params to run with,
    # release or target) takes the claim itself and stores the refusal as
    # the run result: such a request never runs later. A lost claim means another
    # resumer already executed the approved op (the in-process agent waiter
    # that read the same approved row, or a racing operator
    # surface), so no-op with a benign already_resumed result rather than
    # double-dispatching the approved write.
    #
    # #5024, checked again: the stop may have come during the lookups
    # above. The claim is the last step before the run, so this is the
    # last point at which nothing is used up yet.
    if is_draining():
        return await _shutting_down_result_of(operator, request, on_claim, fresh=True)
    if not await _claim(request.id, _with_outcome(on_claim, "run"), asker=request):
        # A block that came after the checks above: the claim refused it. The
        # refusal takes the claim; the row of the one who asked is written in
        # its transaction, as for the refusals above.
        row_token = _REFUSAL_CLAIM_ROW.set(on_claim)
        try:
            blocked_refusal = await refusal_if_claim_lost_to_a_block(operator, request)
        finally:
            _REFUSAL_CLAIM_ROW.reset(row_token)
        if blocked_refusal is not None:
            return blocked_refusal
        _log().info(
            "approval_resume_already_claimed",
            approval_request_id=str(request.id),
            op_id=request.op_id,
            connector_id=request.connector_id,
            operator_sub=operator.sub,
        )
        return result_already_resumed(request.op_id, request.id, 0.0)

    # Only the durable claim winner may touch the one-time ciphertext.  A
    # losing concurrent resume returns above without consuming its payload.
    resume_parent_override: dict[str, Any] | None = None
    handoff: dict[str, Any] | None = None
    if request.execution_handle is not None:
        stored = await consume_run_input(operator, request)
        if isinstance(stored, OperationResult):
            return stored
        # Never assign decrypted composite inputs to the ORM row: an
        # attached request could autoflush them back into approval_request.
        handoff = stored
        effective_params = cast(dict[str, Any], handoff["params"])
        resume_parent_override = cast(dict[str, Any] | None, handoff.get("resume_parent"))

    # The preview as it was built, when the stored card shows another one.
    card = approved_card(request.proposed_effect, handoff)

    parent_refusal = await refuse_resume_if_parent_changed(
        operator,
        request,
        resume_parent_override if resume_parent_override is not None else request.resume_parent,
        from_store=resume_parent_override is not None,
    )
    if parent_refusal is not None:
        return parent_refusal

    preview_refusal = await refuse_resume_if_preview_changed(
        operator, request, targets.own, cast(dict[str, Any], effective_params), card=card
    )
    if preview_refusal is not None:
        return preview_refusal

    return await _dispatch_resume_with_bound_context(
        operator=operator,
        request=request,
        resolved_target=targets.run,
        effective_params=cast(dict[str, Any], effective_params),
        saved_step=(cast(dict[str, Any], effective_params), targets.own),
        resume_parent_override=resume_parent_override,
        reveal_secret=reveal_secret,
        console_value_page=console_value_page,
        card=card,
    )


def _log_parent_mismatch(
    request: ApprovalRequest, resume_parent: dict[str, Any] | None, *, from_store: bool
) -> None:
    """Log, without values, that a step's parent is not the one stored with it."""
    _log().warning(
        "approval_parent_does_not_match",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        parent_op_id=resume_parent.get("op_id") if resume_parent is not None else None,
        has_parent=resume_parent is not None,
        has_parent_check_value=bool(request.resume_parent_params_hash),
        parent_from_store=from_store,
    )


async def refuse_resume_if_parent_changed(
    operator: Operator,
    request: ApprovalRequest,
    resume_parent: dict[str, Any] | None,
    *,
    from_store: bool,
) -> OperationResult | None:
    """Refuse the run of a step whose parent is not the one stored with its request.

    Shared by both resume paths: the operator surfaces
    (:func:`resume_dispatch_after_approval`) and the in-process agent waiter
    (:mod:`meho_backplane.agent.approval_wait`). Called after the
    one-resumer claim, when the parent the run re-enters is known.
    *resume_parent* is the parent the run re-enters: the one on the row, or
    the one read from the one-time store (*from_store*). ``None`` for a
    request that is not a step (no *resume_parent* and no stored
    ``resume_parent_params_hash``) and for a step whose whole parent
    matches the check value stored with the request
    (:func:`~meho_backplane.operations.approval_parent_check.parent_can_run`).
    Else the step does not run: the answer
    is the one for stored params that cannot run
    (``approval_resume_params_unavailable``), one audit row records the
    refusal, and the refusal is stored as the run result.
    """
    if resume_parent is None and not request.resume_parent_params_hash:
        return None
    if parent_can_run(
        request.resume_parent_params_hash,
        resume_parent,
        row=request.resume_parent,
        from_store=from_store,
    ):
        return None
    _log_parent_mismatch(request, resume_parent, from_store=from_store)
    return await _store_params_unavailable(operator, request)


async def _store_params_unavailable(
    operator: Operator, request: ApprovalRequest
) -> OperationResult:
    """End a claimed run that has no input MEHO can run with as a failed run.

    One audit row records the refusal (it holds no input), and the refusal
    is stored as the run result.
    """
    refusal = result_resume_params_unavailable(request.op_id, approval_request_id=request.id)
    error_code = str((refusal.extras or {}).get("error_code"))
    audit_id = await _audit_resume_refusal(
        operator, request, extra_payload={"result_status": error_code}
    )
    if audit_id is not None:
        refusal = refusal.model_copy(update={"audit_id": audit_id})
    await persist_resume_result(
        request.id,
        refusal,
        parked_op_id=request.op_id,
        parked_op_class=request_op_class(request.op_id, request.proposed_effect),
    )
    return refusal


async def failed_start_without_input(
    operator: Operator, request: ApprovalRequest, error: ApprovalHandoffError
) -> OperationResult:
    """End a claimed run whose stored input MEHO cannot read as a failed run.

    The stored input is missing, the key does not open it, or it is not the
    input of this request. Nothing runs. The refusal and its audit row hold
    no input (:func:`_store_params_unavailable`), and the unreadable input is
    deleted. The request is a failed run, not a run that never ends, so the
    one who asked can run it again with the input, or ask again.
    """
    _log().warning(
        "approval_run_input_unreadable",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        error_class=type(error).__name__,
    )
    refusal = await _store_params_unavailable(operator, request)
    try:
        await _discard_refused_handoff(request)
    except Exception:
        _log().exception("approval_run_input_discard_failed", approval_request_id=str(request.id))
    return refusal


async def consume_run_input(
    operator: Operator, request: ApprovalRequest
) -> dict[str, Any] | OperationResult:
    """Read and delete the stored input of a claimed run: its params, its parent and its preview.

    A failed run (:func:`failed_start_without_input`) when MEHO cannot read
    it, when its params do not match the approved request, or when either
    ``params`` or ``resume_parent`` has an unexpected shape.
    """
    from meho_backplane.db.engine import get_sessionmaker

    try:
        async with get_sessionmaker()() as session:
            handoff = await consume_handoff(
                session, cast(uuid.UUID, request.execution_handle), request.id, request.tenant_id
            )
            await session.commit()
        params = handoff.get("params")
        if not isinstance(params, dict) or not params_hash_matches(params, request.params_hash):
            raise ApprovalHandoffError(
                "approval execution payload does not match the approved request"
            )
        resume_parent = handoff.get("resume_parent")
        if resume_parent is not None and not isinstance(resume_parent, dict):
            raise ApprovalHandoffError("approval execution payload has a malformed parent")
    except ApprovalHandoffError as error:
        return await failed_start_without_input(operator, request, error)
    return handoff


def _stored_call(
    request: ApprovalRequest, params: dict[str, Any] | None
) -> tuple[dict[str, Any] | None, bool]:
    """Return the params an approved run uses, and the requester's reveal choice.

    *params* (the caller's own copy of the call) win over the stored
    ``request.params``. A ``reveal_secret`` flag sent with them comes off
    before the hash and preview checks and does not count: the choice is the
    one of the original call, stored on the request row
    (``request.reveal_secret``). So the choice also survives for a
    credential write, whose params are not on the row and come from the
    caller on a re-run. The params are ``None`` when the row stores none and
    none were sent, or when the stored params can no longer run the call
    (:func:`_stored_params_can_run`).
    """
    if params is not None:
        params, _ = split_reveal_secret(params)
    effective: dict[str, Any] | None = params
    if effective is None and _stored_params_can_run(request):
        effective = cast(dict[str, Any] | None, request.params)
    return effective, bool(request.reveal_secret)


def _stored_params_can_run(request: ApprovalRequest) -> bool:
    """True when the params stored on *request* are still the ones the requester sent.

    The stored params run only when they match the request's ``params_hash``.
    MEHO checks this every time, whatever the params hold. So:

    * Params MEHO changed after the request (a marker such as
      ``[REDACTED:param_name]`` written by :func:`claim_resume` or
      :func:`end_run_input`) do not match. They cannot run the call.
    * Params the requester sent with such a text as a value match, because
      the hash covers it. They run as sent.
    * A row with no ``params_hash`` cannot run its stored params.

    A mismatch is logged. The log says if the params hold a marker; the
    marker never decides the answer.
    """
    stored = cast(dict[str, Any] | None, request.params)
    if stored is None:
        return False
    if request.params_hash and params_hash_matches(stored, request.params_hash):
        return True
    _log().info(
        "approval_stored_params_do_not_match",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        has_params_hash=bool(request.params_hash),
        holds_marker=holds_hidden_param_values(stored),
    )
    return False


async def refuse_resume_if_release_changed(
    operator: Operator,
    request: ApprovalRequest,
) -> OperationResult | None:
    """Refuse an approved run when MEHO was updated while it waited (#5030).

    A person approves one exact release of MEHO. Returns ``None`` when
    *request* was made under the running release (or the build has no
    release identity), so the caller runs it as before. Otherwise the
    operation never runs and the vendor gets no call:

    * The one-resumer claim (:func:`claim_resume`) is taken first, so the
      request can never run later, on this release or another. A lost
      claim means another resumer already took the request; the usual
      ``already_resumed`` result is returned.
    * The stored run input (the credential-write custody row) is deleted,
      the same as on every other way a request ends.
    * One audit row records the refusal (``result_status``
      ``release_changed_while_waiting``, both releases). A failed audit
      write is logged; the run is refused either way.
    * The refusal is stored as the request's run result, so every read
      surface shows the run as failed with that error code.

    Shared by both resume paths: the operator surfaces
    (:func:`resume_dispatch_after_approval`) and the in-process agent
    waiter (:mod:`meho_backplane.agent.approval_wait`).
    """
    if not approval_release_changed(request):
        return None
    running = cast(str, running_release_id())
    _log().warning(
        "approval_resume_release_changed",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        request_release=request.release_id,
        running_release=running,
        operator_sub=operator.sub,
    )
    refusal = result_release_changed_while_waiting(
        request.op_id,
        approval_request_id=request.id,
        request_release=request.release_id,
        running_release=running,
    )
    return await _refuse_resume(
        operator,
        request,
        refusal,
        audit_payload={"request_release": request.release_id, "running_release": running},
    )


async def _refuse_if_asker_blocked(request: ApprovalRequest, *, fresh: bool = False) -> None:
    """Raise :class:`ApprovalAskerBlockedError` when the login that asked is blocked.

    The same logins as the run checks (:func:`refuse_resume_if_asker_blocked`):
    the ``sub`` of the request, and for an agent its agent name. With *fresh*
    the block list is read from the database, not from this process's copy.
    """
    try:
        blocked = await is_principal_blocked(
            request.principal_sub,
            request.tenant_id,
            agent_name=asker_agent_name(request),
            max_age=0.0 if fresh else BLOCK_CACHE_SECONDS,
        )
    except PrincipalBlockUnavailableError:
        raise ApprovalAskerBlockedError(request.id, unavailable=True) from None
    if blocked:
        raise ApprovalAskerBlockedError(request.id, unavailable=False)


def asker_agent_name(request: ApprovalRequest) -> str | None:
    """The agent name (``agent:<name>``) of the one who asked for *request*, or ``None``.

    Read from the request's own record of who asked
    (:func:`~meho_backplane.operations.secondary_target_policy.request_asker`),
    so a block of the agent's name stops the approved run and its steps.
    A person's request that a hosted agent asked for in a run the person
    started gives that agent's name (``principal_act``), so a block of the
    agent stops it too. ``None`` for a person on their own, and for an agent
    request with no readable record: such a request does not run after an
    approval (``requester_record_missing``). A card that is not an object
    holds no record either: the run of such a request ends with an error,
    and nothing runs.
    """
    from meho_backplane.auth.principal_block_agents import agent_name_of_token, is_agent_name
    from meho_backplane.operations.secondary_target_policy import request_asker

    act = request.principal_act if is_agent_name(request.principal_act) else None
    if not isinstance(request.proposed_effect, dict):
        return act
    asker = request_asker(request)
    own = None if asker is None else agent_name_of_token(asker)
    return own or act


async def _shutting_down_result_of(
    operator: Operator,
    request: ApprovalRequest,
    on_claim: Callable[[AsyncSession, str], Awaitable[None]] | None,
    *,
    fresh: bool = False,
) -> OperationResult:
    """The answer of a resume at the stop signal: a block that came after the approve ends it.

    Otherwise ``meho_shutting_down``, with the claim free. *fresh* reads the
    block list from the database (:func:`refuse_resume_if_asker_blocked`).
    """
    row_token = _REFUSAL_CLAIM_ROW.set(on_claim)
    try:
        blocked_refusal = await refuse_resume_if_asker_blocked(operator, request, fresh=fresh)
    finally:
        _REFUSAL_CLAIM_ROW.reset(row_token)
    if blocked_refusal is not None:
        return blocked_refusal
    return shutting_down_result(request.op_id)


async def claim_is_free(request_id: uuid.UUID) -> bool:
    """True when *request_id* is approved and its claim is free, read from the database.

    After a lost run claim that asked for the asker (:func:`claim_resume` with
    *asker*), a free claim means that a block of the asker refused it.
    """
    from meho_backplane.db.engine import get_sessionmaker

    async with get_sessionmaker()() as session:
        state = (
            await session.execute(
                select(ApprovalRequest.status, ApprovalRequest.resumed_at).where(
                    ApprovalRequest.id == request_id
                )
            )
        ).first()
    return (
        state is not None
        and state.status == ApprovalRequestStatus.APPROVED.value
        and state.resumed_at is None
    )


async def refusal_if_claim_lost_to_a_block(
    operator: Operator, request: ApprovalRequest
) -> OperationResult | None:
    """The refusal of a run whose claim a block of the asker refused; ``None`` otherwise.

    A run claim that asks for the asker (:func:`claim_resume` with *asker*)
    and is lost while the request is still approved with a free claim was
    lost to a block: nothing else stops it. The refusal is then recorded as
    a run whose asker is blocked, and the block is not asked again: the
    claim is taken, the stored run input is deleted, one audit row is
    written, and ``principal_blocked`` is the stored run result. A claim
    another run won, or a request that is not approved any more, gives
    ``None``.
    """
    from meho_backplane.operations._principal_block_gate import blocked_refusal

    if not await claim_is_free(request.id):
        return None
    refusal = blocked_refusal(
        request.op_id,
        earlier_sent=(request.resume_parent or {}).get("request_sent") is True,
    )
    return await _refuse_resume(
        operator, request, refusal, audit_payload={"asker_sub": request.principal_sub}
    )


async def stop_signal_result(operator: Operator, request: ApprovalRequest) -> OperationResult:
    """The answer of a run of an approved request at the stop signal of the pod.

    A block of the asker, read from the database, ends the request
    (:func:`_shutting_down_result_of`); otherwise ``meho_shutting_down``
    with the claim free. The agent's own wait uses it at both of its stop
    exits, as the run after an approve does.
    """
    return await _shutting_down_result_of(operator, request, None, fresh=True)


async def refuse_resume_if_asker_blocked(
    operator: Operator,
    request: ApprovalRequest,
    *,
    fresh: bool = False,
) -> OperationResult | None:
    """Refuse an approved run when the login that asked is blocked.

    Returns ``None`` when the asker (``request.principal_sub``, and for an
    agent its name from the request's record, :func:`asker_agent_name`) is
    not blocked, so the caller runs the request. Otherwise the operation never
    runs and the vendor gets no call. The refusal is recorded like the
    release refusal (:func:`refuse_resume_if_release_changed`): the claim
    is taken, so the request never runs later, the stored run input is
    deleted, one audit row records it, and the refusal is the stored run
    result. A block-list read that fails refuses the run the same way.

    Shared by both resume paths: the operator surfaces
    (:func:`resume_dispatch_after_approval`) and the in-process agent
    waiter (:mod:`meho_backplane.agent.approval_wait`). *fresh* reads the
    block list from the database, not from this process's copy: the step
    right after an approve passes it.
    """
    refusal = await refuse_if_principal_blocked(
        request.op_id,
        request.principal_sub,
        request.tenant_id,
        # The multi-step operation sent a step before it waited.
        earlier_sent=(request.resume_parent or {}).get("request_sent") is True,
        agent_name=asker_agent_name(request),
        fresh=fresh,
    )
    if refusal is None:
        return None
    return await _refuse_resume(
        operator,
        request,
        refusal,
        audit_payload={"asker_sub": request.principal_sub},
    )


async def end_approved_requests_of_blocked_login(
    operator: Operator, sub: str, tenant_id: uuid.UUID | None
) -> None:
    """End every approved request of the blocked login *sub* that has not run.

    *sub* is a login id, or an agent name (``agent:<name>``) that matches
    the request's own record of who asked (:func:`asker_agent_name`).
    *tenant_id* is the tenant of the block; ``None`` for a block in every
    tenant. Called by the block (:func:`~meho_backplane.auth.principal_block.block_principal`)
    after the block is written.

    A request is approved and has not run while its claim is free
    (``resumed_at`` is ``NULL``); that also holds for a request that waits
    for the one who asked. One transaction reads these requests with a row
    lock and takes all their claims (:func:`_approved_not_run`), so a run
    that wants one of them waits for that transaction and then finds the
    claim taken, also after an unblock. Then each one is ended because of
    this block, with the refusal of a run whose asker is blocked, and the
    block is not asked again: the stored run input is deleted, one audit
    row is written in the tenant of the request with the admin as the one
    who acted, and ``principal_blocked`` is the stored run result. So the
    request never runs, also after the block is lifted. A request whose
    claim is taken runs or ran, and is left alone; a pending request is
    not touched.

    The block holds when a request cannot be ended or the requests cannot
    be read: MEHO logs the error type and its fixed code
    (``principal_block_request_not_ended`` with the request id, or
    ``principal_block_requests_not_ended``), and ends the next request.
    """
    from meho_backplane.auth.principal_block import _error_code
    from meho_backplane.auth.principal_block_agents import is_agent_name

    by_name = is_agent_name(sub)
    try:
        rows = await _approved_not_run(sub, tenant_id, by_name=by_name)
    except Exception as exc:
        _log().error(
            "principal_block_requests_not_ended",
            blocked_sub=sub,
            error_type=type(exc).__name__,
            error_code=_error_code(exc),
        )
        return
    for request in rows:
        try:
            await _end_for_block(operator, request)
        except Exception as exc:
            for one in exc.exceptions if isinstance(exc, ExceptionGroup) else (exc,):
                _log().error(
                    "principal_block_request_not_ended",
                    approval_request_id=str(request.id),
                    blocked_sub=sub,
                    error_type=type(one).__name__,
                    error_code=_error_code(one),
                )


async def _approved_not_run(
    sub: str, tenant_id: uuid.UUID | None, *, by_name: bool
) -> list[ApprovalRequest]:
    """Take the claims of the blocked login's approved requests that have not run; return them.

    The requests are approved with a free claim, in *tenant_id* (every
    tenant for ``None``): for a login id the requests of *sub*, for an agent
    name those whose record of who asked names it (:func:`asker_agent_name`).
    One transaction reads them with a row lock and takes all their claims
    before it commits. A run's claim of one of them waits for the lock and
    then finds the claim taken. Only the requests whose claim this step
    took are returned.
    """
    from meho_backplane.db.engine import get_sessionmaker

    query = select(ApprovalRequest).where(
        ApprovalRequest.status == ApprovalRequestStatus.APPROVED.value,
        ApprovalRequest.resumed_at.is_(None),
    )
    if tenant_id is not None:
        query = query.where(ApprovalRequest.tenant_id == tenant_id)
    if not by_name:
        query = query.where(ApprovalRequest.principal_sub == sub)
    async with get_sessionmaker()() as session:
        rows = [
            row
            # In the order of the id, so two end steps take the row locks in one order.
            for row in (
                await session.scalars(query.order_by(ApprovalRequest.id).with_for_update())
            ).all()
            if not by_name or asker_agent_name(row) == sub
        ]
        if not rows:
            return []
        claimed = set(
            (
                await session.scalars(
                    update(ApprovalRequest)
                    .where(
                        ApprovalRequest.id.in_([row.id for row in rows]),
                        ApprovalRequest.resumed_at.is_(None),
                        ApprovalRequest.status == ApprovalRequestStatus.APPROVED.value,
                    )
                    .values(resumed_at=_now())
                    .returning(ApprovalRequest.id)
                    .execution_options(synchronize_session=False)
                )
            ).all()
        )
        for row in rows:
            # The claim hides the secret-named values of the stored params, as every claim does.
            hidden = params_with_secret_fields_hidden(row.params, op_id=row.op_id)
            if row.id in claimed and hidden is not None:
                await session.execute(
                    update(ApprovalRequest)
                    .where(ApprovalRequest.id == row.id)
                    .values(params=hidden)
                    .execution_options(synchronize_session=False)
                )
        # The rows keep what was read; the commit does not expire them.
        session.expunge_all()
        await session.commit()
    return [row for row in rows if row.id in claimed]


async def _end_for_block(operator: Operator, request: ApprovalRequest) -> None:
    """End *request*, whose claim the block took, because its asker was just blocked.

    A write that fails raises.
    """
    from meho_backplane.operations._principal_block_gate import blocked_refusal

    refusal = blocked_refusal(
        request.op_id,
        earlier_sent=(request.resume_parent or {}).get("request_sent") is True,
    )
    await _record_refusal(
        # The row goes into the request's tenant; the admin who blocked is the one who acted.
        operator.model_copy(update={"tenant_id": request.tenant_id}),
        request,
        refusal,
        audit_payload={"asker_sub": request.principal_sub},
        raise_errors=True,
    )


async def refuse_resume_if_target_changed(
    operator: Operator,
    request: ApprovalRequest,
) -> RunTargets | OperationResult:
    """Load the targets of an approved run, or refuse the run.

    Returns the :class:`RunTargets` when every recorded target still
    resolves and still has its recorded hash (:func:`rehydrate_run_target`):
    the request's own target for its checks, and the target the run
    dispatches against. Else the
    operation never runs and the vendor gets no call: the refusal of
    :func:`rehydrate_run_target` (``target_changed_since_approval`` or
    ``target_gone_since_approval``) is recorded the same way as the release
    refusal (:func:`_refuse_resume`): the one-resumer claim is taken, the
    stored run input is deleted, one audit row records the refusal, and the
    refusal is stored as the request's run result. A lost claim returns the
    usual ``already_resumed`` result.

    Shared by both resume paths: the operator surfaces
    (:func:`resume_dispatch_after_approval`) and the in-process agent
    waiter (:mod:`meho_backplane.agent.approval_wait`). The re-run after a
    failed run (:mod:`meho_backplane.operations.approval_rerun`) calls
    :func:`rehydrate_run_target` directly and records its own refusal.
    """
    targets, denied = await rehydrate_run_target(operator, request)
    if denied is None and targets is not None:
        return targets
    # A record with no id writes no ``target_id`` field, not the text "None".
    audit_payload = {} if request.target_id is None else {"target_id": str(request.target_id)}
    reason_code = (denied.extras or {}).get("reason_code")
    if reason_code is not None:
        audit_payload["reason_code"] = str(reason_code)
    return await _refuse_resume(operator, request, denied, audit_payload=audit_payload)


async def refuse_resume_if_step_has_no_parent(
    operator: Operator, request: ApprovalRequest
) -> OperationResult | None:
    """Refuse a step's request that records no parent, when the agent's wait would run it.

    A step of a multi-step operation (``composite_step``) runs only by
    running its parent again. With no recorded parent, the request is not
    the agent's own call, so the run is refused with ``not_the_approved_call``
    and recorded like the other refusals (:func:`_refuse_resume`).
    """
    from meho_backplane.operations.approved_run_rights import NOT_THE_APPROVED_CALL

    if not request.composite_step or request.resume_parent or request.resume_parent_params_hash:
        return None
    why = "a step of a multi-step operation with no recorded parent is not the agent's own call"
    refusal = result_denied(request.op_id, why, 0.0, reason_code=NOT_THE_APPROVED_CALL)
    return await _refuse_resume(
        operator, request, refusal, audit_payload={"reason_code": NOT_THE_APPROVED_CALL}
    )


async def refuse_resume_if_call_host_differs(
    operator: Operator, request: ApprovalRequest, target: Any, target_arg: Any
) -> OperationResult | None:
    """Refuse the agent's wait when its call names another host than the approved one.

    *target* is the target the run dispatches against, with the host the
    request recorded (:func:`rehydrate_run_target`). A per-call ``fqdn`` in
    the agent's call (*target_arg*) that is not that host is refused with
    ``not_the_approved_call`` and recorded like the other refusals
    (:func:`_refuse_resume`). A call that names no host is not refused.
    """
    from meho_backplane.operations.approved_run_rights import NOT_THE_APPROVED_CALL

    host = target_arg.get("fqdn") if isinstance(target_arg, dict) else None
    if not isinstance(host, str) or not host or host == getattr(target, "fqdn", None):
        return None
    why = "the call names another host than the one the person approved"
    refusal = result_denied(request.op_id, why, 0.0, reason_code=NOT_THE_APPROVED_CALL)
    return await _refuse_resume(
        operator, request, refusal, audit_payload={"reason_code": NOT_THE_APPROVED_CALL}
    )


async def _refuse_resume(
    operator: Operator,
    request: ApprovalRequest,
    refusal: OperationResult,
    *,
    audit_payload: dict[str, Any],
    raise_errors: bool = False,
) -> OperationResult:
    """Record that an approved run was refused before it ran, and return the refusal.

    With *raise_errors* a failed write of the audit row or of the stored
    result raises, with no log line of its own; the result is written also
    when the audit row fails. Without it, each failure is logged and the
    refusal is returned either way.

    The same four steps for every refusal that happens before the
    one-resumer claim:

    * The claim (:func:`claim_resume`) is taken, so the request can never
      run later. A lost claim means another resumer already took the
      request; the usual ``already_resumed`` result is returned and nothing
      is recorded here. The claim itself hides the secret-named values of
      the stored params. The row writer of a run by the one who asked
      (:data:`_REFUSAL_CLAIM_ROW`) runs in the claim's transaction with the
      refusal's error code, so their try has its row also when the task
      ends right after the claim.
    * The stored run input (the credential-write custody row) is deleted,
      the same as on every other way a request ends.
    * One audit row records the refusal (``path`` ``approval.resume``,
      ``result_status`` = the refusal's error code, plus *audit_payload*).
      A failed audit write is logged; the run is refused either way.
    * The refusal is stored as the request's run result, so every read
      surface shows the run as refused with that error code.
    """
    error_code = str((refusal.extras or {}).get("error_code"))
    if not await _claim(request.id, _with_outcome(_REFUSAL_CLAIM_ROW.get(), error_code)):
        return result_already_resumed(request.op_id, request.id, 0.0)
    return await _record_refusal(
        operator, request, refusal, audit_payload=audit_payload, raise_errors=raise_errors
    )


async def _record_refusal(
    operator: Operator,
    request: ApprovalRequest,
    refusal: OperationResult,
    *,
    audit_payload: dict[str, Any],
    raise_errors: bool = False,
) -> OperationResult:
    """The steps of :func:`_refuse_resume` after its claim: input deleted, audit row, result."""
    error_code = str((refusal.extras or {}).get("error_code"))
    await _discard_refused_handoff(request)
    errors: list[Exception] = []
    audit_id: uuid.UUID | None = None
    try:
        audit_id = await _audit_resume_refusal(
            operator,
            request,
            extra_payload={"result_status": error_code, **audit_payload},
            raise_errors=raise_errors,
        )
    except Exception as exc:
        # Only with *raise_errors*: the result is stored all the same.
        errors.append(exc)
    if audit_id is not None:
        refusal = refusal.model_copy(update={"audit_id": audit_id})
    try:
        await persist_resume_result(
            request.id,
            refusal,
            parked_op_id=request.op_id,
            parked_op_class=request_op_class(request.op_id, request.proposed_effect),
            raise_errors=raise_errors,
        )
    except Exception as exc:
        errors.append(exc)
    if len(errors) == 1:
        raise errors[0]
    if errors:
        raise ExceptionGroup("the end of a refused run was not stored", errors)
    return refusal


def _with_card(request: ApprovalRequest, card: dict[str, Any] | None) -> ApprovalRequest:
    """A copy of *request* with *card* as its card, for the checks of the approved run.

    *request* itself when *card* is ``None`` or its own card. The copy is
    never added to a session, so the card as it was built is not stored.
    """
    if card is None or card is request.proposed_effect:
        return request
    values = {
        attr.key: getattr(request, attr.key) for attr in sa_inspect(ApprovalRequest).column_attrs
    }
    values["proposed_effect"] = card
    return ApprovalRequest(**values)


async def refuse_resume_if_preview_changed(
    operator: Operator,
    request: ApprovalRequest,
    target: Any,
    params: dict[str, Any],
    *,
    card: dict[str, Any] | None = None,
) -> OperationResult | None:
    """Refuse an approved run whose preview, or whose object, is not the approved one.

    *card* is the approval card with the preview as it was built
    (:func:`~meho_backplane.operations.approval_card_inputs.approved_card`);
    ``None`` is the card on the row. The checks of the object, of the login
    and the group, and of the state compare the live system with it.

    Two checks, for a request that stored a preview hash. The preview built
    now for *target* and *params* must have the stored hash. Then the
    object the approval card named must still be the object the live
    system has under the call's name
    (:func:`~meho_backplane.operations.approval_object_check.object_changed_since_request`).
    A third check runs for every change of rights, with or without a
    preview hash: the login and the group it is for must still have the
    ids the approver saw
    (:func:`~meho_backplane.operations.grant_approval.grant_changed_since_request`).
    A fourth check runs for an operation whose card shows the object as it is
    now: that state must still be the one the approver saw
    (:func:`~meho_backplane.operations.approval_state_pin.state_changed_since_request`).
    Returns ``None`` when all hold. Else the operation does not run. A
    request whose card names the target the call changes
    (:func:`~meho_backplane.operations.audit_changed_target.card_target_id`)
    gets one audit row for the refusal, with that target. The
    refusal is stored as the request's run result, so every read surface
    shows the run as failed with the ``preview_changed_since_approval`` or
    ``object_changed_since_approval`` error code. The caller has already
    won the one-resumer claim, so the request cannot run later.

    Shared by both resume paths: the operator surfaces
    (:func:`resume_dispatch_after_approval`) and the in-process agent
    waiter (:mod:`meho_backplane.agent.approval_wait`).

    The checks build the preview and the card again as the one who asked
    (:func:`checks_as_the_asker`), so they find a target the same way the
    run does. When a check finds the block list unreadable, the operation does
    not run: the answer ``principal_block_check_unavailable`` is stored as
    the run result, so the request shows a failed run that can run once
    more. When the run that waited had sent a request (``request_sent`` in
    the stored parent), the stored answer is ``uncertain`` and the request
    does not run again.
    """
    refusal: OperationResult
    reason: str | None = None
    try:
        with checks_as_the_asker(request):
            preview_changed = await preview_changed_since_request(operator, request, target, params)
            if not preview_changed:
                as_built = _with_card(request, card)
                reason = await object_changed_since_request(operator, as_built, target, params)
                if reason is None:
                    reason = await grant_changed_since_request(operator, as_built, target, params)
                if reason is None:
                    reason = await state_changed_since_request(operator, as_built, target, params)
    except PrincipalBlockUnavailableError:
        refusal = unavailable_refusal(
            request.op_id,
            earlier_sent=(request.resume_parent or {}).get("request_sent") is True,
        )
        return await _store_preview_refusal(operator, request, refusal)
    if preview_changed:
        refusal = result_preview_changed_since_approval(
            request.op_id, approval_request_id=request.id
        )
        _log().warning(
            "approval_resume_preview_changed",
            approval_request_id=str(request.id),
            op_id=request.op_id,
            connector_id=request.connector_id,
            operator_sub=operator.sub,
        )
    elif reason is None:
        return None
    else:
        refusal = result_object_changed_since_approval(
            request.op_id, approval_request_id=request.id, reason=reason
        )
    return await _store_preview_refusal(operator, request, refusal)


async def _store_preview_refusal(
    operator: Operator, request: ApprovalRequest, refusal: OperationResult
) -> OperationResult:
    """Store the refusal of :func:`refuse_resume_if_preview_changed` as the run result.

    A request whose card names the target the call changes first gets the
    ``approval.resume`` audit row of the refusal.
    """
    if card_target_id(request.op_id, request.proposed_effect) is not None:
        # The card names the target the call changes: the refused run gets
        # an audit row, so the history of that target shows it.
        audit_id = await _audit_resume_refusal(
            operator,
            request,
            extra_payload={"result_status": str((refusal.extras or {}).get("error_code"))},
        )
        if audit_id is not None:
            refusal = refusal.model_copy(update={"audit_id": audit_id})
    await persist_resume_result(
        request.id,
        refusal,
        parked_op_id=request.op_id,
        parked_op_class=request_op_class(request.op_id, request.proposed_effect),
    )
    return refusal


async def _discard_refused_handoff(request: ApprovalRequest) -> None:
    """Delete the stored run input of a refused request (#5030)."""
    from meho_backplane.db.engine import get_sessionmaker

    async with get_sessionmaker()() as session:
        await discard_handoff(session, request.id, request.tenant_id)
        await session.commit()


async def _audit_resume_refusal(
    operator: Operator,
    request: ApprovalRequest,
    *,
    extra_payload: dict[str, Any],
    raise_errors: bool = False,
) -> uuid.UUID | None:
    """Write the audit row for a refused run; ``None`` if the write failed.

    With *raise_errors* a failed write raises, with no log line of its own.
    """
    from meho_backplane.db.engine import get_sessionmaker

    audit_id = uuid.uuid4()
    try:
        async with get_sessionmaker()() as session:
            await _write_audit_row(
                session,
                audit_id=audit_id,
                event_class=AuditEventClass.POLICY_DECISION,
                operator=operator,
                request=request,
                path="approval.resume",
                status_code=_RESUME_REFUSED_STATUS_CODE,
                duration_ms=0.0,
                extra_payload=extra_payload,
            )
            await session.commit()
    except Exception:
        if raise_errors:
            raise
        _log().exception(
            "approval_resume_refusal_audit_failed",
            approval_request_id=str(request.id),
            result_status=extra_payload.get("result_status"),
        )
        return None
    return audit_id


def _dump_result_envelope(result: Any) -> dict[str, Any] | None:
    """Project a re-dispatch result into a JSON dict for durable storage (#3209).

    The operator resume path returns an
    :class:`~meho_backplane.connectors.schemas.OperationResult` (a Pydantic
    model). ``model_dump(mode="json")`` yields the reduced / handle-shaped
    envelope — the same one the approver sees inline, so a set-shaped response
    is already a JSONFlux ``handle`` (v0.1-spec §4), never a raw body. The
    in-process agent resume already holds that dump as a plain dict (#3486);
    it is stored as is. Returns ``None`` for anything else (defence-in-depth;
    an unknown result shape is simply not captured rather than raising).
    """
    if isinstance(result, dict):
        return result
    dump = getattr(result, "model_dump", None)
    if dump is None:
        return None
    projection = dump(mode="json")
    return projection if isinstance(projection, dict) else None


def _without_new_credential(dumped: dict[str, Any]) -> dict[str, Any]:
    """*dumped* without its answer: the run made a new credential.

    The answer of the run is the default view, in which secret fields are
    hidden; a ``reveal_secret`` does not change that view for such a run.
    The copy MEHO keeps on the request has the status, the error, the audit
    id and ``extras`` with the mark ``secret_value_withheld``, and no answer
    and no handle.
    """
    extras = dumped.get("extras")
    return {
        **dumped,
        "result": None,
        "handle": None,
        "extras": {**(extras if isinstance(extras, dict) else {}), "secret_value_withheld": True},
    }


async def persist_resume_result(
    request_id: uuid.UUID,
    result: Any,
    *,
    parked_op_id: str,
    parked_op_class: str | None = None,
    raise_errors: bool = False,
) -> None:
    """Store the approved re-dispatch's reduced result envelope on the row (#3209).

    With *raise_errors* a failed write raises, with no log line of its own.

    Called on the exactly-one-resumer winning path only, so it runs at most
    once per approved request: by :func:`_dispatch_resume_with_bound_context`
    for the operator surfaces, and by the in-process agent waiter
    (:mod:`meho_backplane.agent.approval_wait`) after its re-dispatch (#3486),
    so a request the agent resumed also moves off ``started`` on the list and
    show views. The stored value is the reduced / handle-shaped
    ``OperationResult`` envelope; the originating consumer reads it back —
    principal-scoped — via ``GET /api/v1/approvals/{id}/result`` to resume a
    non-idempotent parked op (VCF ``bringup.start``) by poll.

    Before the write, the next step a failed multi-step operation names is
    stamped into ``extras["approval_guidance"]`` (#5377,
    :func:`~meho_backplane.operations.approval_outcome.with_approval_guidance`).
    The run summary on the list and show views reads only that stamp, so a
    row this code did not write shows no guidance. *parked_op_id* is the op
    id of the request and *parked_op_class* its class; a secret-class op
    gets no stamp. A ``credential_mint`` op (its class stored on the row or
    given by its op id) is stored without its answer: MEHO keeps no copy of
    the new credential.

    Fail-soft: the dispatch's own synchronous audit row already committed
    inside :func:`~meho_backplane.operations.dispatcher.dispatch` (the
    v0.1-spec §6 record of what executed), so this convenience-durability write
    must never break the approve path. A failure is logged and swallowed; the
    approver still receives the result inline and the consumer can re-poll. Runs
    in its own committed transaction — the decision and the dispatch already
    committed in separate sessions.
    """
    dumped = _dump_result_envelope(result)
    if dumped is None:
        return
    _log_failed_run(request_id, parked_op_id, dumped)
    if (parked_op_class or request_op_class(parked_op_id, None)) == "credential_mint":
        dumped = _without_new_credential(dumped)
    dumped = with_approval_guidance(
        dumped, parked_op_id=parked_op_id, parked_op_class=parked_op_class
    )
    try:
        await _write_resume_result(request_id, dumped)
    except Exception:
        if raise_errors:
            raise
        # Fail-soft convenience write (see docstring): the dispatch's own
        # synchronous audit row already committed, so a capture failure must
        # not break the approve path.
        _log().warning(
            "approval_resume_result_persist_failed",
            approval_request_id=str(request_id),
            exc_info=True,
        )


def _log_failed_run(request_id: uuid.UUID, parked_op_id: str, dumped: dict[str, Any]) -> None:
    """Log one error event when the approved run ended with ``status="error"`` (#7623).

    The event holds codes and ids only, never the error text or the answer:
    those can hold vendor text. The full answer is on the request
    (``resume_result``) and on the audit row named by ``audit_id``.
    """
    if dumped.get("status") != "error":
        return
    extras = dumped.get("extras")
    extras = extras if isinstance(extras, dict) else {}
    _log().error(
        "approval_run_failed",
        approval_request_id=str(request_id),
        op_id=parked_op_id,
        error_code=extras.get("error_code"),
        execution_outcome=extras.get("execution_outcome"),
        has_remediation=bool(extras.get("remediation")),
        audit_id=dumped.get("audit_id"),
    )


async def _write_resume_result(request_id: uuid.UUID, dumped: dict[str, Any]) -> None:
    """Write *dumped* as the stored run result of *request_id*, in its own transaction."""
    from meho_backplane.db.engine import get_sessionmaker

    async with get_sessionmaker()() as session:
        await session.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == request_id)
            .values(resume_result=dumped)
            .execution_options(synchronize_session=False)
        )
        await session.commit()


async def _refuse_resume_params_unavailable(
    operator: Operator, request: ApprovalRequest
) -> OperationResult:
    """Refuse an approved run that has no params MEHO can run with (#6064).

    The surface sent no params, and :func:`_stored_call` found none on the
    row. The run is recorded like the other refusals (:func:`_refuse_resume`):
    the claim is taken, one audit row is written, and the refusal is stored
    as the run result. So the request ends as a failed run with a reason on
    every surface, instead of staying approved and not run, and the
    requester can re-run it with the params.
    """
    _log().warning(
        "approval_resume_params_unavailable",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        connector_id=request.connector_id,
        operator_sub=operator.sub,
    )
    refusal = result_resume_params_unavailable(request.op_id, approval_request_id=request.id)
    return await _refuse_resume(operator, request, refusal, audit_payload={})


def requester_of(request: ApprovalRequest) -> ResumeRequester:
    """The requester saved on *request*, with its ``client`` block and record.

    The record is MEHO's own record of who asked, the one record: a person's
    or a service login's request keeps it under
    :data:`~meho_backplane.operations._preview.REQUESTER_RECORD_KEY`, an
    agent's under
    :data:`~meho_backplane.operations._preview.AGENT_REQUESTER_RECORD_KEY`.
    A ``requester`` block that an operation puts on the card
    (``permission_preflight``) is never read here. The record is kept only
    when its ``sub`` is the row's, as
    :func:`~meho_backplane.operations.secondary_target_policy.bind_approved_requester`
    does; else the requester has no record.
    """
    from meho_backplane.operations._preview import (
        AGENT_REQUESTER_RECORD_KEY,
        REQUESTER_RECORD_KEY,
    )

    effect = request.proposed_effect or {}
    client = effect.get(CLIENT_PAYLOAD_KEY)
    subject = effect.get(REQUESTER_RECORD_KEY)
    kind = effect.get(CALLER_KIND_KEY)
    if not isinstance(subject, dict):
        subject = effect.get(AGENT_REQUESTER_RECORD_KEY)
    if not isinstance(subject, dict) or subject.get("sub") != request.principal_sub:
        subject = None
    return ResumeRequester(
        request.principal_sub,
        request.principal_act,
        request.principal_name,
        request.principal_kind,
        client if isinstance(client, dict) else None,
        subject if isinstance(subject, dict) else None,
        request.people_behind,
        kind if isinstance(kind, str) else None,
    )


@contextmanager
def checks_as_the_asker(request: ApprovalRequest) -> Iterator[None]:
    """Bind who asked for *request* for the checks that run right before its run.

    Those checks build the preview and the card of the request again. An
    operation that finds its target from its params looks the target up
    there as it does in the run: as the one who asked, with the MCP profile
    the request records (:data:`resume_requester_var`,
    :func:`~meho_backplane.operations.secondary_target_policy.target_viewer`),
    whoever runs the request. So a target outside that profile gets the
    answer of a target that is gone, in the checks and in the run.

    The checks read targets with the view the request saved
    (:func:`~meho_backplane.targets.caller_view.asker_view`): the recorded
    profile and the connector list a hosted agent's request stored, as
    the run does.
    """
    token = resume_requester_var.set(requester_of(request))
    try:
        with asker_view(request):
            yield
    finally:
        resume_requester_var.reset(token)


def _with_caller_kind(
    proposed_effect: dict[str, Any], operator: Operator, requester: ResumeRequester | None
) -> dict[str, Any]:
    """Store the requester's kind of caller on the card.

    The approval card shows it. A re-park on behalf of an earlier requester
    keeps that requester's kind: *operator* is then the reviewer. In the run
    after the approval, the steps and child calls are judged as the
    requester with this kind
    (:func:`~meho_backplane.operations.secondary_target_policy.run_step_caller`).
    """
    if not caller_record_on():
        return proposed_effect
    if requester is not None:
        kind = requester.caller_kind
    else:
        kind = caller_kind(operator, resolve_actor_sub())
    if kind is None:
        return proposed_effect
    return {**proposed_effect, CALLER_KIND_KEY: kind}


def _with_requester_record(
    proposed_effect: dict[str, Any], operator: Operator, requester: ResumeRequester | None
) -> dict[str, Any]:
    """Put the requester's record on the card.

    An approvals surface runs the approved call as the person who approved
    it. It rebuilds the agent from this record to check the agent's grants
    for the steps again
    (:func:`~meho_backplane.operations.approved_step_check.approved_step_refusal`).
    A re-park on behalf of an earlier requester keeps that requester's
    record. A record the operation's own preflight stored stays. MEHO's
    own record of who asked is the only one under the two record keys: a
    card handed in keeps neither key.

    The record is kept under an internal key
    (:data:`~meho_backplane.operations._preview.AGENT_REQUESTER_RECORD_KEY`).
    The REST and MCP approval tools leave it out.
    The card also shows it under ``permission_preflight["requester"]``.

    A person's or a service login's record, of its own request or of a run it
    started, is kept only under
    :data:`~meho_backplane.operations._preview.REQUESTER_RECORD_KEY`, which
    only a re-run of the approved call reads (:func:`requester_of`). So a call
    that waits during the re-run is checked as the caller who started the run.
    """
    from meho_backplane.operations._preview import (
        AGENT_REQUESTER_RECORD_KEY,
        REQUESTER_RECORD_KEY,
    )
    from meho_backplane.operations.approved_step_check import requester_record
    from meho_backplane.operations.secondary_target_policy import requester_subject

    record_keys = (AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY)
    proposed_effect = {k: v for k, v in proposed_effect.items() if k not in record_keys}
    record = requester_record(operator) if requester is None else requester.subject
    if record is None:
        if requester is None:
            return {**proposed_effect, REQUESTER_RECORD_KEY: requester_subject(operator)}
        return proposed_effect
    if requester is not None and not _is_agent_record(record):
        return {**proposed_effect, REQUESTER_RECORD_KEY: record}
    effect = {**proposed_effect, AGENT_REQUESTER_RECORD_KEY: record}
    preflight = effect.get(_PERMISSION_PREFLIGHT_KEY)
    preflight = dict(preflight) if isinstance(preflight, dict) else {}
    preflight.setdefault(_REQUESTER_KEY, record)
    return {**effect, _PERMISSION_PREFLIGHT_KEY: preflight}


def _is_agent_record(record: dict[str, Any]) -> bool:
    """True when *record* is of an agent: an agent login, or a hosted agent run."""
    is_agent_login = record.get("principal_kind") == PrincipalKind.AGENT.value
    return is_agent_login or record.get("act") is not None


@contextmanager
def composite_resume_binding(
    *,
    subop_op_id: str,
    subop_params_hash: str,
    resume_parent: dict[str, Any] | None,
    requester: ResumeRequester | None = None,
    proposed_effect: dict[str, Any] | None = None,
) -> Iterator[tuple[str, dict[str, Any]] | None]:
    """Set up the re-entry of a parent composite for an approved sub-op park.

    The one composite re-entry path both resume surfaces share (#3351, #3421):
    the operator surface (:func:`_dispatch_resume_with_bound_context`) and the
    in-process agent waiter
    (:func:`~meho_backplane.agent.approval_wait.resume_or_surface_awaiting_approval`).
    Sharing it keeps the two surfaces from drifting apart.

    * ``resume_parent`` set (a composite sub-op park) — yields the parent
      composite's ``(op_id, params)`` to re-dispatch ``_approved=True``. For the
      block it sets
      :data:`~meho_backplane.operations.composite.composite_resume_var` to the
      approved sub-op's ``(op_id, params_hash)``, so that one sub-op clears its
      gate instead of parking again. It also sets
      :data:`~meho_backplane.operations.composite.composite_resume_scope_var`,
      which is never consumed, so the steps of the re-entry know they run
      after an approval. It hands the steps the earlier run stored
      (``resume_parent["steps"]``) to the composite, so a step that already
      ran is not sent again
      (:mod:`~meho_backplane.operations.composite_steps`).
    * ``resume_parent`` is ``None`` (a direct park) — yields ``None`` and sets
      no re-entry vars; the caller keeps its generic re-dispatch.

    When the park saved a ``state`` (#4217), the block also binds
    :data:`~meho_backplane.operations.composite.composite_resume_state_var`
    with it and the park's ``after_main_effect`` mark, so the re-entered
    composite can continue at the step that waited instead of running from
    the start.

    For every park, direct or sub-op, the block binds
    :data:`resume_requester_var` with *requester*, the requester of the
    request being re-run. So a step of the step gate or a child call
    (``dispatch_child``) that waits during the run is saved for the caller
    who started the run, on both resume paths, not for the reviewer
    who runs it.

    For every park, direct or sub-op, the block also binds
    :data:`~meho_backplane.operations._preview.approved_preview_var` with
    the approved request's op id and the computed preview its park stored
    (the ``preview`` body of *proposed_effect*, or ``{}``). A handler reads
    it with :func:`~meho_backplane.operations._preview.approved_preview`,
    so a name it resolved at park time is not looked up again after the
    approval; the re-run acts on the object the approver saw (#5202).
    """
    from meho_backplane.operations._preview import approved_preview_var

    preview_token = approved_preview_var.set((subop_op_id, _approved_preview_body(proposed_effect)))
    requester_token = resume_requester_var.set(requester)
    try:
        if resume_parent is None:
            yield None
        else:
            with _composite_parent_binding(
                subop_op_id=subop_op_id,
                subop_params_hash=subop_params_hash,
                resume_parent=resume_parent,
            ) as parent_call:
                yield parent_call
    finally:
        resume_requester_var.reset(requester_token)
        approved_preview_var.reset(preview_token)


def _approved_preview_body(proposed_effect: dict[str, Any] | None) -> dict[str, Any]:
    """The computed preview a park stored, or ``{}`` when it stored none."""
    body = (proposed_effect or {}).get("preview")
    return body if isinstance(body, dict) else {}


@contextmanager
def _composite_parent_binding(
    *,
    subop_op_id: str,
    subop_params_hash: str,
    resume_parent: dict[str, Any],
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Bind the composite re-entry vars of :func:`composite_resume_binding`."""
    from meho_backplane.operations.composite import (
        CompositeResumeState,
        composite_resume_scope_var,
        composite_resume_state_var,
        composite_resume_var,
    )
    from meho_backplane.operations.composite_steps import composite_resume_steps

    parent_op_id = str(resume_parent["op_id"])
    saved_state = resume_parent.get("state")
    approved_subop = (subop_op_id, subop_params_hash)
    resume_token = composite_resume_var.set(approved_subop)
    scope_token = composite_resume_scope_var.set(approved_subop)
    state_token = composite_resume_state_var.set(
        CompositeResumeState(
            op_id=parent_op_id,
            state=cast(dict[str, Any], saved_state),
            after_main_effect=bool(resume_parent.get("after_main_effect")),
        )
        if isinstance(saved_state, dict)
        else None
    )
    try:
        with composite_resume_steps(
            parent_op_id,
            resume_parent.get("steps"),
            earlier_sent=resume_parent.get("request_sent") is True,
        ):
            yield parent_op_id, cast(dict[str, Any], resume_parent["params"])
    finally:
        composite_resume_state_var.reset(state_token)
        composite_resume_scope_var.reset(scope_token)
        composite_resume_var.reset(resume_token)


def _run_audit_context(
    request: ApprovalRequest, rerun_attempt: int | None = None
) -> dict[str, Any]:
    """The ``audit_*`` log context to bind while an approved op runs (#3864).

    The REST approve routes bind ``audit_op_id="approval.decide"`` (and its
    siblings) for their own request row. The dispatcher copies every bound
    ``audit_*`` key into the run's audit payload, so those keys relabelled the
    run as ``approval.decide``. A search for the real op then found no run at
    all. Every route key is set to ``None`` here (the payload builder skips
    ``None``), and only ``approval_request_id`` is kept, so the run row names
    its own op and the request it ran for. ``bound_contextvars`` puts the
    route keys back when the run ends.

    A re-run of a failed request (#5417) passes *rerun_attempt*, so the
    run row also says which attempt it is.
    """
    context: dict[str, Any] = {
        key: None for key in structlog.contextvars.get_contextvars() if key.startswith("audit_")
    }
    context["audit_approval_request_id"] = str(request.id)
    if rerun_attempt is not None:
        context["audit_approval_rerun_attempt"] = rerun_attempt
    return context


async def _dispatch_resume_with_bound_context(
    *,
    operator: Operator,
    request: ApprovalRequest,
    resolved_target: Any,
    effective_params: dict[str, Any],
    saved_step: tuple[dict[str, Any], Any] | None = None,
    resume_parent_override: dict[str, Any] | None = None,
    rerun_attempt: int | None = None,
    reveal_secret: bool = False,
    console_value_page: bool = False,
    card: dict[str, Any] | None = None,
) -> Any:
    """Re-bind the parked row's stored context, then dispatch ``_approved=True``.

    *card* is the approval card the run reads its preview from; ``None`` is
    the card on the row. The first run of a request whose built preview is
    in the encrypted one-time store passes the card with that preview
    (:func:`~meho_backplane.operations.approval_card_inputs.approved_card`).

    The decision surfaces run on a fresh task whose vars are unset, so the
    executed op's audit row would otherwise lose everything the parked
    request carried. Three row-sourced, token-reset bindings: ``work_ref``
    (#1659, the authorising ticket), ``agent_session_id`` (#2086, anchors
    the row in the requester's replay tree), and ``parent_audit_id`` (#2086,
    back-links it to the parking row). The in-process agent-run resume keeps
    its own bound vars and does not call this helper; pre-0053 NULLs bind
    ``None``, the vars' defaults. Only reached after the exactly-one-resumer
    claim is won (#2293), so it dispatches exactly once.

    Composite sub-op resume (#3351): when the row carries ``resume_parent``,
    the parked op is a composite's governed sub-op whose stored ``op_id`` +
    gate params are not a dispatchable descriptor call. Re-dispatch the
    **parent composite** verbatim (``_approved=True`` skips its top-level
    gate) with :data:`~meho_backplane.operations.composite.composite_resume_var`
    set to the approved sub-op's ``(op_id, params_hash)`` so that one sub-op
    clears its gate and the whole governed step reproduces, instead of the
    old generic re-dispatch of the un-executable sub-op key. A direct-op park
    (``resume_parent IS NULL``) keeps the generic re-dispatch of ``op_id``.
    The var handling lives in :func:`composite_resume_binding`, which the
    in-process agent waiter uses too (#3421).

    The resume re-enters the composite under the approving reviewer, who
    auto-executes every governed sub-op (all ``dangerous`` +
    ``requires_approval=False``), so a shipped composite completes in this one
    pass. ``composite_resume_scope_var`` is bound too — unconsumed for the whole
    re-entry. A later governed sub-op that needs its own approval waits for
    it again; the steps this run already did are stored with that request
    (:mod:`~meho_backplane.operations.composite_steps`), so its resume does
    not send them again. That new request is saved for the requester of
    *request*, not for the reviewer who runs this re-run.

    #3898: the requester (from the row) is bound for the run
    (:func:`~meho_backplane.operations.secondary_target_policy.bind_approved_requester`),
    so an op that writes to a second, caller-named target checks the
    requester's policy there too, not only the reviewer's.

    A hosted agent's connector list, stored on the row, is bound again
    (:func:`~meho_backplane.operations._target_connector_limit.restored_connector_limit`),
    so the run and each step of a multi-step operation stay on targets of
    the agent's connectors, also after the agent stopped waiting.

    *reveal_secret* is the requester's ``reveal_secret: true``, stored on
    the request row. It goes on the params of the run, so the answer holds
    the values the requester asked for; the dispatcher stamps the choice on
    the audit row of the run.
    """
    from meho_backplane.operations.approved_run_rights import bind_approved_run
    from meho_backplane.operations.dispatcher import dispatch
    from meho_backplane.operations.secondary_target_policy import bind_approved_requester

    _require_operator_tenant(operator, request)
    resume_parent = (
        resume_parent_override if resume_parent_override is not None else request.resume_parent
    )
    work_ref_token = work_ref_var.set(request.work_ref)
    # A CLI login session goes back on client_session_id_var, so the run's
    # audit rows carry it but nothing treats the run as an agent session.
    # The approver's own CLI session never labels the requester's run.
    from_client = bool(request.session_from_client)
    session_token = agent_session_id_var.set(None if from_client else request.agent_session_id)
    client_token = client_session_id_var.set(request.agent_session_id if from_client else None)
    parent_token = parent_audit_id_var.set(request.request_audit_id)
    # #3548: the approver runs the op, but the parker asked for the data and is
    # the only one GET /approvals/{id}/result serves, so the parker owns any
    # result handle this run spills.
    owner_token = handle_owner_sub_var.set(request.principal_sub)
    try:
        with (
            structlog.contextvars.bound_contextvars(**_run_audit_context(request, rerun_attempt)),
            bind_approved_requester(request),
            bind_approved_run(request, parent=resume_parent, step=saved_step),
            restored_connector_limit(request.allowed_connectors),
            # The run reads targets with the view the request saved.
            asker_view(request),
            # Each step of the run also checks the person who asked.
            checking_logins_for_steps(
                request.principal_sub, request.tenant_id, asker_agent_name(request)
            ),
            composite_resume_binding(
                subop_op_id=request.op_id,
                subop_params_hash=request.params_hash,
                resume_parent=resume_parent,
                requester=requester_of(request),
                proposed_effect=card if card is not None else request.proposed_effect,
            ) as parent_call,
        ):
            dispatch_op_id, dispatch_params = (
                parent_call if parent_call is not None else (request.op_id, effective_params)
            )
            if reveal_secret:
                dispatch_params = with_reveal_secret(dispatch_params)
            result = await dispatch(
                operator=operator,
                connector_id=request.connector_id,
                op_id=dispatch_op_id,
                target=resolved_target,
                params=dispatch_params,
                _approved=True,
                console_value_page=console_value_page,
            )
    finally:
        handle_owner_sub_var.reset(owner_token)
        parent_audit_id_var.reset(parent_token)
        client_session_id_var.reset(client_token)
        agent_session_id_var.reset(session_token)
        work_ref_var.reset(work_ref_token)
    # Persist the reduced result envelope so the originating consumer can read it
    # back (principal-scoped) and resume a non-idempotent parked op by poll
    # instead of a second submit (#3209). Reached only by the exactly-one-resumer
    # winner, so the capture runs at most once; fail-soft, never breaks the
    # approve path.
    # A reveal keeps its values only in the answer to the person who asked.
    stored = without_secret_values(result) if reveal_secret else result
    await persist_resume_result(
        request.id,
        stored,
        parked_op_id=request.op_id,
        parked_op_class=request_op_class(request.op_id, request.proposed_effect),
    )
    return result


async def rehydrate_resume_target(
    operator: Operator,
    request: ApprovalRequest,
    record: RecordedTarget | None,
) -> tuple[Any, Any]:
    """Re-load the recorded target *record* by id for a resume re-dispatch (G11.7-T1 #1401).

    Returns ``(resolved_target, None)`` on success — ``resolved_target``
    is ``None`` for a tenant-wide op (*record* is ``None``) and the
    live :class:`Target` otherwise. Returns ``(None, denied_result)`` when
    a concrete ``target_id`` was pinned at request time but no live target
    resolves it now (soft-deleted / revoked between request and approval,
    or cross-tenant): the caller must **fail closed** and not dispatch,
    since dispatching with ``target=None`` would let a typed handler that
    derives its connection from ``connector_id`` / ``params`` execute the
    approved privileged write outside the original target scope.

    Shared, through :func:`refuse_resume_if_target_changed`, by the operator
    surface (:func:`resume_dispatch_after_approval`) and the in-process
    agent waiter (:mod:`meho_backplane.agent.approval_wait`, #3421), and
    called directly by the re-run after a failed run
    (:mod:`meho_backplane.operations.approval_rerun`). Loading by the saved
    ``target_id`` instead of the name the caller used at park time means a
    target renamed, or deleted and re-created under the same name, while the
    request waited can never receive the approved write.

    A target whose connection settings changed since the request was made
    (the hash of *record*, see
    :mod:`meho_backplane.operations.approval_resume_checks`) is refused the
    same way, with the ``target_changed_since_approval`` error code: the
    approval covers the target as the person saw it, not a new host or new
    credentials. A target that no longer resolves gives the
    ``target_gone_since_approval`` error code. This function only checks;
    it records nothing.

    The target is looked at as the one who asked, with the MCP profile that
    the request records for that session
    (:func:`~meho_backplane.operations.secondary_target_policy.request_asker`),
    whoever runs the request. A target outside that profile, or outside the
    connector list a hosted agent's request stored
    (:func:`~meho_backplane.targets.caller_view.asker_view`), is answered like
    a target that no longer resolves. A request with no readable record of
    who asked does not run (``requester_record_missing``), also a request
    with no target: its steps and its handler look at targets the same way.
    """
    from meho_backplane.operations.approved_run_rights import REQUESTER_RECORD_MISSING
    from meho_backplane.operations.secondary_target_policy import (
        NO_ASKER_FOR_THE_TARGET,
        request_asker,
    )

    asker = request_asker(request)
    if asker is None:
        _log().warning(
            "approval_resume_asker_not_recorded",
            approval_request_id=str(request.id),
            op_id=request.op_id,
            operator_sub=operator.sub,
        )
        why = (
            f"approval request {request.id} did not run: {NO_ASKER_FOR_THE_TARGET}. "
            "Ask again with a new request."
        )
        return None, result_denied(request.op_id, why, 0.0, reason_code=REQUESTER_RECORD_MISSING)
    if record is None:
        return None, None

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.targets.resolver import resolve_target_by_id

    sessionmaker = get_sessionmaker()
    with asker_view(request):
        async with sessionmaker() as session:
            resolved_target = await resolve_target_by_id(session, operator.tenant_id, record.id)
    apply_recorded_host(resolved_target, record.fqdn)
    if resolved_target is not None and target_changed_since_record(resolved_target, record):
        _log().warning(
            "approval_resume_target_changed",
            approval_request_id=str(request.id),
            op_id=request.op_id,
            connector_id=request.connector_id,
            target_id=str(record.id),
            operator_sub=operator.sub,
        )
        return None, result_target_changed_since_approval(
            request.op_id, approval_request_id=request.id, target_id=record.id
        )
    if resolved_target is not None:
        return resolved_target, None

    _log().warning(
        "approval_resume_target_unresolvable",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        connector_id=request.connector_id,
        target_id=str(record.id),
        operator_sub=operator.sub,
    )
    return None, result_target_gone_since_approval(
        request.op_id, approval_request_id=request.id, target_id=record.id
    )


#: Stands for a parent with no ``target`` key: no record, never a target.
_NO_RECORD: Final = object()


class RunTargets(NamedTuple):
    """The targets of an approved run, each checked against its own record.

    *own* is the target of the request's own call: the checks of the request
    (its preview, its object, the hosts the agent names) read it. *run* is
    the target the run dispatches against: for a step, the target its parent
    recorded; for any other request, *own*.
    """

    own: Any
    run: Any


async def rehydrate_run_target(
    operator: Operator,
    request: ApprovalRequest,
) -> tuple[RunTargets | None, Any]:
    """The targets of an approved run, or the refusal of the run.

    The one rule of a target record
    (:func:`~meho_backplane.operations.approval_resume_checks.recorded_target`):
    a request whose record of its own target, or for a step of its parent's
    ``target``, is of neither allowed shape is refused with
    ``target_not_recorded``: the requester sends a new request. The
    request's own target is loaded and checked against its own record
    (:func:`rehydrate_resume_target`). A step's parent is loaded by its own
    recorded id, gets its own recorded host only when its call named one,
    and must have the recorded hash; else the run is refused the same way.
    A parent recorded with no target runs with no target.
    """
    parent = request.resume_parent
    own_record = recorded_request_target(request)
    record = (
        recorded_parent_target(parent.get("target", _NO_RECORD)) if parent is not None else None
    )
    if own_record is BROKEN or record is BROKEN:
        return None, result_target_not_recorded(request.op_id, approval_request_id=request.id)
    own, denied = await rehydrate_resume_target(operator, request, own_record)
    if denied is not None:
        return None, denied
    if parent is None:
        return RunTargets(own, own), None
    if record is None:
        return RunTargets(own, None), None

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.targets.resolver import resolve_target_by_id

    parent_id = record.id
    # The parent's target is looked at as the one who asked, as the request's
    # own target is (:func:`rehydrate_resume_target`).
    with asker_view(request):
        async with get_sessionmaker()() as session:
            parent_target = await resolve_target_by_id(session, operator.tenant_id, parent_id)
    if parent_target is None:
        return None, result_target_gone_since_approval(
            request.op_id, approval_request_id=request.id, target_id=parent_id
        )
    apply_recorded_host(parent_target, record.fqdn)
    if target_changed_since_record(parent_target, record):
        return None, result_target_changed_since_approval(
            request.op_id, approval_request_id=request.id, target_id=parent_id
        )
    return RunTargets(own, parent_target), None


def _deadline_passed_clause(cutoff: datetime, default_ttl: timedelta | None) -> Any:
    """Build the "expiry deadline has passed" WHERE clause for the sweep (#2322).

    A concrete ``expires_at`` compares directly. When *default_ttl* is
    supplied, legacy null-expiry rows (parked before #2322) are coalesced
    against ``created_at + default_ttl`` — expressed as
    ``created_at <= cutoff - default_ttl`` rather than SQL
    column+interval arithmetic so the predicate binds two plain Python
    datetimes and stays dialect-portable (PG ``timestamptz`` + the SQLite
    test path both compare cleanly), the same bound-parameter discipline
    the grant-expiry sweeper uses. With no *default_ttl* only rows with a
    concrete deadline are considered (the historical contract).
    """
    concrete = and_(
        ApprovalRequest.expires_at.is_not(None),
        ApprovalRequest.expires_at <= cutoff,
    )
    if default_ttl is None:
        return concrete
    legacy_cutoff = cutoff - default_ttl
    return or_(
        concrete,
        and_(
            ApprovalRequest.expires_at.is_(None),
            ApprovalRequest.created_at <= legacy_cutoff,
        ),
    )


def _as_utc(value: datetime) -> datetime:
    """Coerce a possibly-naive datetime to timezone-aware UTC.

    Postgres ``timestamptz`` columns round-trip as aware datetimes, but the
    SQLite unit-test driver returns naive ones; comparing a naive row value
    against the aware :func:`_now` cutoff raises ``TypeError``. A naive
    value is assumed to be UTC (the only zone the queue ever stores), the
    same normalisation the console / checks surfaces apply on read.
    """
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _deadline_has_passed(
    request: ApprovalRequest,
    cutoff: datetime,
    default_ttl: timedelta | None,
) -> bool:
    """Row-level mirror of :func:`_deadline_passed_clause` (security F12 / #274).

    The decision-time deadline gate the approve path evaluates in Python
    on the single locked row, using the same coalesce the background sweep
    applies in SQL so the two agree on when a row is overdue: a concrete
    ``expires_at`` compares directly; a legacy null-``expires_at`` row
    (parked before #2322) is treated as if its deadline were
    ``created_at + default_ttl`` when a *default_ttl* is supplied, and is
    never overdue otherwise (the historical contract). Keeping this in
    lock-step with :func:`_deadline_passed_clause` means an overdue request
    the approve path refuses is exactly one the sweep would expire.
    """
    cutoff = _as_utc(cutoff)
    if request.expires_at is not None:
        return _as_utc(request.expires_at) <= cutoff
    if default_ttl is None:
        return False
    return _as_utc(request.created_at) <= cutoff - default_ttl


async def expire_stale_requests(
    session: AsyncSession,
    *,
    operator: Operator,
    now: datetime | None = None,
    default_ttl: timedelta | None = None,
) -> list[ApprovalRequest]:
    """Transition all ``pending`` rows past their ``expires_at`` to ``expired``.

    Writes one "decision" audit row per expired request inside the same
    session (caller commits). Intended to be called from a background
    task / CLI sweep on a periodic interval.

    Rows with ``expires_at IS NOT NULL AND expires_at <= now`` and
    ``status = 'pending'`` are always affected. When *default_ttl* is
    supplied (the periodic sweeper passes ``APPROVAL_DEFAULT_TTL``),
    legacy rows parked before #2322 with ``expires_at IS NULL`` are also
    aged out via a sweep-time coalesce: a null-expiry row is treated as
    if its deadline were ``created_at + default_ttl`` and, when that
    coalesced deadline has passed, the row is expired and its
    ``expires_at`` is backfilled to that value so the decision row and
    the persisted deadline agree. No schema change is needed — the
    coalesce lives entirely in this predicate.

    Args:
        session: Open :class:`AsyncSession``; flushed, not committed.
        operator: The identity to record on the audit rows (typically a
            system service-account operator). Must hold at least the
            ``operator`` role.
        now: Override for "current time" (used in tests). Defaults to
            :func:`datetime.now(UTC)`.
        default_ttl: When set, null-``expires_at`` legacy rows are
            coalesced against ``created_at + default_ttl`` (#2322). When
            ``None`` (the historical contract), only rows with a concrete
            ``expires_at`` are considered.

    Returns:
        List of the expired :class:`ApprovalRequest` rows (may be empty).
        Each row carries the transient ``_audit_id`` attribute (the
        decision row's primary key) so the caller can record a
        fail-open ``approval.expired`` step event **after commit**
        via :func:`record_approval_step_event`. The attribute is set on
        every returned row — see :func:`approve_request` /
        :func:`reject_request` for the same pattern.
    """
    # Enforce the operator-role floor the docstring promises, mirroring
    # approve_request / reject_request (CodeRabbit #1086).
    _check_reviewer_role(operator)
    cutoff = now or _now()

    stmt = (
        select(ApprovalRequest)
        .where(ApprovalRequest.status == ApprovalRequestStatus.PENDING.value)
        .where(_deadline_passed_clause(cutoff, default_ttl))
        .where(ApprovalRequest.tenant_id == operator.tenant_id)
        # Lock each swept row FOR UPDATE and skip any a concurrent approve /
        # reject already holds (security F12 / #274): the sweep never blocks
        # on an in-flight decision, and it never competes with one for the
        # same row — the decision path wins that row and the sweep expires
        # only the rows no operator is deciding, so every transition has
        # exactly one winner. ``SKIP LOCKED`` is a no-op on SQLite; the
        # guarantee is proven against Postgres in the integration suite.
        .with_for_update(skip_locked=True)
    )
    result = await session.execute(stmt)
    rows = list(result.scalars().all())

    for request in rows:
        await _expire_request(
            session, request, operator=operator, cutoff=cutoff, default_ttl=default_ttl
        )

    return rows


async def expire_older_release_requests(
    session: AsyncSession,
    *,
    operator: Operator,
    release_id: str,
    now: datetime | None = None,
) -> list[ApprovalRequest]:
    """Expire every ``pending`` request made under another release (#5030).

    A person approves one exact release of MEHO. Run once at start-up with
    the running *release_id*: every ``pending`` request of the operator's
    tenant whose ``release_id`` differs, or is NULL (saved before MEHO
    recorded the release), moves to ``expired`` through the same path as
    :func:`expire_stale_requests`, with one decision audit row each. The
    audit row carries ``reason="release_changed"`` and both releases. A
    request already past its deadline expires with no extra reason, as the
    TTL sweep would expire it.

    Same contract as :func:`expire_stale_requests`: the caller commits,
    rows a concurrent decision holds are skipped, and each returned row
    carries ``_audit_id`` for the after-commit step event.
    """
    _check_reviewer_role(operator)
    cutoff = now or _now()
    default_ttl = _resolve_default_ttl()
    stmt = (
        select(ApprovalRequest)
        .where(ApprovalRequest.status == ApprovalRequestStatus.PENDING.value)
        .where(ApprovalRequest.tenant_id == operator.tenant_id)
        .where(
            or_(
                ApprovalRequest.release_id.is_(None),
                ApprovalRequest.release_id != release_id,
            )
        )
        .with_for_update(skip_locked=True)
    )
    rows = list((await session.execute(stmt)).scalars().all())
    for request in rows:
        extra_payload: dict[str, Any] | None = None
        if not _deadline_has_passed(request, cutoff, default_ttl):
            extra_payload = {
                "reason": ApprovalExpiredReason.RELEASE_CHANGED.value,
                "request_release": request.release_id,
                "running_release": release_id,
            }
        await _expire_request(
            session,
            request,
            operator=operator,
            cutoff=cutoff,
            default_ttl=default_ttl,
            extra_payload=extra_payload,
        )
    return rows


async def _expire_request(
    session: AsyncSession,
    request: ApprovalRequest,
    *,
    operator: Operator,
    cutoff: datetime,
    default_ttl: timedelta | None,
    extra_payload: dict[str, Any] | None = None,
) -> None:
    """Move one locked ``pending`` row to ``expired`` + audit it.

    Shared by :func:`expire_stale_requests`, the idempotent retry path
    of :func:`create_pending_request` (#3486) and
    :func:`expire_older_release_requests` (#5030), so all write the same
    decision audit row. *extra_payload* adds keys to that row (the
    release-change reason). The caller holds the row lock and owns the
    commit.
    """
    # Backfill a legacy null deadline to the coalesced value so the
    # decision audit row and the persisted row agree on when it expired.
    if request.expires_at is None and default_ttl is not None:
        request.expires_at = request.created_at + default_ttl
    request.status = ApprovalRequestStatus.EXPIRED.value
    request.decided_at = cutoff
    await end_run_input(session, request)
    await session.flush()

    expire_audit_id = uuid.uuid4()
    await _write_audit_row(
        session,
        audit_id=expire_audit_id,
        event_class=AuditEventClass.APPROVAL_DECISION,
        operator=operator,
        request=request,
        path="approval.decision",
        status_code=_DECISION_STATUS_CODE_EXPIRED,
        duration_ms=0.0,
        extra_payload={
            "decision": "expired",
            "expires_at": str(request.expires_at),
            **(extra_payload or {}),
        },
    )

    _log().info(
        "approval_request_expired",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        tenant_id=str(operator.tenant_id),
    )
    # Expose the audit_id as a transient attr so the caller can
    # record the ``approval.expired`` step event AFTER commit.
    # See create_pending_request / approve_request / reject_request
    # for the same publish-after-commit invariant: a publish-before-
    # commit would surface a phantom event if the commit fails.
    request._audit_id = expire_audit_id  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _check_reviewer_role(operator: Operator) -> None:
    """Raise :class:`UnauthorizedApprovalError` unless the operator may decide.

    The service-layer half of the two-layer approvals gate (the REST
    dependency :func:`~meho_backplane.auth.rbac.require_approvals_access` is
    the other). A principal may decide an approval when it is
    ``operator``-or-higher **or** carries the orthogonal ``approver``
    capability (#3243); only a ``read_only`` principal *without* the
    ``approver`` flag is refused. This mirrors the route gate so a
    caller reaching the service directly (agent runtime, tests) sees the
    same decoupled-from-dispatch access model, and keeps ``read_only``
    (no flag) failing closed exactly as before.

    The doors ask it before they read the request. It asks the same check
    as :func:`may_decide` (:func:`_check_person_may_decide`).
    """
    _check_person_may_decide(
        _person_of(operator, relation="other_person", change_is_for_them=False)
    )


def _check_person_may_decide(who: DecidingPerson) -> None:
    """Raise unless *who* is a person whose role may decide at all.

    Human-only governance (v0.1-spec §7): a machine principal (agent /
    service / runner) can never decide an approval, regardless of tenant
    role or the ``approver`` capability. Checked first so a machine token
    minted ``tenant_admin`` is refused here too. Then a Reader without the
    ``approver`` flag is refused.
    """
    if not who.human:
        raise NonHumanApprovalError(operator_sub=who.sub, principal_kind=who.principal_kind)
    if who.role == "Reader" and not who.approver:
        raise UnauthorizedApprovalError(
            operator_sub=who.sub,
            role=who.role_label,
            rule=may_approve("Reader", "destructive", relation="other_person").rule,
        )


def reader_refusal_rule(operator: Operator) -> str | None:
    """The rule of the approve rule that refuses *operator* as a Reader, or ``None``.

    A person whose role in the tenant is Reader decides no request. The
    route check refuses them before the approve rule runs, so the decision
    routes name the rule on the audit row of the attempt with this
    function. ``None`` for every other caller.
    """
    if not is_human_principal(operator) or approver_role(operator) != "Reader":
        return None
    return may_approve("Reader", "destructive", relation="other_person").rule


@contextmanager
def refusal_rule_on_audit_row() -> Iterator[None]:
    """Put the rule of a refused approve or reject on the audit row of the attempt.

    The audit row of the request takes every ``audit_*`` key. A refusal of
    :func:`check_may_decide` names its rule there as ``approval_rule``: the
    machine login check, the Reader check, the rules for a change of rights
    (:data:`~meho_backplane.operations.grant_approval.RIGHTS_CHANGE_RULE`,
    :data:`~meho_backplane.operations.grant_approval.RIGHTS_OF_A_LOGIN_RULE`),
    the approve rule and the role the operation needs
    (:data:`ROLE_FLOOR_RULE`). The request stays pending.
    """
    try:
        yield
    except (UnauthorizedApprovalError, SelfApprovalForbiddenError) as exc:
        if exc.rule is not None:
            structlog.contextvars.bind_contextvars(audit_approval_rule=exc.rule)
        raise


#: The four level names. Any other stored value counts as ``destructive``.
_RISK_LEVELS = frozenset({"safe", "caution", "dangerous", "destructive"})


def _request_safety_level(request: ApprovalRequest) -> str | None:
    """Return the risk level the dispatcher stamped on *request*, or ``None``."""
    effect = request.proposed_effect
    level = effect.get("safety_level") if isinstance(effect, dict) else None
    return level if isinstance(level, str) else None


def approval_risk_level(request: ApprovalRequest) -> str:
    """The risk level that decides who may approve *request*: the level in force.

    The card holds the level in force of the call in ``safety_level`` and
    the level of the operation's own row in ``registered_level``. A card
    with no level, with a value that is not one of the four level names, or
    with no ``registered_level`` key (a card made before release 0.50)
    counts as ``destructive``, the strictest level. So does a card that is
    not an object.
    """
    effect = request.proposed_effect
    if not isinstance(effect, dict) or "registered_level" not in effect:
        return "destructive"
    level = _request_safety_level(request)
    return level if level in _RISK_LEVELS else "destructive"


@dataclass(frozen=True)
class ApprovePolicy:
    """The stored install's and tenant's policy files that the approve rule reads.

    Load it once per request with :func:`load_approve_policy`. The default
    (no file at all) has no stricter entry. The stricter entries are worked
    out once per operation and kept, so a long list reads the files once.
    """

    install: Any = None
    tenant: Any = None
    _found: dict[str, Stricter] = field(default_factory=dict, compare=False, repr=False)

    def stricter(self, op_id: str) -> Stricter:
        """The stricter entries of the two files for a request of *op_id*."""
        found = self._found.get(op_id)
        if found is None:
            levels = self._found.get("")
            if levels is None:
                levels = stricter_approvals(self.install, self.tenant)
                self._found[""] = levels
            found = replace(levels, operation=operation_rule_for(op_id, self.install, self.tenant))
            self._found[op_id] = found
        return found

    def not_readable_in(self) -> str:
        """The stored policies whose approvals part cannot be read, in words, or ``""``."""
        return not_readable_in(self.install, self.tenant)


async def load_approve_policy(
    tenant_id: uuid.UUID, session: AsyncSession | None = None
) -> ApprovePolicy:
    """The stored policy files of the install and of *tenant_id*, read once.

    The install's shipped file counts while none is imported, as for a
    call. *session* is a database session to read with; without one the
    function opens its own.
    """
    from meho_backplane.policy.service import builtin_install_document
    from meho_backplane.policy.store import _documents

    if session is None:
        from meho_backplane.db.engine import get_sessionmaker

        async with get_sessionmaker()() as own:
            return await load_approve_policy(tenant_id, own)
    install, tenant = await _documents(session, tenant_id)
    return ApprovePolicy(
        install.document if install is not None else builtin_install_document(),
        tenant.document if tenant is not None else None,
    )


def approver_role(operator: Operator) -> Role:
    """The approver's role for the approve rule: the role in the tenant of the request.

    A platform admin counts as ``Platform Admin`` in every tenant, whatever
    their role group there is
    (:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`).
    """
    role = operator.effective_tenant_role
    return approver_role_of(
        role, platform_admin=operator.platform_admin and role == TenantRole.TENANT_ADMIN
    )


def approver_role_of(tenant_role: TenantRole, *, platform_admin: bool) -> Role:
    """The role for the approve rule of a person with *tenant_role* in the tenant.

    A platform admin counts as ``Platform Admin``.
    """
    if platform_admin:
        return "Platform Admin"
    if tenant_role == TenantRole.TENANT_ADMIN:
        return "Admin"
    if tenant_role == TenantRole.OPERATOR:
        return "Operator"
    return "Reader"


#: The role in the tenant that each role of the approve rule has
#: (:func:`approver_role` read the other way).
_TENANT_ROLE_OF: Final[dict[Role, TenantRole]] = {
    "Reader": TenantRole.READ_ONLY,
    "Operator": TenantRole.OPERATOR,
    "Admin": TenantRole.TENANT_ADMIN,
    "Platform Admin": TenantRole.TENANT_ADMIN,
}


def tenant_role_of(role: Role) -> TenantRole:
    """The role in the tenant that a person with *role* has, for the role floor."""
    return _TENANT_ROLE_OF[role]


def second_person_relation(request: ApprovalRequest) -> Relation:
    """The relation to *request* of a person who did not ask and is not behind it.

    * ``unknown_requester``: an agent, service or runner login asked and
      MEHO knows nobody behind it.
    * ``any_agent``: an agent, service or runner login asked.
    * ``other_person``: a person asked.
    """
    if people_behind_unknown(request.principal_kind, request.people_behind):
        return "unknown_requester"
    if request.principal_kind in _MACHINE_KINDS:
        return "any_agent"
    return "other_person"


def approval_relation(sub: str, request: ApprovalRequest) -> Relation:
    """The relation of the person *sub* to *request*, for the approve rule.

    * ``own``: *sub* asked.
    * ``unknown_requester``: an agent, service or runner login asked and
      MEHO knows nobody behind it.
    * ``own_agent``: *sub* is one of the people behind the login that asked
      (:mod:`~meho_backplane.operations.people_behind`).
    * ``any_agent``: another agent, service or runner login asked.
    * ``other_person``: another person asked.

    For a person who did not ask and is not behind the request, the answer
    is :func:`second_person_relation`.
    """
    if same_login(request.principal_sub, sub):
        return "own"
    if people_behind_unknown(request.principal_kind, request.people_behind):
        return "unknown_requester"
    if is_person_behind(sub, request.people_behind):
        return "own_agent"
    if request.principal_kind in _MACHINE_KINDS:
        return "any_agent"
    return "other_person"


_MACHINE_KINDS: Final[frozenset[str]] = frozenset(
    {PrincipalKind.AGENT.value, PrincipalKind.SERVICE.value, PrincipalKind.RUNNER.value}
)


def _who_may_approve(level: str, relation: Relation, stricter: Stricter) -> str:
    """The roles the approve rule lets approve, in words: the lowest one and every higher one."""
    return roles_in_words(roles_that_may_approve(level, relation=relation, stricter=stricter))


#: What the people the approve rule allows may do, for each decision of a refusal text.
_MAY_DECIDE: Final[dict[str, str]] = {
    "approve": "approve it",
    "reject": "approve or reject it",
    "turn down": "approve it or turn it down",
}


def approve_rule_refusal(
    level: str, relation: Relation, stricter: Stricter, rule: str, *, decision: str = "approve"
) -> str:
    """The refusal text of the approve rule: it names the rule and the role that may approve.

    *decision* is ``approve``, ``reject`` for a reject of a waiting
    request, or ``turn down`` for a pending run approval: the same rule
    decides who may do it.
    """
    whose = "your own" if relation in _OWN_RELATIONS else "this"
    may = _MAY_DECIDE.get(decision, "approve it")
    why = ""
    if stricter.not_readable_in:
        why = (
            f"The stored policy of {stricter.not_readable_in} cannot be read, so every call "
            "waits until a Platform Admin has stored the policy again. "
        )
    return (
        f"{why}You cannot {decision} {whose} {level} change (rule {rule}). Only "
        f"{_who_may_approve(level, relation, stricter)} may {may}. They find it on the "
        "Approvals page of the web interface."
    )


def is_self_approval(sub: str, request: ApprovalRequest) -> bool:
    """True when *sub* approving *request* counts as an own change.

    *sub* is the requester, or one of the people behind the agent, service
    or runner login that asked (``request.people_behind``).
    """
    return same_login(request.principal_sub, sub) or is_person_behind(sub, request.people_behind)


def _behind_audit_fields(sub: str, request: ApprovalRequest) -> dict[str, Any]:
    """``approver_behind_requester`` and its reasons, when *sub* is behind the requester."""
    whys = whys_of(sub, request.people_behind)
    if not whys:
        return {}
    return {"approver_behind_requester": True, "approver_behind_why": whys}


def _person_of(
    operator: Operator, *, relation: Relation, change_is_for_them: bool
) -> DecidingPerson:
    """*operator* as the values the checks of who may decide read.

    The Platform Admin mark counts only for a person in a chosen tenant
    whose role there is ``Platform Admin``, as for the rights checks.
    """
    role = approver_role(operator)
    return DecidingPerson(
        role=role,
        relation=relation,
        platform_admin=role == "Platform Admin"
        and operator.tenant_chosen
        and is_human_principal(operator),
        web_console=operator.web_session,
        change_is_for_them=change_is_for_them,
        principal_kind=operator.principal_kind.value,
        approver=operator.approver,
        tenant_chosen=operator.tenant_chosen,
        sub=operator.sub,
        role_label=operator.tenant_role.value,
    )


def deciding_person(operator: Operator, request: ApprovalRequest) -> DecidingPerson:
    """The person who clicks approve or reject on *request*, as values.

    The relation comes from :func:`approval_relation`, and whether the
    request sets the password of the person's own login from
    :func:`~meho_backplane.operations.grant_approval.change_is_for_login`.
    """
    return _person_of(
        operator,
        relation=approval_relation(operator.sub, request),
        change_is_for_them=change_is_for_login(operator.sub, request),
    )


def second_person(role: Role, request: ApprovalRequest) -> DecidingPerson:
    """A second person with *role* who clicks approve on *request* in the web console.

    The list of who may approve asks :func:`may_decide` with it, once per
    role. A ``Platform Admin`` has the Platform Admin mark.
    """
    return DecidingPerson(
        role=role,
        relation=second_person_relation(request),
        platform_admin=role == "Platform Admin",
        web_console=True,
        change_is_for_them=False,
        principal_kind=PrincipalKind.USER.value,
        approver=False,
        tenant_chosen=True,
        sub="",
        role_label=tenant_role_of(role).value,
    )


def check_may_decide(
    operator: Operator,
    request: ApprovalRequest,
    policy: ApprovePolicy,
    *,
    decision: str = "approve",
) -> ApproveDecision:
    """May *operator* decide *request*? Return why they may, or raise the refusal.

    The door of an approve and a reject of a waiting request, and of the
    "may I approve?" answer the surfaces show
    (:func:`~meho_backplane.operations.approval_rights.approve_right`): it
    turns the login into values (:func:`deciding_person`) and asks
    :func:`may_decide`. A person who may not approve a request may not
    reject it.
    """
    return may_decide(deciding_person(operator, request), request, policy, decision=decision)


def may_decide(
    who: DecidingPerson,
    request: ApprovalRequest,
    policy: ApprovePolicy,
    *,
    decision: str = "approve",
) -> ApproveDecision:
    """May the person *who* decide *request*? Return why they may, or raise the refusal.

    The one function for an approve, a reject and the list of who may
    approve (:func:`~meho_backplane.operations.approval_deciders.deciders_of`).
    It takes values, not a login. The checks, in this order:

    1. A machine login never decides, and a Reader without the
       ``approver`` flag cannot decide (:func:`_check_person_may_decide`).
    2. The role rules that stay next to the approve rule: a change of
       rights inside MEHO only for an Admin or a Platform Admin, in the
       web console
       (:func:`~meho_backplane.operations.grant_approval.check_rights_change_approval`),
       and a change of a login's or group's rights
       (:func:`~meho_backplane.operations.grant_approval.check_grant_approval`).
    3. The one approve rule
       (:func:`~meho_backplane.policy.approve_rule.may_approve`): the
       person's role, the level in force (:func:`approval_risk_level`), the
       relation and the stricter entries of *policy*. A Reader decides
       nothing, also with the ``approver`` flag.
    4. The role floor of the operation (:func:`_check_approver_role_floor`).

    A stored card that is not an object refuses every person first
    (:class:`ApprovalCardUnreadableError`, :data:`CANNOT_TELL`): MEHO
    cannot tell who may decide it.

    *decision* is ``approve`` or ``reject``. It changes only the words of
    a refusal, never the answer. It reads nothing and writes nothing: the
    caller loads *policy* once (:func:`load_approve_policy`).
    """
    if not isinstance(request.proposed_effect, dict):
        raise ApprovalCardUnreadableError(request.id, operator_sub=who.sub, role=who.role_label)
    _check_person_may_decide(who)
    check_rights_change_approval(who, request, policy, decision=decision)
    check_grant_approval(who, request, decision=decision)
    answer = _check_approve_rule(who, request, policy, decision=decision)
    _check_approver_role_floor(who, request, decision=decision)
    return answer


def _check_approve_rule(
    who: DecidingPerson,
    request: ApprovalRequest,
    policy: ApprovePolicy,
    *,
    decision: str = "approve",
) -> ApproveDecision:
    """Ask the one approve rule whether *who* may decide *request*, or raise.

    :func:`~meho_backplane.policy.approve_rule.may_approve` with the
    approver's role, the level in force, the relation and the stricter
    entries of *policy*. The part of :func:`may_decide` after the
    role rules. *decision* is ``approve`` or ``reject``: it sets the words
    of the refusal.
    """
    level = approval_risk_level(request)
    stricter = policy.stricter(request.op_id)
    answer = may_approve(who.role, level, relation=who.relation, stricter=stricter)
    if not answer.yes:
        text = approve_rule_refusal(level, who.relation, stricter, answer.rule, decision=decision)
        if who.relation in _OWN_RELATIONS:
            raise SelfApprovalForbiddenError(
                request.id,
                principal_sub=who.sub,
                reason_text=text,
                behind=who.relation == "own_agent",
                rule=answer.rule,
            )
        raise ApprovalGroupForbiddenError(
            request.id,
            operator_sub=who.sub,
            role=who.role_label,
            safety_level=level,
            reason=text,
            rule=answer.rule,
        )
    return ApproveDecision(answer.rule, who.role, who.relation)


def _approver_is_admin(operator: Operator) -> bool:
    """True when *operator* is a tenant admin or may approve their own change.

    The value of ``approver_may_approve_high_risk`` on the decision row: the
    steps and the run after approval read it to decide whether the approval
    still covers a call whose level rose to ``dangerous``.
    """
    return operator.may_self_approve or operator.effective_tenant_role == TenantRole.TENANT_ADMIN


def _check_approver_role_floor(
    who: DecidingPerson, request: ApprovalRequest, *, decision: str = "approve"
) -> None:
    """Raise :class:`ApprovalRoleFloorError` when the approver is below the op's floor.

    A parked ``targets.register`` or ``topology.*`` write needs the
    ``tenant_admin`` role from the person who runs it
    (:mod:`meho_backplane.operations.role_floors`). Once approved, the
    approver is read as recorded at the decision: the agent's own resume
    and the hosted-run resume do not look at who approved again. So the
    role is checked here, at the decision, before any state change. An operation
    without a floor is not affected. A reject asks it too (*decision* is
    ``reject``), with the same answer.
    """
    denial = role_floor_denial(request.op_id, tenant_role_of(who.role))
    if denial is not None:
        raise ApprovalRoleFloorError(
            request.id,
            operator_sub=who.sub,
            role=who.role_label,
            denial=denial,
            rule=ROLE_FLOOR_RULE,
            decision=decision,
        )


async def _load_pending(
    session: AsyncSession, request_id: uuid.UUID, operator: Operator
) -> ApprovalRequest:
    """Load the pending row *operator* wants to decide, under a row lock.

    The first steps of an approve and of a reject, in this order: a
    machine login and a ``read_only`` person without the ``approver`` flag
    are refused before anything of the request is read
    (:func:`_check_reviewer_role`) → tenant-scoped load → pending guard.

    The row is loaded ``FOR UPDATE`` (security F12 / #274) so a competing
    approve / reject / expiry serialises on the lock and the loser re-reads
    the committed terminal state (the pending guard then refuses it) rather
    than overwriting a decision.
    """
    with refusal_rule_on_audit_row():
        _check_reviewer_role(operator)
    request = await _load_for_tenant(session, request_id, operator.tenant_id, for_update=True)
    if request.status != ApprovalRequestStatus.PENDING.value:
        raise ApprovalRequestAlreadyDecidedError(request_id, request.status)
    return request


async def _load_pending_for_approval(
    session: AsyncSession,
    request_id: uuid.UUID,
    *,
    operator: Operator,
    params: dict[str, Any] | None,
) -> tuple[ApprovalRequest, ApproveDecision]:
    """Load + validate a row for approval, raising on any precondition failure.

    Runs the full approve precondition ladder in order so callers learn
    the most specific reason first: role gate → tenant-scoped load (under a
    row lock) → pending guard (:func:`_load_pending`) → deadline guard
    (security F12 / #274) →
    the op's check that the change can still run (every person) →
    who may decide (:func:`check_may_decide`, with the stored policy files
    read once): the role rules, the one approve rule and the op's role
    floor → params-hash check (only when
    *params* is supplied) → destructive preview-binding re-verification
    (#3197). Returns the validated pending row and the
    :class:`ApproveDecision` that allowed the approval; the caller flips
    status + writes the decision audit row.

    The deadline guard re-checks ``expires_at`` at
    decision time — an overdue pending request is refused with
    :class:`ApprovalRequestExpiredError` even while the background sweep is
    delayed or failing, so it can never be approved into execution.
    """
    request = await _load_pending(session, request_id, operator)
    if _deadline_has_passed(request, _now(), _resolve_default_ttl()):
        raise ApprovalRequestExpiredError(request_id)
    # A card that is not an object: MEHO cannot tell who may decide; the op's check never reads it.
    if not isinstance(request.proposed_effect, dict):
        raise ApprovalCardUnreadableError(
            request_id, operator_sub=operator.sub, role=operator.tenant_role.value
        )
    # A change that cannot run now is refused for every person (``register_nobody_approves``).
    cannot_run = await stored_call_cannot_run(request)
    if cannot_run is not None:
        raise RightsChangeApprovalError(
            request_id,
            operator_sub=operator.sub,
            role=operator.tenant_role.value,
            reason=cannot_run,
        )
    policy = await load_approve_policy(operator.tenant_id, session)
    with refusal_rule_on_audit_row():
        decision = check_may_decide(operator, request, policy)
    if params is not None and not params_hash_matches(params, request.params_hash):
        raise ParamsMismatchError(request_id)
    _check_destructive_preview_binding(request)
    return request, decision


def _check_destructive_preview_binding(request: ApprovalRequest) -> None:
    """Raise :class:`PreviewBindingMissingError` on an unbound destructive request.

    The approve-time half of the preview-result-hash binding (#3197,
    decision requirement 2). Extends the params-hash swap-defence: a
    request whose operation is ``destructive`` by its own row
    (:func:`registered_level`) must carry a ``preview_hash``. The dispatcher already
    refuses to park one without a *verified* binding, so this is the
    fail-closed re-verification at the decision point — an unbound
    destructive row can never be approved into execution. Non-destructive
    requests are unaffected (they legitimately carry no binding). A card with
    no ``registered_level`` is read by its ``safety_level``, the row's level
    of such a card.
    """
    level = registered_level(request) or _request_safety_level(request)
    if level == "destructive" and not request.preview_hash:
        raise PreviewBindingMissingError(request.id)


def registered_level(request: ApprovalRequest) -> str | None:
    """The level of the operation's own row when *request* was made, or ``None``.

    The card holds two levels. ``safety_level`` is the level in force of the
    call: who may approve reads it (:func:`approval_risk_level`).
    ``registered_level`` is the level of the operation's row with the stored
    raises of an edit: the preview binding reads it, here and when the call
    was stored. ``None`` when the card has no ``registered_level`` or is not
    an object.
    """
    card = request.proposed_effect
    level = card.get("registered_level") if isinstance(card, dict) else None
    return level if isinstance(level, str) else None


def _require_operator_tenant(operator: Operator, request: ApprovalRequest) -> None:
    """Refuse a run of *request* for an operator of another tenant.

    Every caller loads the row for the operator's tenant first
    (:func:`_load_for_tenant`). This check makes the run functions refuse a
    row of another tenant on their own, with the same
    :class:`ApprovalNotFoundError` the loader raises, before anything runs.
    """
    if request.tenant_id != operator.tenant_id:
        raise ApprovalNotFoundError(request.id)


async def _load_for_tenant(
    session: AsyncSession,
    request_id: uuid.UUID,
    tenant_id: uuid.UUID,
    *,
    for_update: bool = False,
) -> ApprovalRequest:
    """Load an :class:`ApprovalRequest` by id, enforcing tenant isolation.

    Returns the row if found and owned by *tenant_id*; raises
    :class:`ApprovalNotFoundError` for missing rows or cross-tenant
    access (the two cases are indistinguishable to callers).

    When *for_update* is set the row is loaded ``SELECT ... FOR UPDATE``
    (security F12 / #274): the decision paths (approve / reject) take the
    row lock so a competing approve / reject / expiry serialises on it and
    the loser re-reads the committed terminal state rather than
    overwriting it, yielding exactly one winning transition. The read
    surfaces (``get_request`` / ``read_approval_result`` / ``list_pending``)
    leave it unset — they must not lock. On SQLite (the unit-suite driver)
    ``FOR UPDATE`` is a silent no-op; the concurrency guarantee is proven
    against Postgres in the integration suite.
    """
    row = await session.get(ApprovalRequest, request_id, with_for_update=for_update)
    if row is None or row.tenant_id != tenant_id:
        raise ApprovalNotFoundError(request_id)
    return row


# ---------------------------------------------------------------------------
# G11.2-T5 (#818) read helpers for the operator surfaces (REST GET /{id},
# MCP `meho_approvals_list` / `.get`, CLI `meho approvals list / show`).
# ---------------------------------------------------------------------------


#: Sort order of an approval list (#3596): ``"newest"`` is ``created_at``
#: descending (the long-standing default), ``"oldest"`` is ascending.
ApprovalListOrder = Literal["oldest", "newest"]


async def list_pending(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    status: str | None = "pending",
    work_ref: str | None = None,
    limit: int = 50,
    offset: int = 0,
    order: ApprovalListOrder = "newest",
    after: ApprovalRequest | None = None,
) -> list[ApprovalRequest]:
    """Page through approval requests in *tenant_id*.

    G11.2-T5 (#818) read substrate. ``status=None`` returns every state;
    ``status="pending"`` (the default for the operator UX) returns only
    requests awaiting a decision. ``work_ref`` (work_ref I2-T1 #1659),
    when supplied, narrows to requests authorised by that exact external
    change ticket (``"gh:evoila/meho#1"``); ``None`` applies no work_ref
    filter. Tenant-isolated by the WHERE clause — cross-tenant ids are
    invisible.

    ``order`` (#3596) picks the sort: ``"newest"`` (default) lists the
    newest request first; ``"oldest"`` lists the oldest first, which is the
    order a chain of requests under one change ticket was sent in. The
    oldest-first order breaks ties on ``id`` so it matches the step numbers
    :func:`pending_chain_positions` gives. Both orders break ties on ``id``,
    so pages read one after another (``offset``) never skip or repeat a row.

    ``after`` starts the list right after that row in *order*, instead of
    counting rows with ``offset``. A reader that walks the whole list in
    batches passes the last row of the batch before. Then a request that is
    decided between two batches does not move the rest of the list, so no
    row is skipped.
    """
    stmt = select(ApprovalRequest).where(ApprovalRequest.tenant_id == tenant_id)
    if status is not None:
        stmt = stmt.where(ApprovalRequest.status == status)
    if work_ref is not None:
        stmt = stmt.where(ApprovalRequest.work_ref.in_(work_ref_filter_values(work_ref)))
    if after is not None:
        if order == "oldest":
            stmt = stmt.where(
                or_(
                    ApprovalRequest.created_at > after.created_at,
                    and_(
                        ApprovalRequest.created_at == after.created_at,
                        ApprovalRequest.id > after.id,
                    ),
                )
            )
        else:
            stmt = stmt.where(
                or_(
                    ApprovalRequest.created_at < after.created_at,
                    and_(
                        ApprovalRequest.created_at == after.created_at,
                        ApprovalRequest.id < after.id,
                    ),
                )
            )
    if order == "oldest":
        stmt = stmt.order_by(ApprovalRequest.created_at.asc(), ApprovalRequest.id.asc())
    else:
        stmt = stmt.order_by(ApprovalRequest.created_at.desc(), ApprovalRequest.id.desc())
    stmt = stmt.limit(limit).offset(offset)
    result = await session.execute(stmt)
    return list(result.scalars().all())


async def count_pending(session: AsyncSession, *, tenant_id: uuid.UUID) -> int:
    """How many requests of *tenant_id* wait for a decision.

    Every pending row of the tenant, the rows :func:`list_pending` reads
    with ``status="pending"``, without a page limit. Cross-tenant rows are
    not counted.
    """
    stmt = (
        select(func.count())
        .select_from(ApprovalRequest)
        .where(
            ApprovalRequest.tenant_id == tenant_id,
            ApprovalRequest.status == ApprovalRequestStatus.PENDING.value,
        )
    )
    return int((await session.execute(stmt)).scalar_one())


@dataclass(frozen=True)
class ChainPosition:
    """Where one pending request sits in its change-ticket group (#3596).

    ``step`` is 1 for the oldest pending request of the group; ``total`` is
    how many requests of the group still wait for a decision.
    """

    work_ref: str
    step: int
    total: int


async def pending_chain_positions(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    work_ref: str | None = None,
) -> dict[uuid.UUID, ChainPosition]:
    """Number the pending requests of each multi-request change ticket (#3596).

    Requests sent under one ``work_ref`` are often steps of one chain: a
    later step needs an earlier one to have run. This reads every pending
    request of *tenant_id* that has a ``work_ref`` (only that ``work_ref``
    when one is given), groups them by ``work_ref``, and numbers each group
    oldest first. Only groups with two or more pending requests are
    returned; a lone request has no order to show. The numbers count
    pending requests only, so step 1 is always the oldest request that
    still waits. Tenant-isolated by the WHERE clause.

    With *work_ref*, every row the filter matches is one group, keyed by
    *work_ref*. The filter matches the cleaned id and the text as typed
    (:func:`work_ref_filter_values`), so rows of one ticket stored in two
    forms get one numbering, the same rows the filtered list shows.
    """
    stmt = (
        select(ApprovalRequest.id, ApprovalRequest.work_ref)
        .where(
            ApprovalRequest.tenant_id == tenant_id,
            ApprovalRequest.status == ApprovalRequestStatus.PENDING.value,
            ApprovalRequest.work_ref.is_not(None),
        )
        .order_by(ApprovalRequest.created_at.asc(), ApprovalRequest.id.asc())
    )
    if work_ref is not None:
        stmt = stmt.where(ApprovalRequest.work_ref.in_(work_ref_filter_values(work_ref)))
    groups: dict[str, list[uuid.UUID]] = {}
    for request_id, ref in (await session.execute(stmt)).all():
        groups.setdefault(ref if work_ref is None else work_ref, []).append(request_id)
    positions: dict[uuid.UUID, ChainPosition] = {}
    for ref, ids in groups.items():
        if len(ids) < 2:
            continue
        for step, request_id in enumerate(ids, start=1):
            positions[request_id] = ChainPosition(work_ref=ref, step=step, total=len(ids))
    return positions


async def get_request(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    request_id: uuid.UUID,
) -> ApprovalRequest:
    """Fetch one approval request by id, tenant-isolated.

    G11.2-T5 (#818) — drives ``GET /api/v1/approvals/{id}``,
    ``meho_approvals_get``, and ``meho approvals show``. Raises
    :class:`ApprovalNotFoundError` for missing rows or cross-tenant
    access (indistinguishable to the caller).
    """
    return await _load_for_tenant(session, request_id, tenant_id)


async def get_decision_delegation(
    session: AsyncSession, request: ApprovalRequest
) -> Delegation | None:
    """Read the delegation block off *request*'s decision audit row (#3692).

    The block lives only on the ``approval.decision`` audit row's payload
    (no column), so the single-request read views load it from there.
    Returns ``None`` for an undecided or expired request, for an ordinary
    decision, or when the stored block is not the expected shape
    (fail-open: the view just omits it).
    """
    if request.status not in (
        ApprovalRequestStatus.APPROVED.value,
        ApprovalRequestStatus.REJECTED.value,
    ):
        return None
    stmt = select(AuditLog.payload).where(
        AuditLog.tenant_id == request.tenant_id,
        AuditLog.path == "approval.decision",
        AuditLog.payload["approval_request_id"].as_string() == str(request.id),
    )
    if request.request_audit_id is not None:
        # Indexed narrowing: decision rows parent-link to the request row.
        stmt = stmt.where(AuditLog.parent_audit_id == request.request_audit_id)
    for payload in (await session.execute(stmt)).scalars():
        block = payload.get("delegation") if isinstance(payload, dict) else None
        if not isinstance(block, dict):
            continue
        refs = block.get("refs")
        return Delegation(
            instructed_by=str(block.get("instructed_by", "")),
            instruction=str(block.get("instruction", "")),
            refs=tuple(str(ref) for ref in refs) if isinstance(refs, list) else (),
        )
    return None


async def read_approval_result(
    session: AsyncSession,
    *,
    operator: Operator,
    request_id: uuid.UUID,
) -> ApprovalRequest:
    """Load a request for its owner + write the ``approval.result`` audit row (#3209).

    The principal-scoped result-retrieval surface behind
    ``GET /api/v1/approvals/{id}/result``. Two gates, in order:

    1. **Tenant isolation** via :func:`get_request` — a cross-tenant or
       missing id both raise :class:`ApprovalNotFoundError` (→ 404), so the
       existence of another tenant's request never leaks.
    2. **Principal scope** — only the request's owner
       (``operator.sub == request.principal_sub``, the party that parked the
       op) may read the re-dispatch result. Any other principal, operator role
       or not, gets :class:`ResultAccessForbiddenError` (→ 403). The result is
       otherwise visible only in the approver's inline response, so this is the
       surface that lets the *originating* consumer retrieve it.

    Writes one synchronous ``approval.result`` audit row (``method='APPROVAL'``,
    ``status_code=200``) in the caller's transaction before returning — the
    result surfacing is an auditable data egress (v0.1-spec §6), so the read
    leaves a ledger row like every other governed access, anchored in the
    request's replay subtree (#2086). The row records the request ``status``
    and whether a result was present (``resume_result_present``) so a
    poll-until-ready read pattern is visible on the ledger without the payload
    ever landing on it. The caller owns the commit.
    """
    request = await get_request(session, tenant_id=operator.tenant_id, request_id=request_id)
    if operator.sub != request.principal_sub:
        raise ResultAccessForbiddenError(request_id=request_id, principal_sub=operator.sub)
    await _write_audit_row(
        session,
        audit_id=uuid.uuid4(),
        event_class=AuditEventClass.LEGACY_REQUEST,
        operator=operator,
        request=request,
        path="approval.result",
        status_code=_DECISION_STATUS_CODE_APPROVED,
        duration_ms=0.0,
        extra_payload={
            "status": request.status,
            "resume_result_present": request.resume_result is not None,
        },
    )
    return request


# ---------------------------------------------------------------------------
# #3027 add-on step events for approval lifecycle steps.
# ---------------------------------------------------------------------------


async def record_approval_step_event(
    *,
    tenant_id: uuid.UUID,
    request: ApprovalRequest,
    decision: str,
    audit_id: uuid.UUID,
) -> None:
    """Record an approval lifecycle step for the paired add-on that asked for it.

    *decision* is one of ``"pending"`` (creation), ``"approved"``,
    ``"rejected"``, ``"expired"`` (sweeper-driven), or ``"withdrawn"``
    (the sender took it back, #4987). The event kind is
    ``approval.<decision>``.

    #3027 step-event push: the outcome is durably recorded for the paired
    add-on that **requested** the approval (matched by
    ``request.principal_sub`` — the requester's ``sub``, constant across
    the request's lifecycle, so every decision routes to the same add-on
    regardless of who decided it). The record is a self-contained
    fail-open commit; a no-op when the requester is not a paired add-on.

    No Broadcast event is published (#3758). The stored approval row is
    what waiters, the approvals bell and the console read.

    It also starts the push messages to the browsers of the people who may
    approve the request (:func:`~meho_backplane.web_push.send.notify_approval_step`).
    Every caller runs this after its commit, so a message never goes out
    for a request whose audit row did not commit.

    An ``approved`` event also carries ``reviewed_by`` (who approved),
    ``self_approved`` and, when :func:`approve_request` set it,
    ``approval_rule`` (#3328) -- the same fields as the
    ``approval.decision`` audit row. An ``approved`` or ``rejected`` event
    of a decision by the robot login of test mode carries
    ``test_mode_robot: true``.

    A ``pending`` event of a request that shares its ``work_ref`` with
    other pending requests also carries ``chain_step`` / ``chain_total``
    (#3596): "this is step k of N waiting under this change ticket".
    """
    from meho_backplane.operations.addon_step_events import AddonStepEventService
    from meho_backplane.web_push.send import notify_approval_step

    # Push messages to the people who may approve (web_push/send.py). It
    # only starts a background task, so it never slows the caller, and
    # never raises.
    notify_approval_step(tenant_id=tenant_id, request=request, decision=decision)
    payload: dict[str, object] = {
        "approval_request_id": str(request.id),
        "decision": decision,
        "connector_id": request.connector_id,
        "approval_op_id": request.op_id,
        "work_ref": request.work_ref,
    }
    if decision == "approved":
        payload["reviewed_by"] = request.reviewed_by
        reviewer = request.reviewed_by
        payload["self_approved"] = reviewer is not None and is_self_approval(reviewer, request)
        rule = getattr(request, "_approval_rule", None)
        if rule is not None:
            payload["approval_rule"] = str(rule)
    if decision in ("approved", "rejected") and getattr(request, "_test_mode_robot", False):
        payload["test_mode_robot"] = True
    if decision == "pending" and request.work_ref is not None:
        position = await _chain_position_fail_open(tenant_id, request)
        if position is not None:
            payload["chain_step"] = position.step
            payload["chain_total"] = position.total
    await AddonStepEventService().record_if_owned_committed(
        tenant_id=tenant_id,
        owner_principal_sub=request.principal_sub,
        event_kind=f"approval.{decision}",
        work_ref=request.work_ref,
        audit_id=audit_id,
        payload=payload,
    )


async def _chain_position_fail_open(
    tenant_id: uuid.UUID, request: ApprovalRequest
) -> ChainPosition | None:
    """Return *request*'s step in its change-ticket group, or ``None`` (#3596).

    Fail-open like the step event itself: a read error only drops the
    step number from the event.
    """
    from meho_backplane.db.engine import get_sessionmaker

    try:
        async with get_sessionmaker()() as session:
            positions = await pending_chain_positions(
                session, tenant_id=tenant_id, work_ref=request.work_ref
            )
    except Exception:
        _log().exception("approval_chain_position_failed", approval_request_id=str(request.id))
        return None
    return positions.get(request.id)
