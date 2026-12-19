# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size — pre-existing >600-line approvals REST
# surface; #3290 adds one optional response field, not a split.

"""``/api/v1/approvals/*`` — approval queue REST surface.

Initiative #803 (G11.2 Agent permission model), Task #817 (T4). Three
routes that let operators review, approve, or reject durable
:class:`~meho_backplane.db.models.ApprovalRequest` rows written by the
dispatcher when a ``requires_approval`` op is dispatched.

Route inventory
---------------

* ``GET /api/v1/approvals`` — list pending requests for the operator's
  tenant. Optional ``?status=`` filter (default ``pending``) and
  ``?order=oldest|newest`` sort (default ``newest``). Access:
  approvals-plane (see below).
* ``GET /api/v1/approvals/{request_id}/script?page=N`` — one page (64 KiB) of
  the script of a waiting ``linux.script.run`` request. Access:
  approvals-plane, same as ``GET /{request_id}``.
* ``POST /api/v1/approvals/{request_id}/approve`` — approve a pending
  request and re-dispatch the original call with the original params.
  Body: :class:`ApproveRequestBody` (``params`` dict + optional
  ``reason`` string). Access: approvals-plane.
* ``POST /api/v1/approvals/{request_id}/reject`` — reject a pending
  request; the original dispatch is not executed. Body:
  :class:`RejectRequestBody` (optional ``reason`` string). Access:
  approvals-plane.
* ``POST /api/v1/approvals/{request_id}/withdraw`` — the sender takes
  back its own pending request (#4987). Not a decision. Body:
  :class:`WithdrawRequestBody` (optional ``reason``). Access: any
  authenticated principal, but only the sender of the request.
* ``POST /api/v1/approvals/{request_id}/rerun`` — the requester runs an
  approved request again after its run failed, with no new approval when
  nothing changed (#5417). Body: :class:`RerunRequestBody` (optional
  ``params``). Access: any authenticated principal, but only the requester.

Access model — approve-only, decoupled from dispatch (#3243)
------------------------------------------------------------

Every route above (plus ``/{id}`` show and ``/{id}/decide``) is gated by
:func:`~meho_backplane.auth.rbac.require_approvals_access`, which admits a
principal that is **either** ``operator``-or-higher on the linear tenant
role lattice (``operator`` and ``tenant_admin`` retain access unchanged)
**or** carries the orthogonal ``approver`` capability
(``Operator.approver``). This keeps the *decide* right apart from the
*dispatch* right: a principal with the flag may decide here but is denied
``POST /api/v1/operations/call`` unless its role is ``operator`` or higher.
MEHO does not set the flag from a token claim, and no role gives it today,
so no ``read_only`` approver can be set up yet. The
``sub``-keyed self-approval refusal (#1401) is unchanged — an approver
still cannot approve a request it parked. The principal-scoped
``GET /{id}/result`` read (#3209) is deliberately **not** on this gate: it
uses ``verify_jwt_and_bind`` and enforces request ownership, so an
approve-only principal that did not park the op cannot read its result.

Tenant scoping
--------------

Every route derives ``tenant_id`` from the JWT-validated
:class:`~meho_backplane.auth.operator.Operator`; cross-tenant access to
an approval request is indistinguishable from a missing request (404).

Audit trail
-----------

:func:`~meho_backplane.operations.approval_queue.approve_request` and
:func:`~meho_backplane.operations.approval_queue.reject_request` write
their "decision" audit rows synchronously inside the same transaction as
the row update. The routes commit only after the audit row flushes, so
the two always land together.

Resume-then-dispatch
--------------------

After the ``approve`` route commits the decision, it calls
:func:`~meho_backplane.operations.dispatcher.dispatch` with the stored
``connector_id`` / ``op_id`` / ``target_id`` / and the reviewer-supplied
``params``. The re-dispatch result is returned in the response body so
the reviewing operator sees the actual execution outcome.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping
from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from fastapi import status as http_status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from meho_backplane.api.v1._approval_step_limit import CountedFirstRoute, limit_touch_link
from meho_backplane.auth.agent_admission import is_agent_caller
from meho_backplane.auth.approval_sign_in import (
    ApprovalAuth,
    approval_sign_in_auth,
    fresh_sign_in_required,
    touch_required,
)
from meho_backplane.auth.operator import Operator, is_human_principal
from meho_backplane.auth.rbac import (
    HUMAN_ONLY_REST_REMEDIATION,
    ensure_human_principal,
    require_approval_sign_in,
    require_approvals_access,
)
from meho_backplane.auth.role_refusal import RoleRefusedError
from meho_backplane.connectors.linux.script_preview import ScriptPageOutOfRangeError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.operations._preview import (
    BLAST_RADIUS_KEY,
    blast_radius_hidden_for_agent,
    proposed_effect_for_agent,
    without_internal_effect_keys,
    without_person_only_effect_keys,
    without_switched_object_field,
)
from meho_backplane.operations._principal_block_gate import UNAVAILABLE_ERROR_CODE
from meho_backplane.operations.approval_context import (
    ReviewerContext,
    resolve_reviewer_context,
)
from meho_backplane.operations.approval_outcome import resume_outcome
from meho_backplane.operations.approval_outcome_check import (
    OutcomeAlreadyCheckedError,
    OutcomeCheckVerdict,
    OutcomeNotUnknownError,
    OutcomeUnknownReason,
    list_outcome_unknown,
    mark_outcome_checked,
    outcome_check,
)
from meho_backplane.operations.approval_outcome_check import (
    outcome_unknown as outcome_unknown_of,
)
from meho_backplane.operations.approval_presence import start_touch, touch_link_page
from meho_backplane.operations.approval_queue import (
    EXPIRED_REASON_MESSAGES,
    MAX_REASON_LENGTH,
    TOUCH_RISK_LEVELS,
    ApprovalAskerBlockedError,
    ApprovalExpiredReason,
    ApprovalGroupForbiddenError,
    ApprovalListOrder,
    ApprovalNotFoundError,
    ApprovalRequestAlreadyDecidedError,
    ApprovalRequestExpiredError,
    ApprovalResultState,
    ApprovalRoleFloorError,
    ApprovalSignInTooOldError,
    ApprovalTouchRequiredError,
    DelegatedDecisionForbiddenError,
    DelegatedReasonInvalidError,
    Delegation,
    NonHumanApprovalError,
    ParamsMismatchError,
    PreviewBindingMissingError,
    ResultAccessForbiddenError,
    RightsChangeApprovalError,
    SelfApprovalForbiddenError,
    UnauthorizedApprovalError,
    WithdrawForbiddenError,
    _is_overdue_pending,
    approval_expired_reason,
    approval_result_state,
    approval_risk_level,
    approve_request,
    get_decision_delegation,
    get_request,
    is_self_approval,
    load_approve_policy,
    read_approval_result,
    reader_refusal_rule,
    record_approval_step_event,
    reject_request,
    resume_dispatch_after_approval,
    withdraw_request,
)
from meho_backplane.operations.approval_rerun import (
    RerunForbiddenError,
    RerunNeedsNewApprovalError,
    RerunNotAllowedError,
    RerunParamsRequiredError,
    RerunRevealRefusedError,
    RerunRightsRefusedError,
    RerunRoleTooLowError,
    rerun_failed_request,
)
from meho_backplane.operations.approval_rights import ApproveRight, approve_right
from meho_backplane.operations.approval_script import (
    ApprovalScriptGoneError,
    ApprovalScriptMissingError,
    ApprovalScriptUnreadableError,
    read_script_page,
)
from meho_backplane.operations.approved_reveal import (
    is_write_reveal,
    waits_for_requester,
)
from meho_backplane.operations.effect_sentence import has_effect_sentence
from meho_backplane.operations.grant_approval import is_rights_change
from meho_backplane.operations.operation_run_service import get_operation_run_service
from meho_backplane.operations.people_behind import entries_of, people_behind_line
from meho_backplane.operations.platform_admin_card import card_for_reader
from meho_backplane.operations.role_floors import READER_CHANGE_CODE, reader_change_refusal
from meho_backplane.operations.uncertain_outcome import UNCERTAIN_OUTCOME, envelope_is_uncertain
from meho_backplane.settings import get_settings
from meho_backplane.work_ref import (
    WORK_REF_FILTER_DESCRIPTION,
    WorkRefFilter,
    work_ref_filter_values,
)

__all__ = ["router"]

_log = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/approvals", tags=["approvals"])

#: Module-level Depends closure for the approvals-plane gate -- avoids
#: ruff B008 (call in default-argument position). Admits an
#: ``operator``-or-higher principal **or** one carrying the orthogonal
#: ``approver`` capability (#3243) — decoupling the decide right from the
#: dispatch right. The principal-scoped ``/result`` read (#3209) is
#: deliberately *not* gated here: it uses ``verify_jwt_and_bind`` directly
#: and enforces request ownership, so an approve-only principal that did
#: not park the op still cannot read its result. See
#: :func:`~meho_backplane.auth.rbac.require_approvals_access`.
_require_approvals_access = Depends(require_approvals_access)


async def _require_human_approver(operator: Operator = Depends(verify_jwt_and_bind)) -> Operator:
    """Refuse a machine login on a decision route; the answer names the fixed rule.

    The audit row of the refused attempt names that rule as ``approval_rule``.
    An ``async def``, so the key reaches the audit row.
    """
    if not is_human_principal(operator):
        structlog.contextvars.bind_contextvars(audit_approval_rule=NonHumanApprovalError.rule)
    ensure_human_principal(
        operator,
        remediation=f"{HUMAN_ONLY_REST_REMEDIATION} Rule: {NonHumanApprovalError.rule}.",
    )
    return operator


#: Human-only governance gate. Rejects a non-human
#: ``principal_kind`` (agent / service / runner) before the endpoint runs —
#: the REST half of :mod:`meho_backplane.mcp.human_only`'s policy, so the
#: approval **decision** verbs (approve / reject / decide) are human-only on
#: every transport. Attached only to the decision routes; the read routes
#: (list / show / result) keep ``require_approvals_access`` alone so a
#: service principal's approval bridge can still list the queue.
_require_human = Depends(_require_human_approver)


async def _note_reader_rule(operator: Operator = Depends(verify_jwt_and_bind)) -> None:
    """Name the approve rule on the audit row when a Reader tries to decide.

    The route check refuses a Reader before the approve rule runs
    (:func:`~meho_backplane.auth.rbac.require_approvals_access`). The audit
    row of the attempt still names the rule that refuses a Reader, as
    ``approval_rule``. An ``async def``, so the key reaches the audit row.
    """
    rule = reader_refusal_rule(operator)
    if rule is not None:
        structlog.contextvars.bind_contextvars(audit_approval_rule=rule)


#: The dependencies of the three decision routes (approve, reject, decide).
_DECISION_ROUTE_CHECKS = [_require_human, Depends(_note_reader_rule)]


class _DecisionRoute(CountedFirstRoute):
    """A decision route: these checks and the count of the call run before the body is read."""

    checks_before_count = _DECISION_ROUTE_CHECKS


def _decision_route[E: Callable[..., Any]](path: str, **route: Any) -> Callable[[E], E]:
    """``@router.post`` for a decision route (:class:`_DecisionRoute`).

    A person over ``APPROVAL_DECIDE_LIMIT`` gets 429 whatever the body holds.
    """

    def add(endpoint: E) -> E:
        router.add_api_route(
            path,
            endpoint,
            methods=["POST"],
            dependencies=_DECISION_ROUTE_CHECKS,
            route_class_override=_DecisionRoute,
            **route,
        )
        return endpoint

    return add


#: Approve only: the token must be a person's token of the approval client,
#: else ``401`` ``approval_sign_in_required`` with the RFC 9470 challenge.
#: Nothing else about the sign-in is asked. Reject keeps the human gate alone.
_require_approval_sign_in = Depends(require_approval_sign_in)

#: Decision ``reason`` length bound, the same value the console form uses.
_MAX_REASON_LENGTH = MAX_REASON_LENGTH


# ---------------------------------------------------------------------------
# Request / response models
# ---------------------------------------------------------------------------


class ReviewerContextView(BaseModel):
    """Redacted, human-legible context for judging a parked request (#3353).

    The additive, redaction-safe summary the shared
    :func:`~meho_backplane.operations.approval_context.resolve_reviewer_context`
    resolver produces, carried on the single-request view so ``meho
    approvals show`` can render a name instead of a GUID and a resolved
    subject instead of an unresolved ``{vm}``. Every field fails open to
    ``None`` (the CLI keeps the raw id it already had); the object carries
    **identity fields only** -- never a raw param, body, or secret value.
    The console modal renders from the same resolver, so the two surfaces
    never drift. Populated on ``GET /{id}`` only; the list view omits it.
    """

    model_config = ConfigDict(frozen=True)

    #: Resolved target display name, or ``None`` (keep the ``target_id`` GUID).
    target_name: str | None = None
    #: Target product family (e.g. ``vmware``), when the name resolved.
    target_product: str | None = None
    #: Operator-asserted target version (e.g. ``9.0``), when recorded.
    target_version: str | None = None
    #: Resolved subject for a path-variable op, e.g. ``web-01 (vm-1042)``.
    subject: str | None = None
    #: Op id of the composite that fanned out this child park (#3348 lineage).
    parent_composite_op_id: str | None = None
    #: The preview's blast-radius block, when a preview produced one.
    blast_radius: dict[str, Any] | None = None
    #: Redacted plain-language "what will happen" sentence.
    summary: str | None = None


class DelegationView(BaseModel):
    """Who told the approver to decide, read off the decision audit row (#3692).

    Present only when the decision ``reason`` ended with the
    ``Instructed-by:`` / ``Instruction:`` / ``Refs:`` trailer block. The
    approver is still ``reviewed_by``; ``instructed_by`` is the other human
    whose written instruction they acted on.
    """

    model_config = ConfigDict(frozen=True)

    instructed_by: str
    instruction: str
    refs: list[str]


class ApprovalResumeOutcomeView(BaseModel):
    """What happened when an approved request ran (#3543).

    A summary read off the stored result envelope. The result body and the
    free-text error stay on the owner-only ``/result`` read.
    """

    model_config = ConfigDict(frozen=True)

    #: When MEHO started the run of the approved operation.
    resumed_at: str | None
    #: ``status`` of the run's result: ``ok``, ``error``, ``denied``, ...
    #: ``None`` while the run has no stored result.
    result_status: str | None
    #: Error code of a failed run (for example ``connector_error``).
    error_code: str | None
    #: Id of the audit row the run wrote. Open it with ``meho audit show``.
    audit_id: uuid.UUID | None
    #: The next step a failed multi-step operation names, written by MEHO
    #: (#5377), for example "The VM waits on question _vmx1: ...". ``None``
    #: for any other run, and always for an operation in a secret class.
    guidance: str | None
    #: ``uncertain`` when MEHO does not know if the change happened (#5025):
    #: do not run it again, check the target first. ``None`` for any other
    #: run. Additive.
    execution_outcome: str | None = None
    #: Exit code of a finished command or script (for example
    #: ``linux.script.run``). ``result_status`` can be ``ok`` (MEHO ran it)
    #: while this is not 0 (the script failed). ``None`` when the result has
    #: no exit code. Additive.
    exit_code: int | None = None


class OutcomeUnknownView(BaseModel):
    """Why an approved request is on the "outcome unknown" list (#5026)."""

    model_config = ConfigDict(frozen=True)

    #: ``uncertain`` (the stored result says MEHO does not know) or
    #: ``started_no_result`` (the run started more than
    #: ``APPROVAL_OUTCOME_UNKNOWN_AFTER_MINUTES`` ago and stored no result).
    reason: OutcomeUnknownReason
    #: What to do: do not run it again, check the target first.
    advice: str
    #: When the latest run started (ISO 8601): the latest re-run, else the
    #: first run (``resume_outcome.resumed_at``). The minutes of the list
    #: count from this time.
    run_started_at: str | None


class OutcomeCheckView(BaseModel):
    """What a person recorded after they checked the target (#5026)."""

    model_config = ConfigDict(frozen=True)

    #: ``happened`` or ``did_not_happen``.
    verdict: OutcomeCheckVerdict
    #: What the person checked.
    note: str
    checked_by: str
    #: Display name of the person, or ``None`` when the token had no name.
    checked_by_name: str | None
    checked_at: str


class OutcomeCheckRequestBody(BaseModel):
    """POST body for ``…/outcome-check`` (#5026)."""

    model_config = ConfigDict(extra="forbid")

    verdict: OutcomeCheckVerdict = Field(
        description="What you found on the target: 'happened' or 'did_not_happen'.",
    )
    note: str = Field(
        min_length=1,
        max_length=_MAX_REASON_LENGTH,
        description="What you checked, in your own words. Stored on the request and the audit row.",
    )


def _is_none(value: object) -> bool:
    return value is None


class PersonBehindView(BaseModel):
    """One person behind the agent, service or runner login that asked."""

    model_config = ConfigDict(frozen=True)

    sub: str
    #: The person's name from MEHO's records, or ``None`` when MEHO has none.
    name: str | None = None
    #: Why the person counts, as a code: ``registered``, ``owns``,
    #: ``agent_definition``, ``changed_agent_definition``, ``gave_grant``,
    #: ``made_schedule``, ``made_event_source``, ``started_run`` or
    #: ``handed_over_run``.
    why: str
    #: The same reason in words, for example ``Set up by``.
    why_text: str


class ApprovalScriptPageView(BaseModel):
    """One page of the script of a waiting ``linux.script.run`` request."""

    model_config = ConfigDict(frozen=True)

    approval_request_id: uuid.UUID
    #: The page number, from 1.
    page: int
    #: How many pages the script has.
    pages: int
    #: The script text of this page. Values that look like secrets are hidden.
    #: ``None`` when MEHO could not check the script for them.
    script: str | None = None
    #: The size of the whole script in UTF-8 bytes.
    script_bytes: int
    #: SHA-256 of the whole script. The same on every page. Left out when
    #: values were hidden.
    script_sha256: str | None = None
    script_values_hidden: bool = False
    script_unavailable: str | None = None


class ApprovalRequestView(BaseModel):
    """Read-only view of an :class:`~meho_backplane.db.models.ApprovalRequest`."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    tenant_id: uuid.UUID
    run_id: uuid.UUID | None
    principal_sub: str
    principal_act: str | None
    #: Requester display name, resolved alongside ``principal_sub`` (#3300).
    #: ``None`` when the parking token carried no ``name`` claim -- the
    #: surface fails open to the ``principal_sub`` GUID. Additive; a client
    #: that ignores it is unaffected.
    principal_name: str | None = None
    #: The requester's principal kind: ``user`` for a person, ``agent`` /
    #: ``service`` / ``runner`` for a machine login (#3885). The console and
    #: the CLI mark a machine requester with it. ``None`` on a request made
    #: before MEHO saved it. Additive.
    principal_kind: str | None = None
    #: The people behind the agent, service or runner login that asked
    #: (who set it up, changed it, gave its grants, made its schedules or
    #: started its run). They count as the requester. Left out of the
    #: answer for a person's request, and when an agent, service or runner
    #: login reads the request. Additive.
    people_behind: list[PersonBehindView] | None = Field(default=None, exclude_if=_is_none)
    #: ``False`` when a machine login asked and MEHO knows nobody behind it:
    #: then only an Admin may approve. Left out of the answer for a
    #: person's request, and when an agent, service or runner login reads
    #: it. Additive.
    people_behind_known: bool | None = Field(default=None, exclude_if=_is_none)
    op_id: str
    connector_id: str
    target_id: uuid.UUID | None
    params_hash: str
    #: Preview-result-hash binding (#3197) stored at park time (#3486). Lets a
    #: client match a request to the destructive row it previewed. ``None``
    #: for a non-destructive request. Additive.
    preview_hash: str | None = None
    proposed_effect: dict[str, Any]
    #: The requester asked for the hidden values of the answer
    #: (``reveal_secret: true``). When ``True``, the run happens when the
    #: requester fetches the value, and that fetch returns the secret values.
    #: Read off the row. Additive.
    reveal_secret: bool = False
    #: ``True`` for every request with ``reveal_secret``: a read that shows
    #: secret values, or an operation that creates a credential. Approving it
    #: runs nothing: it runs only when the person who asked gets the value.
    #: A client that lost the answer to its approve reads this instead of
    #: waiting for a run. Additive.
    waits_for_requester: bool = False
    #: ``True`` when such a request also changes something when it runs
    #: (for example it creates a token). Only an operation that only reads
    #: (class ``read`` or ``credential_read``) gives ``False``; every other
    #: class gives ``True``. Until the person who asked gets the value, the
    #: change has not happened, so an approve in order stops at it. Additive.
    reveal_changes_something: bool = False
    status: ApprovalRequestStatus
    #: Run phase of an approved request (#3486): ``not_started`` /
    #: ``started`` / ``executed`` / ``failed`` / ``uncertain`` (#5025, MEHO
    #: does not know if the change happened). ``None`` unless ``status`` is
    #: ``approved``. Read off the row; ``status`` keeps its four values.
    #: Additive; a client that ignores it is unaffected.
    result_state: ApprovalResultState | None = None
    #: Run summary of an approved request (#3543): start time, result
    #: status, error code and the run's audit id. ``None`` until the run
    #: starts, and for a request that is not ``approved``. Additive.
    resume_outcome: ApprovalResumeOutcomeView | None = None
    #: Set when the request is on the "outcome unknown" list (#5026): why,
    #: and what to check. ``None`` for every other request. Additive.
    outcome_unknown: OutcomeUnknownView | None = None
    #: What a person recorded after they checked the target (#5026). The
    #: stored result and ``result_state`` stay as they were. ``None`` until
    #: someone marks the request as checked. Additive.
    outcome_check: OutcomeCheckView | None = None
    #: Why an ``expired`` request expired (#5030): ``deadline_passed`` or
    #: ``release_changed`` (MEHO was updated while it waited). ``None``
    #: unless ``status`` is ``expired``. Read off the row. Additive.
    expired_reason: ApprovalExpiredReason | None = None
    #: What the requester reads for ``expired_reason``, with the advice to
    #: ask again (#5030). ``None`` unless ``status`` is ``expired``.
    expired_message: str | None = None
    #: The MEHO release the request was made under (#5030): the commit
    #: hash, plus the chart version when set. ``None`` for a request saved
    #: before MEHO recorded it, or made by a build with no release identity.
    release_id: str | None = None
    reviewed_by: str | None
    #: Reviewer display name, resolved alongside ``reviewed_by`` (#3300).
    #: ``None`` before a decision or when the deciding token carried no
    #: ``name`` claim (fail-open to the ``reviewed_by`` GUID). Additive.
    reviewed_by_name: str | None = None
    decided_at: str | None
    #: When the sender withdrew the request (#4987). ``None`` unless
    #: ``status`` is ``withdrawn``. A withdrawal is not a decision, so
    #: ``reviewed_by`` and ``decided_at`` stay ``None``. Additive.
    withdrawn_at: str | None = None
    #: The sender's reason for the withdrawal, or ``None``. Additive.
    withdraw_reason: str | None = None
    created_at: str
    expires_at: str | None
    work_ref: str | None
    #: The session that parked the request: an agent run, an MCP session, or
    #: the ``meho login`` session of a CLI call. ``None`` when the call had
    #: none. Additive; a client that ignores it is unaffected.
    agent_session_id: uuid.UUID | None = None
    #: Redacted reviewer context (#3353): resolved target name + product/
    #: version, the concrete subject of a path-variable op, the parent
    #: composite op for a child park, a blast-radius summary, and a
    #: plain-language "what will happen" sentence. ``None`` on the list view
    #: (resolution is single-request only) and on any surface that predates
    #: this field. Additive; a client that ignores it is unaffected.
    reviewer_context: ReviewerContextView | None = None
    #: Delegated-decision block (#3692) from the decision audit row:
    #: who instructed the approver, their words, and the refs. ``None`` on
    #: the list view, before a decision, and for an ordinary decision.
    delegation: DelegationView | None = None
    #: Whether the caller may approve this request (#3329), worked out by
    #: the server with the same checks as the approve. ``False`` for a
    #: request that is not pending. ``None`` on the withdraw answer.
    #: Additive; a client that ignores it is unaffected.
    may_approve: bool | None = None
    #: Why the caller may or may not approve (#3329): ``ok``,
    #: ``own_change``, ``wrong_group``, ``role_too_low``, ``rights_change``,
    #: ``no_approval_access``, ``not_a_person``, ``not_pending`` or
    #: ``policy_not_readable`` (a stored part of the policy cannot be read;
    #: only a Platform Admin may approve). With
    #: ``may_approve`` true, ``own_change`` means a self-approval is
    #: allowed. ``None`` when ``may_approve`` is ``None``.
    may_approve_reason: str | None = None
    #: This is a change of rights: only an admin approves it, in the web console.
    rights_change: bool = False


class ApprovalResultView(BaseModel):
    """Principal-scoped view of an approved dispatch's result (#3209).

    The response body of ``GET /api/v1/approvals/{id}/result``. Surfaces the
    reduced / handle-shaped :class:`~meho_backplane.connectors.schemas.OperationResult`
    envelope the backplane produced when it re-dispatched the approved op, so
    the **originating** consumer that parked a non-idempotent op (VCF
    ``bringup.start``) can resume by poll instead of a second submit. ``result``
    is ``None`` until the winning resumer captures it — a ``pending`` /
    ``rejected`` / ``expired`` request, or an ``approved`` one whose resume has
    not landed yet — so a consumer polls until ``status == "approved"`` and
    ``result`` is populated. A set-shaped payload rides a JSONFlux ``handle``
    inside ``result`` (v0.1-spec §4), never a raw body.
    """

    model_config = ConfigDict(frozen=True)

    approval_request_id: uuid.UUID
    status: ApprovalRequestStatus
    resumed: bool
    reviewed_by: str | None
    decided_at: str | None
    result: dict[str, Any] | None


class ApproveRequestBody(BaseModel):
    """POST body for ``…/approve``."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    params: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "The original dispatch params, unchanged. The hash must match "
            "the stored params_hash on the approval request."
        ),
    )
    reason: str = Field(
        default="",
        max_length=_MAX_REASON_LENGTH,
        description=(
            "Optional human-readable approval reason (recorded in the audit row). "
            "End it with Instructed-by: / Instruction: / Refs: lines when "
            "another human instructed this decision."
        ),
    )
    async_: bool = Field(
        default=False,
        alias="async",
        description=(
            "Async governed dispatch (#3079). When true, the decision is "
            "still recorded synchronously, but the resumed op is dispatched "
            "on a background task and the route returns HTTP 202 + a durable "
            "run handle immediately instead of blocking for the resumed op's "
            "full duration. Poll / cancel via "
            "``/api/v1/operations/runs/{handle}``. Default false — the "
            "response is byte-identical to the pre-#3079 inline resume."
        ),
    )


class RejectRequestBody(BaseModel):
    """POST body for ``…/reject``."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(
        default="",
        max_length=_MAX_REASON_LENGTH,
        description=(
            "Optional human-readable rejection reason (recorded in the audit row). "
            "End it with Instructed-by: / Instruction: / Refs: lines when "
            "another human instructed this decision."
        ),
    )


class WithdrawRequestBody(BaseModel):
    """POST body for ``…/withdraw`` (#4987)."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(
        default="",
        max_length=_MAX_REASON_LENGTH,
        description="Optional reason why the sender takes the request back.",
    )


class ApproveResponseBody(BaseModel):
    """Response for a successful approve + re-dispatch.

    ``dispatch_next_step`` is ``extras.next_step`` of the run answer: what
    happens next when the approve ran nothing (``dispatch_status`` is
    ``waiting_for_requester``). ``None`` when the run answer has none.
    """

    model_config = ConfigDict(frozen=True)

    approval_request_id: uuid.UUID
    decision: str  # "approved"
    dispatch_status: str
    dispatch_op_id: str
    dispatch_result: dict[str, Any] | list[Any] | None
    dispatch_error: str | None
    dispatch_next_step: str | None = None


class RejectResponseBody(BaseModel):
    """Response for a successful rejection."""

    model_config = ConfigDict(frozen=True)

    approval_request_id: uuid.UUID
    decision: str  # "rejected"
    reason: str


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------


def _reads_whole_card(operator: Operator) -> bool:
    """Whether *operator* is a person, who reads the card as stored."""
    return is_human_principal(operator) and not is_agent_caller(operator)


def _reviewer_context_view(ctx: ReviewerContext) -> ReviewerContextView:
    """Project the shared resolver's dataclass onto the REST view (#3353).

    Carries only the fields the CLI does not already read off the top-level
    view (``work_ref`` / ``run_id`` are already there); the console renders
    the whole dataclass directly. Both surfaces derive from the same
    :func:`~meho_backplane.operations.approval_context.resolve_reviewer_context`,
    so they never drift.
    """
    return ReviewerContextView(
        target_name=ctx.target_name,
        target_product=ctx.target_product,
        target_version=ctx.target_version,
        subject=ctx.subject,
        parent_composite_op_id=ctx.parent_composite_op_id,
        blast_radius=ctx.blast_radius,
        summary=ctx.summary,
    )


def _resume_outcome_view(row: ApprovalRequest) -> ApprovalResumeOutcomeView | None:
    """Project the run summary of *row* (#3543), or ``None`` before a run."""
    outcome = resume_outcome(row)
    if outcome is None:
        return None
    return ApprovalResumeOutcomeView(
        resumed_at=outcome.resumed_at,
        result_status=outcome.result_status,
        error_code=outcome.error_code,
        audit_id=outcome.audit_id,
        guidance=outcome.guidance,
        execution_outcome=outcome.execution_outcome,
        exit_code=outcome.exit_code,
    )


def _outcome_unknown_view(row: ApprovalRequest) -> OutcomeUnknownView | None:
    """Why *row* is on the "outcome unknown" list (#5026), or ``None``."""
    unknown = outcome_unknown_of(row)
    if unknown is None:
        return None
    return OutcomeUnknownView(
        reason=unknown.reason, advice=unknown.advice, run_started_at=unknown.run_started_at
    )


def _outcome_check_view(row: ApprovalRequest) -> OutcomeCheckView | None:
    """What a person recorded for *row* (#5026), or ``None``."""
    check = outcome_check(row)
    if check is None:
        return None
    return OutcomeCheckView(
        verdict=check.verdict,
        note=check.note,
        checked_by=check.checked_by,
        checked_by_name=check.checked_by_name,
        checked_at=check.checked_at,
    )


def _next_step_of(dispatch_result: Any) -> str | None:
    """``extras.next_step`` of a run answer, or ``None``."""
    extras = getattr(dispatch_result, "extras", None)
    step = extras.get("next_step") if isinstance(extras, Mapping) else None
    return step if isinstance(step, str) else None


def _execution_outcome(dispatch_result: Any) -> str | None:
    """``uncertain`` when the run's result says MEHO does not know (#5025), else ``None``."""
    envelope = {
        "status": getattr(dispatch_result, "status", None),
        "extras": getattr(dispatch_result, "extras", None),
    }
    return UNCERTAIN_OUTCOME if envelope_is_uncertain(envelope) else None


def _people_behind_fields(row: ApprovalRequest, operator: Operator) -> dict[str, Any]:
    """``people_behind`` and ``people_behind_known`` of *row* for *operator*.

    Only a person reads them: for an agent, service or runner login that
    calls the API, both fields stay ``None`` and the answer leaves them out.
    """
    if not is_human_principal(operator):
        return {}
    if people_behind_line(row.principal_kind, row.people_behind) is None:
        return {}
    people = [
        PersonBehindView(sub=entry.sub, name=entry.name, why=entry.why, why_text=entry.why_text)
        for entry in entries_of(row.people_behind)
    ]
    return {"people_behind": people, "people_behind_known": bool(people)}


#: The ops whose REST card hides person-only fields from a caller that is not
#: a person. Every other op's card comes back as stored, for every caller.
_PERSON_ONLY_REST_CARD_OPS: frozenset[str] = frozenset(
    {"k8s.apply", "linux.file.write", "linux.script.run"}
)


def _proposed_effect_for(operator: Operator, row: ApprovalRequest) -> dict[str, Any]:
    """The ``proposed_effect`` of *row* as *operator* may read it.

    Only for the ops in :data:`_PERSON_ONLY_REST_CARD_OPS` and the ops with
    a text of what the call does
    (:func:`~meho_backplane.operations.effect_sentence.has_effect_sentence`): a person reads
    the full card, as in the console, and an agent, service or runner login
    reads what the MCP approval tools return (:func:`proposed_effect_for_agent`),
    so the ``env`` values of ``linux.script.run``, the file body of
    ``linux.file.write`` and the ``run_commands`` of ``k8s.apply`` stay out. Every other card
    is the stored one, without the person-only keys for a caller that is not
    a person (:func:`without_person_only_effect_keys`), and without its
    ``blast_radius`` block while that caller may not read it
    (:func:`blast_radius_hidden_for_agent`). No caller reads the
    internal keys (:func:`without_internal_effect_keys`). The view of the op
    and the parts that only a platform admin reads shape the card for its
    reader in one step
    (:func:`~meho_backplane.operations.platform_admin_card.card_for_reader`).
    """
    effect = _effect_for_kind(operator, row)
    whole = _reads_whole_card(operator)
    shown: dict[str, Any] = card_for_reader(row.op_id, effect, reader=operator, whole=whole)
    return shown


def _without_blast_radius(effect: dict[str, Any]) -> dict[str, Any]:
    """*effect* without its ``blast_radius`` block, at the top and in the preview."""
    shown = {key: value for key, value in effect.items() if key != BLAST_RADIUS_KEY}
    preview = shown.get("preview")
    if isinstance(preview, dict) and BLAST_RADIUS_KEY in preview:
        shown["preview"] = {key: value for key, value in preview.items() if key != BLAST_RADIUS_KEY}
    return shown


def _effect_for_kind(operator: Operator, row: ApprovalRequest) -> dict[str, Any]:
    """The ``proposed_effect`` of *row* for the kind of login *operator* is."""
    if _reads_whole_card(operator):
        return without_internal_effect_keys(row.proposed_effect)
    if row.op_id not in _PERSON_ONLY_REST_CARD_OPS and not has_effect_sentence(row.op_id):
        stored = without_person_only_effect_keys(row.proposed_effect)
        if blast_radius_hidden_for_agent(row.op_id):
            return _without_blast_radius(stored)
        return stored
    shown = proposed_effect_for_agent(
        row.op_id,
        row.proposed_effect,
        params=row.params,
        connector_id=row.connector_id,
        tenant=str(row.tenant_id),
    )
    return shown if shown is not None else row.proposed_effect


def _view(
    row: ApprovalRequest,
    reviewer_context: ReviewerContextView | None = None,
    delegation: Delegation | None = None,
    right: ApproveRight | None = None,
    *,
    operator: Operator,
) -> ApprovalRequestView:
    """Convert an ORM row to a response view for *operator*.

    *reviewer_context* is the redacted, resolved judging context (#3353),
    supplied only on the single-request path (its resolution runs a few
    tenant-scoped reads); the list view passes ``None`` and the field is
    simply absent there. *delegation* (#3692) is likewise single-request
    only -- it is read off the decision audit row. *right* (#3329) says
    whether the caller may approve the request; list and show pass it.
    *operator* is the caller: the people behind a machine login are shown
    only to a person.
    """
    expired_reason = approval_expired_reason(row)
    return ApprovalRequestView(
        id=row.id,
        tenant_id=row.tenant_id,
        run_id=row.run_id,
        principal_sub=row.principal_sub,
        principal_act=row.principal_act,
        principal_name=row.principal_name,
        principal_kind=row.principal_kind,
        **_people_behind_fields(row, operator),
        op_id=row.op_id,
        connector_id=row.connector_id,
        target_id=row.target_id,
        params_hash=row.params_hash,
        preview_hash=row.preview_hash,
        proposed_effect=_proposed_effect_for(operator, row),
        reveal_secret=bool(row.reveal_secret),
        waits_for_requester=waits_for_requester(row),
        reveal_changes_something=is_write_reveal(row),
        status=ApprovalRequestStatus(row.status),
        result_state=approval_result_state(row),
        resume_outcome=_resume_outcome_view(row),
        outcome_unknown=_outcome_unknown_view(row),
        outcome_check=_outcome_check_view(row),
        expired_reason=expired_reason,
        expired_message=EXPIRED_REASON_MESSAGES[expired_reason] if expired_reason else None,
        release_id=row.release_id,
        reviewed_by=row.reviewed_by,
        reviewed_by_name=row.reviewed_by_name,
        decided_at=row.decided_at.isoformat() if row.decided_at else None,
        withdrawn_at=row.withdrawn_at.isoformat() if row.withdrawn_at else None,
        withdraw_reason=row.withdraw_reason,
        created_at=row.created_at.isoformat(),
        expires_at=row.expires_at.isoformat() if row.expires_at else None,
        work_ref=row.work_ref,
        agent_session_id=row.agent_session_id,
        reviewer_context=reviewer_context,
        delegation=(
            DelegationView(
                instructed_by=delegation.instructed_by,
                instruction=delegation.instruction,
                refs=list(delegation.refs),
            )
            if delegation is not None
            else None
        ),
        may_approve=right.may_approve if right is not None else None,
        may_approve_reason=right.reason.value if right is not None else None,
        rights_change=is_rights_change(row),
    )


def _delegated_reason_http_error(exc: DelegatedReasonInvalidError) -> HTTPException:
    """Map an incomplete delegated-decision reason to 422 (#3692)."""
    return HTTPException(
        status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=f"delegated_reason_invalid: {exc}",
    )


def _asker_blocked_http_error(exc: ApprovalAskerBlockedError) -> HTTPException:
    """Map the approve of a blocked asker's request to 409 ``principal_blocked``.

    Nothing was stored: the request waits for a person's approve after the
    block is lifted, or a reject. When the block list cannot be read, the
    answer is 503 ``principal_block_check_unavailable``, the same as the
    approve of a run approval: it does not say that the login is blocked.
    """
    if exc.unavailable:
        return HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=UNAVAILABLE_ERROR_CODE,
        )
    return HTTPException(
        status_code=http_status.HTTP_409_CONFLICT,
        detail=f"principal_blocked: {exc}",
    )


def _approval_group_http_error(exc: ApprovalGroupForbiddenError) -> HTTPException:
    """Map another person's high-risk change, wrong group, to 403 (#3328).

    Caught before the generic ``insufficient_role`` mapping of its parent
    class, so the detail names the groups that may approve.
    """
    return HTTPException(
        status_code=http_status.HTTP_403_FORBIDDEN,
        detail=f"approval_group_required: {exc}",
    )


def _approval_role_floor_http_error(exc: ApprovalRoleFloorError) -> HTTPException:
    """Map an approver below the operation's role floor to 403.

    Caught before the generic ``insufficient_role`` mapping of its parent
    class, so the detail names the role the operation needs.
    """
    if isinstance(exc, RightsChangeApprovalError):
        return HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=f"rights_change_required: {exc.reason_text}",
        )
    return HTTPException(
        status_code=http_status.HTTP_403_FORBIDDEN,
        detail=f"role_floor_required: {exc}",
    )


def _delegated_forbidden_http_error(exc: DelegatedDecisionForbiddenError) -> HTTPException:
    """Map a delegated decision on a non-lab deployment to 403 (#3693)."""
    return HTTPException(
        status_code=http_status.HTTP_403_FORBIDDEN,
        detail=f"delegated_decision_forbidden: {exc}",
    )


async def _resume_dispatch_after_approval(
    *,
    operator: Operator,
    request: ApprovalRequest,
    params: dict[str, Any] | None = None,
) -> Any:
    """Re-dispatch an approved op via the shared service-layer resume helper.

    Thin REST-side wrapper over
    :func:`~meho_backplane.operations.approval_queue.resume_dispatch_after_approval`,
    the single execute-after-approve entry point shared with ``/decide``
    (#1503). The ``/approve`` route passes
    the caller-supplied *params* (already hash-verified); ``/decide``
    passes ``params=None`` and the service helper falls back to the
    params stored on the row at park time. Target re-hydration + the
    fail-closed branches (unresolvable target, missing stored params) live
    in the service helper so every surface shares one behaviour.
    """
    return await resume_dispatch_after_approval(operator=operator, request=request, params=params)


async def _capture_operator_decision(
    *,
    request_id: uuid.UUID,
    decision: str,
    reason: str,
    operator: Operator,
    approval_auth: ApprovalAuth | None,
    user_agent: str | None = None,
) -> ApprovalRequest:
    """Commit a ``/decide`` operator decision + publish, mapping errors to HTTP.

    Runs the approve/reject inside one transaction, records the
    fail-open add-on step event after commit, and projects the approval-queue
    exceptions onto the same HTTP status codes the ``/approve`` route
    uses. Returns the decided :class:`ApprovalRequest` (the caller decides
    whether to re-dispatch). Extracted so :func:`decide_approval_request`
    stays under the function-size limit and the exception ladder lives in
    one place.
    """
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session:
            if decision == "approved":
                request = await approve_request(
                    session,
                    request_id,
                    operator=operator,
                    params=None,
                    reason=reason,
                    approval_auth=approval_auth,
                    user_agent=user_agent,
                )
            else:
                request = await reject_request(
                    session, request_id, operator=operator, reason=reason
                )
            await session.commit()
        # Publish AFTER commit (fail-open).
        await record_approval_step_event(
            tenant_id=operator.tenant_id,
            request=request,
            decision=decision,
            audit_id=request._audit_id,  # type: ignore[attr-defined]
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="approval_request_not_found",
        ) from exc
    except ApprovalGroupForbiddenError as exc:
        raise _approval_group_http_error(exc) from exc
    except ApprovalRoleFloorError as exc:
        raise _approval_role_floor_http_error(exc) from exc
    except UnauthorizedApprovalError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="insufficient_role",
        ) from exc
    except SelfApprovalForbiddenError as exc:
        # Same token prefix + ``str(exc)`` as the /approve path: the text
        # says who may approve the change and where to ask.
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=f"self_approval_forbidden: {exc}",
        ) from exc
    except ApprovalRequestAlreadyDecidedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=f"approval_request_already_{exc.status}",
        ) from exc
    except ApprovalRequestExpiredError as exc:
        # F12 / #274: the pending deadline has passed — refuse the approval
        # at decision time rather than trusting the background expiry sweep.
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail="approval_request_expired",
        ) from exc
    except PreviewBindingMissingError as exc:
        # #3197: a destructive row with no preview-hash binding cannot be
        # approved (fail-closed re-verification of the mandatory binding).
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="preview_binding_missing",
        ) from exc
    except ApprovalAskerBlockedError as exc:
        raise _asker_blocked_http_error(exc) from exc
    except ApprovalSignInTooOldError as exc:
        # The service asks a fresh sign-in only for the approve of the caller's
        # own change of rights. Such a change is approved in the web console
        # (403 here before this check), so this mapping is a safety net.
        raise fresh_sign_in_required(
            reason="fresh_sign_in_required", max_age_seconds=exc.max_age_seconds
        ) from exc
    except ApprovalTouchRequiredError as exc:
        # APPROVAL_PRESENCE_TOUCH=required (#6216): a dangerous or destructive
        # approve needs a passkey touch, which only the web console makes.
        raise touch_required(message=str(exc), touch_url=exc.touch_url) from exc
    except DelegatedReasonInvalidError as exc:
        raise _delegated_reason_http_error(exc) from exc
    except DelegatedDecisionForbiddenError as exc:
        raise _delegated_forbidden_http_error(exc) from exc
    return request


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

#: The most requests one list call returns, and the page size when the caller
#: sends no ``limit``, so a single call can never read a tenant's whole
#: approval history into memory.
LIST_MAX_LIMIT = 500

#: Response header set to ``true`` when more requests match than this page
#: holds; the caller reads the next page with ``offset``.
MORE_RESULTS_HEADER = "X-Meho-More-Results"


@router.get(
    "",
    response_model=list[ApprovalRequestView],
    responses={
        200: {
            "headers": {
                MORE_RESULTS_HEADER: {
                    "description": (
                        "'true' when more requests match than this page holds; "
                        "read the next page with offset. Absent on the last page."
                    ),
                    "schema": {"type": "string"},
                }
            }
        }
    },
)
async def list_approvals(
    response: Response,
    status: str = Query(
        default="pending",
        description=(
            "Filter by status. One of: pending, approved, rejected, expired, "
            "withdrawn, all. 'all' returns requests in every state. "
            "Defaults to 'pending'."
        ),
    ),
    work_ref: Annotated[
        WorkRefFilter | None,
        Query(
            description=(
                "Filter by external change-ticket reference, e.g. "
                "'gh:evoila/meho#1' — the requests authorised by change ticket X "
                "(work_ref I2-T1 #1659). Omit for no work_ref filter. "
                + WORK_REF_FILTER_DESCRIPTION
            ),
        ),
    ] = None,
    limit: int | None = Query(
        default=None,
        ge=1,
        le=LIST_MAX_LIMIT,
        description=(
            "Return at most this many requests (1..500). Omitted means 500. "
            "When more match, the X-Meho-More-Results header is 'true'."
        ),
    ),
    offset: int = Query(
        default=0,
        ge=0,
        description="Skip this many requests first, in the chosen order. Defaults to 0.",
    ),
    order: ApprovalListOrder = Query(
        default="newest",
        description=(
            "Sort by creation time. 'newest' (default) lists the newest request "
            "first; 'oldest' lists the oldest first, which is the order a chain "
            "of requests under one change ticket was sent in."
        ),
    ),
    outcome_unknown: bool = Query(
        default=False,
        description=(
            "List only approved requests whose outcome MEHO does not know and "
            "that nobody marked as checked: the result says 'uncertain', or the "
            "latest run started more than APPROVAL_OUTCOME_UNKNOWN_AFTER_MINUTES "
            "(default 15) ago and stored no result. When true, 'status' is "
            "ignored. Defaults to false."
        ),
    ),
    operator: Operator = _require_approvals_access,
) -> list[ApprovalRequestView]:
    """List approval requests for the operator's tenant.

    Defaults to listing only ``pending`` requests. Supports filtering
    by status via ``?status=approved`` / ``?status=rejected`` /
    ``?status=expired`` / ``?status=withdrawn``, ``?status=all`` for every
    state (the same sentinel ``meho_approvals_list`` accepts), and by
    change ticket via
    ``?work_ref=gh:evoila/meho#1`` (whole id, see the work_ref parameter). Returns newest-first
    (``created_at DESC``) by default; ``?order=oldest`` returns
    oldest-first (``created_at ASC``, ties broken on ``id``) so a chain of
    requests under one change ticket reads in the order it was sent
    (#3596). ``limit`` / ``offset`` page through the result; no ``limit``
    returns the first 500 matches (the cap), and the
    ``X-Meho-More-Results: true`` header says more requests match than the
    page holds. ``?outcome_unknown=true`` lists the approved
    requests whose outcome MEHO does not know (#5026), the same list the
    console, the CLI and MCP show; ``status`` is then ignored.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.list",
        audit_op_class="read",
        row_is_audit_query=False,
    )
    # No limit means the cap, never every match.
    page_limit = LIST_MAX_LIMIT if limit is None else limit
    if outcome_unknown:
        async with get_sessionmaker()() as session:
            unknown_rows = await list_outcome_unknown(
                session,
                tenant_id=operator.tenant_id,
                work_ref=work_ref,
                limit=page_limit + 1,
                offset=offset,
                order=order,
            )
            policy = await load_approve_policy(operator.tenant_id, session)
        unknown_rows = _cut_page(unknown_rows, page_limit, response)
        return [
            _view(r, right=approve_right(operator, r, policy=policy), operator=operator)
            for r in unknown_rows
        ]
    # Validate status value against the closed enum; "all" means no filter.
    status_filter: ApprovalRequestStatus | None = None
    if status != "all":
        try:
            status_filter = ApprovalRequestStatus(status)
        except ValueError as exc:
            raise HTTPException(
                status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"unknown status {status!r}; "
                    "choose from: pending, approved, rejected, expired, withdrawn, all"
                ),
            ) from exc

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        stmt = select(ApprovalRequest).where(ApprovalRequest.tenant_id == operator.tenant_id)
        if status_filter is not None:
            stmt = stmt.where(ApprovalRequest.status == status_filter.value)
        if work_ref is not None:
            stmt = stmt.where(ApprovalRequest.work_ref.in_(work_ref_filter_values(work_ref)))
        if order == "oldest":
            stmt = stmt.order_by(ApprovalRequest.created_at.asc(), ApprovalRequest.id.asc())
        else:
            stmt = stmt.order_by(ApprovalRequest.created_at.desc(), ApprovalRequest.id.desc())
        # One row past the page tells whether more requests match.
        stmt = stmt.offset(offset).limit(page_limit + 1)
        result = await session.execute(stmt)
        rows = _cut_page(list(result.scalars().all()), page_limit, response)
        policy = await load_approve_policy(operator.tenant_id, session)

    return [
        _view(r, right=approve_right(operator, r, policy=policy), operator=operator) for r in rows
    ]


def _cut_page(rows: list[ApprovalRequest], limit: int, response: Response) -> list[ApprovalRequest]:
    """Return the first *limit* rows; flag the answer when more matched."""
    if len(rows) > limit:
        response.headers[MORE_RESULTS_HEADER] = "true"
    return rows[:limit]


@router.get("/{request_id}", response_model=ApprovalRequestView)
async def get_approval_request(
    request_id: Annotated[uuid.UUID, Path()],
    operator: Operator = _require_approvals_access,
) -> ApprovalRequestView:
    """Inspect a single approval request by id (G11.2-T5 / #818).

    Returns the full :class:`ApprovalRequestView` including
    ``proposed_effect`` so an operator can decide before approving.
    Cross-tenant requests and absent ids both return 404 (the two cases
    are indistinguishable to callers — same tenant-isolation discipline
    as :func:`get_request`).
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        try:
            row = await get_request(
                session,
                tenant_id=operator.tenant_id,
                request_id=request_id,
            )
        except ApprovalNotFoundError as exc:
            raise HTTPException(
                status_code=http_status.HTTP_404_NOT_FOUND,
                detail="approval_request_not_found",
            ) from exc
        # Resolve the redacted reviewer context (#3353) inside the same
        # session so the single-request view carries resolved names /
        # subject / lineage for ``meho approvals show``. Fail-open: the
        # resolver never raises, so a resolution miss just omits the block.
        reviewer_context = _reviewer_context_view(await resolve_reviewer_context(session, row))
        if not _reads_whole_card(operator):
            shown = (
                None
                if blast_radius_hidden_for_agent(row.op_id)
                else without_switched_object_field(row.op_id, reviewer_context.blast_radius)
            )
            reviewer_context = reviewer_context.model_copy(update={"blast_radius": shown})
        delegation = await get_decision_delegation(session, row)
        policy = await load_approve_policy(operator.tenant_id, session)
    return _view(
        row,
        reviewer_context,
        delegation,
        approve_right(operator, row, policy=policy),
        operator=operator,
    )


@router.get("/{request_id}/script", response_model=ApprovalScriptPageView)
async def get_approval_script_page(
    request_id: Annotated[uuid.UUID, Path()],
    page: Annotated[int, Query(ge=1, description="Page number, from 1.")] = 1,
    operator: Operator = _require_approvals_access,
) -> ApprovalScriptPageView:
    """Read one page of the script of a ``linux.script.run`` request that waits for approval.

    The pages are 64 KiB each, cut after values that look like secrets are
    hidden over the whole script. Reading a page does not delete the stored
    script. Same access as ``GET /{id}``. Only while the request waits for
    approval: after the decision MEHO no longer keeps the script (410).
    A request that has no script, and a page that does not exist, are 404.
    A stored script that MEHO cannot read back (it cannot be decrypted) is
    409 with a plain sentence.
    """
    async with get_sessionmaker()() as session:
        try:
            row = await get_request(session, tenant_id=operator.tenant_id, request_id=request_id)
            fields = await read_script_page(session, row, page)
        except ApprovalNotFoundError as exc:
            raise HTTPException(
                status_code=http_status.HTTP_404_NOT_FOUND,
                detail="approval_request_not_found",
            ) from exc
        except ApprovalScriptGoneError as exc:
            raise HTTPException(status_code=http_status.HTTP_410_GONE, detail=str(exc)) from exc
        except ApprovalScriptUnreadableError as exc:
            raise HTTPException(status_code=http_status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except ApprovalScriptMissingError as exc:
            raise HTTPException(
                status_code=http_status.HTTP_404_NOT_FOUND, detail=str(exc)
            ) from exc
        except ScriptPageOutOfRangeError as exc:
            raise HTTPException(
                status_code=http_status.HTTP_404_NOT_FOUND, detail=str(exc)
            ) from exc
    return ApprovalScriptPageView(
        approval_request_id=row.id,
        page=page,
        pages=fields.get("script_pages", 1),
        script=fields.get("script"),
        script_bytes=fields["script_bytes"],
        script_sha256=fields.get("script_sha256"),
        script_values_hidden=bool(fields.get("script_values_hidden")),
        script_unavailable=fields.get("script_unavailable"),
    )


@router.get("/{request_id}/result", response_model=ApprovalResultView)
async def get_approval_result(
    request_id: Annotated[uuid.UUID, Path()],
    operator: Operator = Depends(verify_jwt_and_bind),
) -> ApprovalResultView:
    """Read the approved dispatch's result — originating-principal only (#3209).

    Surfaces the reduced / handle-shaped ``OperationResult`` envelope the
    backplane produced when it re-dispatched the approved op, so the consumer
    that parked a **non-idempotent** op (one that starts a long task)
    can resume in place by poll — read back the resulting task id and continue
    polling it — instead of a second submit that would start a second
    bring-up.

    Scope is deliberately narrow (this route is **not** ``operator``-gated like
    the rest of the approvals surface): any authenticated principal may call
    it, but :func:`~meho_backplane.operations.approval_queue.read_approval_result`
    then enforces that only the request's **owner**
    (``operator.sub == principal_sub``, the party that parked the op) reads the
    result. This lets a non-operator service/agent principal — the paired
    add-on that dispatched the op — retrieve its own result, while no other
    principal (operator role or not) can. The read writes one synchronous
    ``approval.result`` audit row (v0.1-spec §6).

    HTTP status codes:

    * 200 — the request exists and the caller owns it. ``result`` is the
      captured envelope when the resume has landed, else ``null`` (poll again).
    * 403 — the caller is authenticated but is not the request owner.
    * 404 — request not found (or belongs to another tenant).
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.result",
        audit_op_class="read",
        row_is_audit_query=False,
        audit_approval_request_id=str(request_id),
    )
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session:
            row = await read_approval_result(session, operator=operator, request_id=request_id)
            await session.commit()
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="approval_request_not_found",
        ) from exc
    except ResultAccessForbiddenError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="not_request_owner",
        ) from exc
    return ApprovalResultView(
        approval_request_id=row.id,
        status=ApprovalRequestStatus(row.status),
        resumed=row.resumed_at is not None,
        reviewed_by=row.reviewed_by,
        decided_at=row.decided_at.isoformat() if row.decided_at else None,
        result=row.resume_result,
    )


async def _record_approval_decision(
    request_id: uuid.UUID,
    *,
    operator: Operator,
    body: ApproveRequestBody,
    approval_auth: ApprovalAuth,
    user_agent: str | None = None,
) -> ApprovalRequest:
    """Commit + audit the approval decision, publish the event, map errors.

    The synchronous half shared by both the inline-resume and the async
    (#3079) approve paths: the decision is recorded + audited inside one
    transaction and the ``approval.approved`` event is published only after
    commit (G11.2-T5). Extracted so :func:`approve_approval_request` stays a
    thin dispatcher over the two resume tails. Raises the typed
    :class:`HTTPException` for each decision-time failure class.
    """
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session:
            request = await approve_request(
                session,
                request_id,
                operator=operator,
                params=body.params,
                reason=body.reason,
                approval_auth=approval_auth,
                user_agent=user_agent,
            )
            await session.commit()
        # Publish AFTER commit (G11.2-T5): a phantom event cannot
        # outlive a failed transaction; helper is fail-open.
        await record_approval_step_event(
            tenant_id=operator.tenant_id,
            request=request,
            decision="approved",
            audit_id=request._audit_id,  # type: ignore[attr-defined]
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="approval_request_not_found",
        ) from exc
    except ApprovalGroupForbiddenError as exc:
        raise _approval_group_http_error(exc) from exc
    except ApprovalRoleFloorError as exc:
        raise _approval_role_floor_http_error(exc) from exc
    except UnauthorizedApprovalError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="insufficient_role",
        ) from exc
    except SelfApprovalForbiddenError as exc:
        # Keep the ``self_approval_forbidden`` token prefix (stable for
        # clients matching on it) and append ``str(exc)``, which says who
        # may approve the change and where to ask.
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=f"self_approval_forbidden: {exc}",
        ) from exc
    except ApprovalRequestAlreadyDecidedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=f"approval_request_already_{exc.status}",
        ) from exc
    except ApprovalRequestExpiredError as exc:
        # F12 / #274: the pending deadline has passed — refuse the approval
        # at decision time rather than trusting the background expiry sweep.
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail="approval_request_expired",
        ) from exc
    except ParamsMismatchError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="params_hash_mismatch",
        ) from exc
    except PreviewBindingMissingError as exc:
        # #3197: destructive-tier re-verification — no preview-hash binding
        # on the row, so the approval is refused fail-closed.
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="preview_binding_missing",
        ) from exc
    except ApprovalAskerBlockedError as exc:
        raise _asker_blocked_http_error(exc) from exc
    except ApprovalSignInTooOldError as exc:
        # The service asks a fresh sign-in only for the approve of the caller's
        # own change of rights. Such a change is approved in the web console
        # (403 here before this check), so this mapping is a safety net.
        raise fresh_sign_in_required(
            reason="fresh_sign_in_required", max_age_seconds=exc.max_age_seconds
        ) from exc
    except ApprovalTouchRequiredError as exc:
        # APPROVAL_PRESENCE_TOUCH=required (#6216): a dangerous or destructive
        # approve needs a passkey touch, which only the web console makes.
        raise touch_required(message=str(exc), touch_url=exc.touch_url) from exc
    except DelegatedReasonInvalidError as exc:
        raise _delegated_reason_http_error(exc) from exc
    except DelegatedDecisionForbiddenError as exc:
        raise _delegated_forbidden_http_error(exc) from exc
    return request


@_decision_route("/{request_id}/approve", response_model=ApproveResponseBody)
async def approve_approval_request(
    request_id: Annotated[uuid.UUID, Path()],
    body: ApproveRequestBody,
    http_request: Request,
    operator: Operator = _require_approvals_access,
    approval_auth: ApprovalAuth = _require_approval_sign_in,
) -> ApproveResponseBody | JSONResponse:
    """Approve a pending request and re-dispatch the original operation.

    The ``params`` body must be the original params unchanged; the service
    re-hashes them and rejects with 422 on a mismatch. On a successful
    approval the original dispatch is re-executed and the result returned.

    Async governed dispatch (#3079): with ``async: true`` the decision is
    still recorded + audited synchronously, but the resumed op is dispatched
    on a background task and the route returns HTTP 202 + a durable run
    handle (``{"run_id", "status": "pending", "async": true}``) instead of
    blocking for the resumed op's full duration. The resume runs through the
    same exactly-one-resumer claim + approved-run checks + audit path the inline
    resume uses. Default (``async`` absent / false) is byte-identical to the
    pre-#3079 inline resume below.

    HTTP status codes:

    * 200 — approved + re-dispatched successfully (sync).
    * 202 — approved; resume launched in the background (``async: true``).
    * 401 — ``approval_sign_in_required``: the token is not a person's
      token of the approval client (``azp``). ``meho approvals approve``
      opens the browser sign-in that gives such a token; a stored
      ``meho login`` token, an MCP token, an API token or an agent token
      never approves. Nothing else about the sign-in is asked: one sign-in
      approves any number of requests, also ``destructive`` ones. The
      answer carries
      ``WWW-Authenticate: Bearer error="insufficient_user_authentication"``
      with ``max_age`` (RFC 9470). The request stays pending.
    * 401 — ``touch_required`` (``APPROVAL_PRESENCE_TOUCH=required``,
      #6216): the request is ``dangerous`` or ``destructive`` and needs a
      passkey touch, which only the web console makes. The body's
      ``detail.touch_url`` is the console page of the touch; the challenge
      has ``acr_values`` of the touch level and ``max_age=0``. The request
      stays pending.
    * 403 — caller lacks approvals-plane access (neither ``operator`` role
      nor the ``approver`` capability, #3243), **or** the one approve rule
      does not let the approver's role approve the request at its level.
    * 404 — request not found (or belongs to another tenant).
    * 409 — request is already decided.
    * 422 — params hash mismatch, a reason over 2000 characters, or a
      delegated reason (``Instructed-by:``) missing ``Instruction:`` /
      ``Refs:`` (#3692).
    * 429 — the person sent too many decision calls in a short time
      (``APPROVAL_DECIDE_LIMIT``). ``Retry-After`` says how many seconds
      to wait. The body is not read, and the request stays pending.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.approve",
        audit_op_class="write",
        row_is_audit_query=False,
        audit_approval_request_id=str(request_id),
    )
    request = await _record_approval_decision(
        request_id,
        operator=operator,
        body=body,
        approval_auth=approval_auth,
        user_agent=http_request.headers.get("user-agent"),
    )

    # Async governed dispatch (#3079): hand the resume to the background
    # substrate and return the durable handle at 202 instead of blocking.
    # The decision is already committed + audited above; the exactly-one-
    # resumer claim (#2293) still guards the single execution, now won
    # inside the background task.
    # A secret reveal runs nothing on an approve (``approved_reveal``), so it
    # needs no background run.
    if body.async_ and not waits_for_requester(request):
        run_id = await get_operation_run_service().submit_approval_resume(
            operator, request, params=body.params
        )
        _log.info(
            "approval_request_resume_dispatched_async",
            approval_request_id=str(request_id),
            op_id=request.op_id,
            operation_run_id=str(run_id),
            operator_sub=operator.sub,
        )
        return JSONResponse(
            content={"run_id": str(run_id), "status": "pending", "async": True},
            status_code=http_status.HTTP_202_ACCEPTED,
        )

    dispatch_result = await _resume_dispatch_after_approval(
        operator=operator, request=request, params=body.params
    )

    _log.info(
        "approval_request_redispatched",
        approval_request_id=str(request_id),
        op_id=request.op_id,
        dispatch_status=dispatch_result.status,
        operator_sub=operator.sub,
    )

    return ApproveResponseBody(
        approval_request_id=request_id,
        decision="approved",
        dispatch_status=dispatch_result.status,
        dispatch_op_id=dispatch_result.op_id,
        dispatch_result=dispatch_result.result,
        dispatch_error=dispatch_result.error,
        dispatch_next_step=_next_step_of(dispatch_result),
    )


@_decision_route("/{request_id}/reject", response_model=RejectResponseBody)
async def reject_approval_request(
    request_id: Annotated[uuid.UUID, Path()],
    body: RejectRequestBody,
    operator: Operator = _require_approvals_access,
) -> RejectResponseBody:
    """Reject a pending request; the original operation is not executed.

    HTTP status codes:

    * 200 — rejected successfully.
    * 403 — caller lacks approvals-plane access (neither ``operator`` role
      nor the ``approver`` capability, #3243).
    * 403 — the caller may not approve the request, so they may not reject
      it: the reject asks every check of the approve. The detail starts
      with the code of the check that refused and gives its reason:
      ``approval_group_required`` or ``self_approval_forbidden`` (the one
      approve rule, with the roles that may decide), ``role_floor_required``
      (the role the operation needs) or ``rights_change_required`` (a
      change of rights). The request stays pending.
    * 404 — request not found (or belongs to another tenant).
    * 409 — request is already decided.
    * 422 — a reason over 2000 characters, or a delegated reason
      (``Instructed-by:``) missing ``Instruction:`` / ``Refs:`` (#3692).
    * 429 — the person sent too many decision calls in a short time
      (``APPROVAL_DECIDE_LIMIT``). ``Retry-After`` says how many seconds
      to wait. The body is not read, and the request stays pending.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.reject",
        audit_op_class="write",
        row_is_audit_query=False,
        audit_approval_request_id=str(request_id),
    )
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session:
            request = await reject_request(
                session,
                request_id,
                operator=operator,
                reason=body.reason,
            )
            await session.commit()
        await record_approval_step_event(
            tenant_id=operator.tenant_id,
            request=request,
            decision="rejected",
            audit_id=request._audit_id,  # type: ignore[attr-defined]
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="approval_request_not_found",
        ) from exc
    except ApprovalGroupForbiddenError as exc:
        raise _approval_group_http_error(exc) from exc
    except ApprovalRoleFloorError as exc:
        raise _approval_role_floor_http_error(exc) from exc
    except UnauthorizedApprovalError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="insufficient_role",
        ) from exc
    except SelfApprovalForbiddenError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=f"self_approval_forbidden: {exc}",
        ) from exc
    except ApprovalRequestAlreadyDecidedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=f"approval_request_already_{exc.status}",
        ) from exc
    except DelegatedReasonInvalidError as exc:
        raise _delegated_reason_http_error(exc) from exc
    except DelegatedDecisionForbiddenError as exc:
        raise _delegated_forbidden_http_error(exc) from exc

    return RejectResponseBody(
        approval_request_id=request_id,
        decision="rejected",
        reason=body.reason,
    )


@router.post("/{request_id}/withdraw", response_model=ApprovalRequestView)
async def withdraw_approval_request(
    request_id: Annotated[uuid.UUID, Path()],
    body: WithdrawRequestBody,
    operator: Operator = Depends(verify_jwt_and_bind),
) -> ApprovalRequestView:
    """The sender takes back its own pending request (#4987).

    Not a decision, so this route is not on the approvals-plane gate and
    not human-only: a person, an agent or a service principal may withdraw
    a request **it sent** (``operator.sub == principal_sub``). The request
    moves to ``withdrawn`` and the operation never runs. One
    ``approval.withdraw`` audit row records it. The response is the updated
    request, so a sender without approvals-plane access still sees the
    result.

    HTTP status codes:

    * 200 — withdrawn.
    * 403 — the caller did not send the request (an approver included).
    * 404 — request not found (or belongs to another tenant).
    * 409 — the request is already closed (decided, expired or withdrawn).
    * 422 — a reason over 2000 characters.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.withdraw",
        audit_op_class="write",
        row_is_audit_query=False,
        audit_approval_request_id=str(request_id),
    )
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as session:
            request = await withdraw_request(
                session, request_id, operator=operator, reason=body.reason
            )
            await session.commit()
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="approval_request_not_found",
        ) from exc
    except WithdrawForbiddenError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="not_request_sender",
        ) from exc
    except ApprovalRequestAlreadyDecidedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=f"approval_request_already_{exc.status}",
        ) from exc
    await record_approval_step_event(
        tenant_id=operator.tenant_id,
        request=request,
        decision="withdrawn",
        audit_id=request._audit_id,  # type: ignore[attr-defined]
    )
    return _view(request, operator=operator)


@router.post(
    "/{request_id}/outcome-check",
    response_model=ApprovalRequestView,
    dependencies=[_require_human],
)
async def mark_approval_outcome_checked(
    request_id: Annotated[uuid.UUID, Path()],
    body: OutcomeCheckRequestBody,
    operator: Operator = _require_approvals_access,
) -> ApprovalRequestView:
    """Record what you found on the target of a run with an unknown outcome (#5026).

    For an approved request on the "outcome unknown" list. A person who may
    decide approvals records "it happened" or "it did not happen" with a
    note. MEHO writes one ``approval.outcome_check`` audit row and the
    request leaves the list. The stored result stays as it was, and nothing
    runs.

    HTTP status codes:

    * 200 — recorded.
    * 403 — not a person, or a role that may not decide approvals.
    * 404 — request not found (or belongs to another tenant).
    * 409 — ``outcome_already_checked`` when a check already covers the
      request, or ``outcome_not_unknown`` when its outcome is known or not
      yet due (not approved, not run, a known result, or a latest run that
      started less than the set minutes ago).
    * 422 — an unknown verdict, or an empty or too long note.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.outcome_check",
        audit_op_class="write",
        row_is_audit_query=False,
        audit_approval_request_id=str(request_id),
    )
    try:
        async with get_sessionmaker()() as session:
            request = await mark_outcome_checked(
                session, request_id, operator=operator, verdict=body.verdict, note=body.note
            )
            await session.commit()
    except UnauthorizedApprovalError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN, detail="insufficient_role"
        ) from exc
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND, detail="approval_request_not_found"
        ) from exc
    except OutcomeAlreadyCheckedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT, detail="outcome_already_checked"
        ) from exc
    except OutcomeNotUnknownError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT, detail="outcome_not_unknown"
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT, detail="note_required"
        ) from exc
    return _view(
        request,
        right=approve_right(
            operator, request, policy=await load_approve_policy(operator.tenant_id)
        ),
        operator=operator,
    )


class TouchLinkView(BaseModel):
    """Response for ``…/touch-link`` (#6217): where and how the person makes the passkey touch."""

    model_config = ConfigDict(frozen=True)

    touch_url: str = Field(
        description=(
            "The path of the console page of the touch, on the same server. "
            "The person opens it in a browser with a console session."
        ),
    )
    match_code: str = Field(
        description="The 6 characters the console page shows next to the touch button.",
    )
    expires_in_seconds: int = Field(
        description="How long the link can be used (APPROVAL_PRESENCE_TOUCH_VALID_SECONDS).",
    )


@router.post(
    "/{request_id}/touch-link",
    response_model=TouchLinkView,
    dependencies=[_require_human],
)
async def make_approval_touch_link(
    request_id: Annotated[uuid.UUID, Path()],
    operator: Operator = _require_approvals_access,
) -> TouchLinkView:
    """The console link of the passkey touch of one request (#6217).

    With ``APPROVAL_PRESENCE_TOUCH=required`` a ``dangerous`` or
    ``destructive`` request is approved only with a passkey touch in the
    web console (#6216). The command line calls this route and shows the
    link, its match code and a QR code, so the person can make the touch on
    any device, a phone for example. The touch link approves nothing: the
    person opens it, checks that the match code is the same, and touches.

    MEHO makes the touch challenge row here (channel ``cli_link``), so the
    match code on the command line is the code the console page shows. No
    passkey prompt starts until the person opens the link and clicks
    "Touch to approve". Only that person can use the row, in this tenant,
    until it ends.

    HTTP status codes:

    * 200 — the link, the match code and how long the link can be used.
    * 403 — not a person (an agent or a service login), a role that may
      not decide approvals, or the approve rule does not let this person
      approve the request (``detail`` is ``may_not_approve``).
    * 404 — request not found (or belongs to another tenant).
    * 409 — ``touch_not_required`` when the setting is not ``required`` or
      the request is ``safe`` or ``caution``: approve it as before. Or
      ``approval_request_already_<status>`` when it no longer waits, or
      ``approval_request_expired`` when its deadline has passed.
    * 429 — the person made too many touch links and started touches in a
      short time (``APPROVAL_TOUCH_START_LIMIT``, counted per person and
      tenant). ``Retry-After`` says how many seconds to wait. No link is
      made.
    * 503 — MEHO could not count the link, so it made none.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.touch_link",
        audit_op_class="write",
        row_is_audit_query=False,
        audit_approval_request_id=str(request_id),
    )
    settings = get_settings()
    async with get_sessionmaker()() as session:
        try:
            row = await get_request(session, tenant_id=operator.tenant_id, request_id=request_id)
        except ApprovalNotFoundError as exc:
            raise HTTPException(
                status_code=http_status.HTTP_404_NOT_FOUND, detail="approval_request_not_found"
            ) from exc
        if row.status != ApprovalRequestStatus.PENDING.value:
            raise HTTPException(
                status_code=http_status.HTTP_409_CONFLICT,
                detail=f"approval_request_already_{row.status}",
            )
        if _is_overdue_pending(row):
            raise HTTPException(
                status_code=http_status.HTTP_409_CONFLICT, detail="approval_request_expired"
            )
        if (
            settings.approval_presence_touch != "required"
            or approval_risk_level(row) not in TOUCH_RISK_LEVELS
        ):
            raise HTTPException(
                status_code=http_status.HTTP_409_CONFLICT, detail="touch_not_required"
            )
        policy = await load_approve_policy(operator.tenant_id, session)
        if not approve_right(operator, row, policy=policy).may_approve:
            raise HTTPException(
                status_code=http_status.HTTP_403_FORBIDDEN, detail="may_not_approve"
            )
        await limit_touch_link(operator)
        try:
            challenge = await start_touch(
                session,
                operator=operator,
                request_ids=[request_id],
                channel="cli_link",
                session_kind="cli",
            )
        except ApprovalRequestAlreadyDecidedError as exc:
            raise HTTPException(
                status_code=http_status.HTTP_409_CONFLICT,
                detail=f"approval_request_already_{exc.status}",
            ) from exc
        await session.commit()
    return TouchLinkView(
        touch_url=touch_link_page(request_id, challenge.id),
        match_code=challenge.match_code,
        expires_in_seconds=settings.approval_presence_touch_valid_seconds,
    )


class RerunRequestBody(BaseModel):
    """POST body for ``…/rerun`` (#5417)."""

    model_config = ConfigDict(extra="forbid")

    params: dict[str, Any] | None = Field(
        default=None,
        description=(
            "The original params, unchanged. Leave out to use the params MEHO "
            "stored with the request. Required for a credential write, and for "
            "a call whose params hold a password or a licence key: MEHO keeps "
            "those params only until the first run. Params that do not "
            "match the approved ones are refused (409)."
        ),
    )


class RerunResponseBody(BaseModel):
    """Response for ``…/rerun`` (#5417): the attempt number and the run result."""

    model_config = ConfigDict(frozen=True)

    approval_request_id: uuid.UUID
    #: Which run of the approved request this was. The first run after the
    #: approval is attempt 1, so the first re-run is attempt 2.
    attempt: int
    dispatch_status: str
    dispatch_op_id: str
    dispatch_result: dict[str, Any] | list[Any] | None
    dispatch_error: str | None


@router.post("/{request_id}/rerun", response_model=RerunResponseBody)
async def rerun_approval_request(
    request_id: Annotated[uuid.UUID, Path()],
    body: RerunRequestBody,
    operator: Operator = Depends(verify_jwt_and_bind),
) -> RerunResponseBody:
    """Run an approved request again after its run failed (#5417).

    Not a decision, so this route is not on the approvals-plane gate and not
    human-only: the requester (a person, an agent or a service principal)
    may re-run **its own** request. No new approval is needed when nothing
    changed: same params, same target, same preview, same work reference
    (the ``Meho-Work-Ref`` header), the ``expires_at`` deadline has not
    passed, and MEHO was not updated since the request was made. Otherwise
    the re-run is refused and the requester asks again. The re-run checks
    what the first run checks (the grants of an agent that asked, a revoked
    agent login, a blocked login and the risk level), and also the caller's
    role and grants from the caller's token now, as for a new call: it
    needs the ``operator`` role. A refused request stays approved and can
    run again later. Each re-run, and each refused re-run, writes an
    ``approval.rerun`` audit row.

    HTTP status codes:

    * 200 — the request ran again. ``dispatch_status`` is the run's status.
    * 403 — the caller did not make the request, the caller's role is too
      low (``insufficient_role``; a Reader also gets the plain sentence in
      ``message``), or a new call of the caller made now
      would be refused (``approval_rerun_refused``).
    * 404 — request not found (or belongs to another tenant).
    * 409 — the last run did not fail, another re-run is running, or
      something changed and a new approval is needed.
    * 422 — MEHO does not keep this request's params; send them again.
    * 503 — a check of the re-run finds the block list unreadable
      (``principal_block_check_unavailable``). The re-run does not start,
      and the request stays failed, so it can run again later.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.rerun",
        audit_op_class="write",
        row_is_audit_query=False,
        audit_approval_request_id=str(request_id),
    )
    try:
        outcome = await rerun_failed_request(
            operator=operator, request_id=request_id, params=body.params
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="approval_request_not_found",
        ) from exc
    except RerunForbiddenError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="not_request_owner",
        ) from exc
    except RerunNotAllowedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=f"approval_rerun_not_allowed: {exc}",
        ) from exc
    except RerunNeedsNewApprovalError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=f"approval_rerun_needs_new_approval: {exc}",
        ) from exc
    except RerunRoleTooLowError as exc:
        sentence = reader_change_refusal(operator.effective_tenant_role, is_change=True)
        if sentence is not None:
            raise RoleRefusedError(READER_CHANGE_CODE, sentence) from exc
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="insufficient_role",
        ) from exc
    except RerunRightsRefusedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=f"approval_rerun_refused: {exc}",
        ) from exc
    except RerunParamsRequiredError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"approval_rerun_params_required: {exc}",
        ) from exc
    except RerunRevealRefusedError as exc:
        # The refusal (403), or the audit failure error when its row could
        # not be saved (503, ``execution_outcome: "not_started"``).
        refused = exc.result.status == "denied"
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN
            if refused
            else http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=exc.result.model_dump(mode="json"),
        ) from exc
    result = outcome.result
    _log.info(
        "approval_request_rerun",
        approval_request_id=str(request_id),
        op_id=result.op_id,
        attempt=outcome.attempt,
        dispatch_status=result.status,
        operator_sub=operator.sub,
    )
    return RerunResponseBody(
        approval_request_id=request_id,
        attempt=outcome.attempt,
        dispatch_status=result.status,
        dispatch_op_id=result.op_id,
        dispatch_result=result.result,
        dispatch_error=result.error,
    )


# ---------------------------------------------------------------------------
# G11.2-T5 (#818) operator-decision route
# ---------------------------------------------------------------------------


class DecideRequestBody(BaseModel):
    """POST body for ``/decide`` — the operator-decision path.

    Distinct from :class:`ApproveRequestBody` (which requires the
    original ``params`` for the REST re-dispatch path): ``/decide``
    approves by request id alone — the params are read back from the
    row the dispatcher stored at park time (#1503).
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    decision: str = Field(
        description="One of 'approved' / 'rejected'.",
    )
    reason: str = Field(
        default="",
        max_length=_MAX_REASON_LENGTH,
        description=(
            "Optional rationale recorded on the decision audit row. End it "
            "with Instructed-by: / Instruction: / Refs: lines when another "
            "human instructed this decision."
        ),
    )
    async_: bool = Field(
        default=False,
        alias="async",
        description=(
            "Answer at once (#5110). When true and the decision is "
            "'approved', MEHO saves the decision, starts the operation in "
            "the background and answers HTTP 202 with a run id. Read the "
            "request with GET /api/v1/approvals/{id} to see the run end "
            "(result_state). Ignored on a rejection. Default false: the "
            "answer comes after the operation ends, as before."
        ),
    )


class DecideAcceptedBody(BaseModel):
    """Answer of ``/decide`` with ``async: true`` on an approval (HTTP 202, #5110).

    The decision is saved and audited. The operation runs in the
    background: ``run_id`` names that run. Read the request with
    ``GET /api/v1/approvals/{id}`` until ``result_state`` is no longer
    ``started`` or ``not_started``. The decision fields mean the same as
    in :class:`DecideResponseBody`.
    """

    model_config = ConfigDict(frozen=True)

    approval_request_id: uuid.UUID
    decision: str
    reason: str
    decided_by: str | None = None
    decided_by_name: str | None = None
    self_approved: bool | None = None
    approval_rule: str | None = None
    run_id: uuid.UUID
    status: str = "pending"
    async_: bool = Field(default=True, alias="async")


class DecideResponseBody(BaseModel):
    """Response for a successful operator decision.

    The ``dispatch_*`` fields are populated whenever ``/decide`` attempted
    the approved op's re-dispatch — for **every** approved request now, not
    only direct operator ops (#2293). ``dispatch_status`` is ``"ok"`` when
    ``/decide`` won the exactly-one-resumer claim and executed (the direct
    op, or the run-bound fallback when the in-process waiter was gone), or
    ``"already_resumed"`` when the in-process agent waiter won the claim
    first (the run-bound waiter-alive case) — a benign "executed elsewhere"
    that keeps the approver from double-dispatching. They stay ``None``
    only on a rejection.

    ``decided_by`` names the effective authenticated user (the reviewer's
    stable ``sub``) whose credential made this decision, so a CLI / console
    can show *who* decided without a second lookup (#3290). Additive and
    optional — a client that ignores it is unaffected.

    ``decided_by_name`` carries the reviewer's human display name alongside
    ``decided_by`` (#3300), from the deciding operator's JWT ``name`` claim,
    so a client renders *who* without resolving the GUID itself. ``None``
    when the token carried no name — the client fails open to ``decided_by``.
    Display name only: no email or other profile field is added here.

    ``self_approved`` and ``approval_rule`` (#3329) are the same values the
    ``approval.decision`` audit row records: whether the person approved
    their own change, and the rule of the one approve rule that allowed the
    approval (for example ``approve:operator_up_to_dangerous`` or
    ``approve:admin_all``). The command line prints a
    self-approval line from them. Both are ``None`` on a rejection.

    ``dispatch_execution_outcome`` (#5025) is ``uncertain`` when the run
    ended without MEHO knowing if the change happened (a lost vendor answer
    after the request was sent, or a failed audit write): do not run it
    again, check the target first. ``None`` for any other run, so a client
    that reads it can tell this run from a plain failure without a second
    read. Additive.

    ``dispatch_next_step`` is ``extras.next_step`` of the run answer: what
    happens next when the approve ran nothing (``dispatch_status`` is
    ``waiting_for_requester``). ``None`` otherwise.
    """

    model_config = ConfigDict(frozen=True)

    approval_request_id: uuid.UUID
    decision: str
    reason: str
    decided_by: str | None = None
    decided_by_name: str | None = None
    dispatch_status: str | None = None
    dispatch_op_id: str | None = None
    dispatch_result: dict[str, Any] | list[Any] | None = None
    dispatch_error: str | None = None
    dispatch_execution_outcome: str | None = None
    dispatch_next_step: str | None = None
    self_approved: bool | None = None
    approval_rule: str | None = None


@_decision_route(
    "/{request_id}/decide",
    response_model=DecideResponseBody,
    responses={
        http_status.HTTP_202_ACCEPTED: {
            "model": DecideAcceptedBody,
            "description": "Approved; the operation runs in the background (async: true).",
        }
    },
)
async def decide_approval_request(
    request_id: Annotated[uuid.UUID, Path()],
    body: DecideRequestBody,
    http_request: Request,
    operator: Operator = _require_approvals_access,
) -> DecideResponseBody | JSONResponse:
    """Capture an operator decision, re-dispatching a direct op (G11.2-T5, #1503).

    Flips the request to ``approved`` or ``rejected``, writes the
    decision audit row, and records the ``approval.{approved,rejected}``
    add-on step event. Backs the CLI/MCP operator-decision flow where the
    operator approves by id alone.

    On **every approval** the decision then drives a re-dispatch using the
    params stored on the row at park time (#1503) — the direct operator op
    (``run_id IS NULL``) and, since #2293, the **agent-run** request
    (``run_id`` set) alike. The exactly-one-resumer claim
    (:func:`~meho_backplane.operations.approval_queue.claim_resume`, won
    inside ``resume_dispatch_after_approval``) makes this safe for
    run-bound requests: when the in-process agent waiter is alive it wins
    the claim and ``/decide``'s re-dispatch no-ops with
    ``dispatch_status="already_resumed"``; when the waiter is gone
    (wait-timeout, pod restart, run cancelled) ``/decide`` wins the claim
    and executes the approved op, closing the silent-non-execution seam
    where the approval committed but nothing ran. Two independent guards
    coexist: the already-decided 409 prevents a second *decision*, and the
    claim prevents a second *dispatch* of one decision.

    An approval needs a person's token of the approval client, the same
    check as ``/approve``: otherwise the route answers 401
    ``approval_sign_in_required`` with
    ``WWW-Authenticate: Bearer error="insufficient_user_authentication"``
    and ``max_age`` (RFC 9470), and the request stays pending. A rejection
    needs no approval sign-in. With ``APPROVAL_PRESENCE_TOUCH=required`` an
    approval of a ``dangerous`` or ``destructive`` request answers 401
    ``touch_required`` with the console link of the passkey touch, as
    ``/approve`` does (#6216).

    With ``async: true`` an approval answers at once (#5110): the decision
    is saved and audited as above, the operation starts in the background
    through the same resume path (same run claim, same audit), and the
    answer is HTTP 202 with the run id (:class:`DecideAcceptedBody`).

    A person who sends too many decision calls in a short time gets 429
    with ``Retry-After`` (``APPROVAL_DECIDE_LIMIT``). The body is not read,
    and the request stays pending.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id="approval.decide",
        audit_op_class="write",
        row_is_audit_query=False,
        audit_approval_request_id=str(request_id),
    )
    decision = body.decision.strip().lower()
    if decision not in {"approved", "rejected"}:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"decision must be 'approved' or 'rejected', got {body.decision!r}",
        )

    # Approve needs a person's token of the approval client; reject does not.
    approval_auth = None
    if decision == "approved":
        approval_auth = approval_sign_in_auth(operator, get_settings())
    request = await _capture_operator_decision(
        request_id=request_id,
        decision=decision,
        reason=body.reason,
        operator=operator,
        approval_auth=approval_auth,
        user_agent=http_request.headers.get("user-agent"),
    )

    # Every approval drives the execute (#1503, #2293): stored params
    # re-hydrate the dispatch; the approval is not asked for again
    # (``_approved=True``), and the run checks again what can change. The
    # exactly-one-resumer claim inside
    # resume_dispatch_after_approval arbitrates against the in-process
    # agent waiter for a run-bound request — this path executes only when
    # the claim is free (waiter gone), else it no-ops already_resumed —
    # so the run_id-is-not-None skip guard is gone: it was the source of
    # the silent-non-execution seam when the waiter had died.
    if decision == "approved" and body.async_ and not waits_for_requester(request):
        return await _decide_in_background(operator, request, body)
    if decision == "approved":
        dispatch_result = await _resume_dispatch_after_approval(
            operator=operator, request=request, params=None
        )
        _log.info(
            "approval_request_redispatched",
            approval_request_id=str(request_id),
            op_id=request.op_id,
            dispatch_status=dispatch_result.status,
            operator_sub=operator.sub,
            via="decide",
        )
        return DecideResponseBody(
            approval_request_id=request_id,
            decision=decision,
            reason=body.reason,
            decided_by=operator.sub,
            decided_by_name=operator.name,
            dispatch_status=dispatch_result.status,
            dispatch_op_id=dispatch_result.op_id,
            dispatch_result=dispatch_result.result,
            dispatch_error=dispatch_result.error,
            dispatch_execution_outcome=_execution_outcome(dispatch_result),
            dispatch_next_step=_next_step_of(dispatch_result),
            self_approved=is_self_approval(operator.sub, request),
            approval_rule=str(request._approval_rule),  # type: ignore[attr-defined]
        )

    return DecideResponseBody(
        approval_request_id=request_id,
        decision=decision,
        reason=body.reason,
        decided_by=operator.sub,
        decided_by_name=operator.name,
    )


async def _decide_in_background(
    operator: Operator, request: ApprovalRequest, body: DecideRequestBody
) -> JSONResponse:
    """Start the approved operation in the background; answer 202 (#5110).

    The decision is already saved and audited. The run goes through
    :meth:`~meho_backplane.operations.operation_run_service.OperationRunService.submit_approval_resume`,
    the same path ``/approve`` uses with ``async: true``, so the run claim
    and the audit stay the same.
    """
    run_id = await get_operation_run_service().submit_approval_resume(
        operator, request, params=None
    )
    _log.info(
        "approval_request_resume_dispatched_async",
        approval_request_id=str(request.id),
        op_id=request.op_id,
        operation_run_id=str(run_id),
        operator_sub=operator.sub,
        via="decide",
    )
    accepted = DecideAcceptedBody(
        approval_request_id=request.id,
        decision="approved",
        reason=body.reason,
        decided_by=operator.sub,
        decided_by_name=operator.name,
        self_approved=is_self_approval(operator.sub, request),
        approval_rule=str(request._approval_rule),  # type: ignore[attr-defined]
        run_id=run_id,
    )
    return JSONResponse(
        content=accepted.model_dump(mode="json", by_alias=True),
        status_code=http_status.HTTP_202_ACCEPTED,
    )
