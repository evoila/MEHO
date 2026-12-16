# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approved request is checked again when it runs.

A person approved one exact call. MEHO does not ask for the approval again
when the call runs, but it checks again what can change while the call
waits. One function decides whether any call goes ahead under an approval
(:func:`may_go_ahead`). The first run after the approval (on an approvals
surface, or in the agent's own wait) and every re-run check:

* **The card's levels**: a card without its ``safety_level`` and its
  ``registered_level`` covers no call (``card_has_no_level``). The caller
  asks again with a new request.
* **The risk level**, for every requester. MEHO compares the level stamped
  on the approval card with the level of the operation now. The run is
  refused when the level went up to ``destructive``, or went up to
  ``dangerous`` and the person who approved may not approve that level. A
  level name that is not one of the four counts as ``destructive``.
* **The level in force of the call**, for every requester. MEHO works it
  out again, with the same function as for a new call
  (:func:`~meho_backplane.operations.call_level.call_level`): the
  operation, the "high risk" mark of the target and the stored raises.
  It turns it into the level the approval card would show now. When that
  level is higher than the card's ``safety_level`` and is ``destructive``,
  or is ``dangerous`` and the person who approved may not approve that
  level, nothing runs: the approval does not cover it (rule
  ``level_rose_since_approval``).
* **The person who approved**: the one approve rule, with the recorded role
  and relation and the stricter entries of the policy files now, must let
  that person approve the card's level and the level of the call now, each
  on its own. A decision row with no recorded role counts as no: the call
  does not go ahead.
* **Once**: the approved call goes ahead once in a run.
* **The grants of an agent that asked**, and of the acting agent of a
  hosted agent run: a ``deny`` grant, or no grant, refuses the run.
* **A revoked agent login** (the caller, or the acting agent of a hosted
  agent run) and a blocked login refuse the run.

A re-run also checks the caller's role and grants from the caller's token
now, as for a new call. The approver is read as recorded at the decision.

Who is checked
==============

* **The caller, when it is the one that asked**: the agent's own wait, a
  hosted agent run, and the requester's re-run. A re-run of a request made
  inside a hosted agent run binds that acting agent again.
* **The agent that asked, when a person runs the call from an approvals
  surface** (console, CLI, REST ``/approve`` and ``/decide``). MEHO builds
  the agent again from the record on the approval card
  (:func:`~meho_backplane.operations.approved_step_check.requester_record`).
  An agent's request whose card has no readable record of the agent is
  refused when a person runs it from an approvals surface. The agent must
  ask again with a new request.

A refused request stays approved and can run again later. On an approvals
surface and in the agent's wait, the run ends as a failed run with the
reason. The approved step of a multi-step operation gets the risk level
and grant checks before it clears (:func:`approved_step_refusal_now`). A
step cannot run again on its own, so its answer says to start a new run
of the operation. The re-run checks the same rules before it takes the run
(:mod:`~meho_backplane.operations.approval_rerun`), so a refused re-run
does not change the request.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Final, cast

import structlog
from sqlalchemy import select

from meho_backplane.auth.delegation import ACTOR_SUB_KEY
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.operations.approval_resume_checks import (
    BROKEN,
    RecordedTarget,
    TargetShape,
    recorded_parent_target,
    recorded_request_target,
    target_changed_since_record,
)
from meho_backplane.operations.composite import (
    COMPOSITE_DEPTH_TOP_LEVEL,
    composite_depth_var,
    composite_dispatch_var,
)
from meho_backplane.operations.deny_reasons import (
    LEVEL_ROSE_SINCE_APPROVAL,
    POLICY_DENIED,
    deny_reason_code,
)
from meho_backplane.operations.secondary_target_policy import act_binding, approved_agent_requester

if TYPE_CHECKING:
    from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor
    from meho_backplane.operations.approval_queue import ApprovePolicy
    from meho_backplane.policy.level import LevelInForce

__all__ = [
    "APPROVED_CALL_CODES",
    "ApprovedRun",
    "CallUnderApproval",
    "RightsRefusal",
    "Stop",
    "approved_call_refusal_on",
    "approved_run_refusal",
    "approved_step_refusal_now",
    "bind_approved_run",
    "may_go_ahead",
    "with_card_steps",
]

_log = structlog.get_logger(__name__)

#: The risk levels from low to high.
_RISK_ORDER: Final[tuple[str, ...]] = ("safe", "caution", "dangerous", "destructive")

#: The kinds of login that ask as a machine (an agent, a service login).
_MACHINE_KINDS: Final[frozenset[str]] = frozenset(
    {PrincipalKind.AGENT.value, PrincipalKind.SERVICE.value}
)

#: The key of the decision audit row that says whether the approver may
#: approve a ``dangerous`` change.
_HIGH_RISK_KEY: Final[str] = "approver_may_approve_high_risk"

#: The codes of a refusal; each is set where the check refuses.
NO_APPROVAL_OF_THE_RUN: Final[str] = "no_approval_of_the_run"
CARD_HAS_NO_LEVEL: Final[str] = "card_has_no_level"
NOT_THE_APPROVED_CALL: Final[str] = "not_the_approved_call"
APPROVED_CALL_USED: Final[str] = "approved_call_used"
NOT_ON_THE_APPROVAL_CARD: Final[str] = "not_on_the_approval_card"
RISK_RAISED: Final[str] = "risk_raised"
LEVEL_ABOVE_THE_APPROVAL: Final[str] = "level_above_the_approval"
APPROVER_ROLE_NOT_RECORDED: Final[str] = "approver_role_not_recorded"
APPROVER_MAY_NOT_APPROVE_NOW: Final[str] = "approver_may_not_approve_now"
APPROVER_MAY_NOT_APPROVE_STEP_LEVEL: Final[str] = "approver_may_not_approve_step_level"
REQUESTER_RECORD_MISSING: Final[str] = "requester_record_missing"
#: A step on the step lists of the approved multi-step operation is one the tenant may not use.
STEP_NOT_AVAILABLE: Final[str] = "step_not_available"

#: The answer when no approval is bound to a run that goes on after one.
_NO_APPROVAL_TEXT: Final[str] = "no approval is bound to this run"

#: The codes that can refuse the approved call itself (a run or a re-run).
APPROVED_CALL_CODES: Final[tuple[str, ...]] = (
    CARD_HAS_NO_LEVEL,
    NOT_THE_APPROVED_CALL,
    APPROVED_CALL_USED,
    RISK_RAISED,
    LEVEL_ROSE_SINCE_APPROVAL,
    APPROVER_ROLE_NOT_RECORDED,
    APPROVER_MAY_NOT_APPROVE_NOW,
    REQUESTER_RECORD_MISSING,
)

#: The key of the approval card that lists the steps it showed, as
#: ``[connector id, operation id]`` pairs.
CARD_STEPS_KEY: Final[str] = "card_steps"
#: The key of a step's approval card that holds the level and the approval
#: flag the handler declared for the step, as ``[level, flag]``.
STEP_DECLARED_KEY: Final[str] = "step_declared"


@dataclass(frozen=True)
class ApprovedRun:
    """What the rights check reads about the approved request that runs."""

    request_id: uuid.UUID
    tenant_id: uuid.UUID
    request_audit_id: uuid.UUID | None
    op_id: str
    #: The risk level stamped on the request when it was made.
    approved_level: str | None
    #: The level in force on the approval card (its ``safety_level``), or ``None``.
    approved_in_force: str | None = None
    #: True when an agent, a service login or a hosted agent run asked.
    machine: bool = False
    #: The hash of the approved call's params.
    params_hash: str | None = None
    #: The steps the approval card showed, as (connector id, operation id).
    #: ``None`` when the card lists none.
    card_steps: frozenset[tuple[str, str]] | None = None
    #: The connector of the approved call, and the record of its target
    #: (:func:`~meho_backplane.operations.approval_resume_checks.recorded_target`).
    connector_id: str | None = None
    target: TargetShape = None
    #: The level that decides who may approve the card
    #: (:func:`~meho_backplane.operations.approval_queue.approval_risk_level`).
    approver_level: str = "destructive"
    #: The parent the resume re-enters (the request's ``resume_parent``, after
    #: its check value matched): its operation, the hash of its params, and
    #: the record of its own target. ``None`` when the run re-enters no parent.
    parent: tuple[str, str, TargetShape] | None = None
    #: The level and the approval flag the handler declared for the step
    #: (the card's ``step_declared``), or ``None``.
    step_declared: tuple[str, bool] | None = None
    #: The params and the target of the saved step a re-entered parent runs for, or ``None``.
    step: tuple[dict[str, Any], Any] | None = field(default=None, compare=False, repr=False)
    #: Holds ``True`` once the approved call itself went ahead in this run (:func:`_claim`).
    spent: list[bool] = field(default_factory=list, compare=False, repr=False)


@dataclass(frozen=True)
class RightsRefusal:
    """Why an approved run may not run now.

    *reason* is the short cause, and *text* the full answer of a refused
    first run. *new_approval* is ``True`` when the approval does not cover
    the call now, and ``False`` when a new call would be refused. *code*
    is the code of the refusal, set where the check refuses. *step_op_id*
    names the saved step when the refusal is the step's, else ``None``.
    """

    reason: str
    text: str
    new_approval: bool
    code: str
    step_op_id: str | None = None


_approved_run_var: ContextVar[ApprovedRun | None] = ContextVar("approved_run", default=None)


def _approved_run_of(request: ApprovalRequest, parent: dict[str, Any] | None) -> ApprovedRun:
    """The fields of *request* the rights check reads, with the *parent* the run re-enters."""
    from meho_backplane.operations._validate import compute_params_hash
    from meho_backplane.operations.approval_queue import approval_risk_level, registered_level

    in_force = (request.proposed_effect or {}).get("safety_level")
    reentered = None
    if isinstance(parent, dict):
        parent_op, parent_params = parent.get("op_id"), parent.get("params")
        if isinstance(parent_op, str) and isinstance(parent_params, dict):
            record = recorded_parent_target(parent.get("target", BROKEN))
            reentered = (parent_op, compute_params_hash(parent_params), record)
    listed = (request.proposed_effect or {}).get(CARD_STEPS_KEY)
    match (request.proposed_effect or {}).get(STEP_DECLARED_KEY):
        case [str() as level, bool() as flag] if level in _RISK_ORDER:
            declared: tuple[str, bool] | None = (level, flag)
        case _:
            declared = None
    # The row's level at the request: the check compares it with the row's level now.
    return ApprovedRun(
        request_id=request.id,
        tenant_id=request.tenant_id,
        request_audit_id=request.request_audit_id,
        op_id=request.op_id,
        approved_level=registered_level(request),
        approved_in_force=in_force if isinstance(in_force, str) else None,
        # As the policy gate reads it for the call that waited.
        machine=request.principal_kind in _MACHINE_KINDS or request.principal_act is not None,
        params_hash=request.params_hash,
        connector_id=request.connector_id,
        target=recorded_request_target(request),
        approver_level=approval_risk_level(request),
        card_steps=(
            frozenset((str(pair[0]), str(pair[1])) for pair in listed)
            if isinstance(listed, list)
            else None
        ),
        parent=reentered,
        step_declared=declared,
    )


@contextmanager
def bind_approved_run(
    request: ApprovalRequest,
    *,
    parent: dict[str, Any] | None = None,
    step: tuple[dict[str, Any], Any] | None = None,
) -> Iterator[None]:
    """Bind *request* while its approved call runs, for :func:`approved_run_refusal`.

    *parent* is the parent the resume re-enters, after its check against the
    value stored with the request; ``None`` when the run re-enters none.
    *step* holds the params and the target of the saved step: it is checked
    before the parent enters.
    """
    run = _approved_run_of(request, parent)
    if run.parent is not None:
        run = replace(run, step=step)
    token = _approved_run_var.set(run)
    try:
        yield
    finally:
        _approved_run_var.reset(token)


def _rank(level: str) -> int:
    """The rank of a risk level; a name that is not one of the four counts as ``destructive``."""
    return _RISK_ORDER.index(level) if level in _RISK_ORDER else len(_RISK_ORDER) - 1


async def _approved_decision(run: ApprovedRun) -> dict[str, Any] | None:
    """The payload of the decision audit row that approved *run*; ``None`` when none is found.

    The row hangs under the request's own audit row; a request with none has no decision.
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import AuditLog

    if run.request_audit_id is None:
        return None
    stmt = select(AuditLog.payload).where(
        AuditLog.tenant_id == run.tenant_id,
        AuditLog.path == "approval.decision",
        AuditLog.payload["approval_request_id"].as_string() == str(run.request_id),
        AuditLog.parent_audit_id == run.request_audit_id,
    )
    async with get_sessionmaker()() as session:
        for payload in (await session.execute(stmt)).scalars():
            if isinstance(payload, dict) and payload.get("decision") == "approved":
                return payload
    return None


async def _approver_may_approve_high_risk(run: ApprovedRun) -> bool:
    """True when the person who approved *run* may approve a ``dangerous`` call.

    Read off the decision audit row of *run*: the key
    ``approver_may_approve_high_risk`` decides. A row without the key counts as no.
    """
    payload = await _approved_decision(run)
    return payload is not None and payload.get(_HIGH_RISK_KEY) is True


async def _approve_rule_now(run: ApprovedRun, level: str, op_id: str) -> tuple[bool, str] | None:
    """The one approve rule for the person who approved *run*, at *level*, by the policy now.

    The rule (:func:`~meho_backplane.policy.approve_rule.may_approve`) reads
    the role and the relation the decision audit row records and the
    stricter entries of the stored policy files for *op_id* now. Gives yes or
    no and the rule; ``None`` when the row records no role.
    """
    from meho_backplane.operations.approval_queue import load_approve_policy

    payload = await _approved_decision(run)
    role = payload.get("approver_role") if payload is not None else None
    relation = payload.get("approver_relation") if payload is not None else None
    policy = await load_approve_policy(run.tenant_id)
    return approve_rule_answer(role, relation, level, op_id, policy)


def approve_rule_answer(
    role: object, relation: object, level: str, op_id: str, policy: ApprovePolicy
) -> tuple[bool, str] | None:
    """The one approve rule for a recorded *role* and *relation*, at *level*, under *policy*.

    The check of an approval at the time of a call: of one approved call
    (:func:`_approve_rule_now`) and of a run approval's cover
    (:mod:`meho_backplane.operations.run_approval_gate`). The caller gives
    the level in force of the call and the policy files it decides with; the
    rule reads their stricter entries for *op_id* and reads nothing else.
    Gives yes or no and the rule; ``None`` when no known role or relation is
    recorded.
    """
    from meho_backplane.policy.approvals_part import ROLES
    from meho_backplane.policy.approve_rule import RELATIONS, may_approve

    if role not in ROLES or relation not in RELATIONS:
        return None
    answer = may_approve(role, level, relation=relation, stricter=policy.stricter(op_id))
    return answer.yes, answer.rule


def card_steps_of(op_id: str, connector_id: str) -> list[list[str]]:
    """The steps an approval card of *op_id* shows: its declared steps, at every level.

    Each step is a ``[connector id, operation id]`` pair. Every list declared
    for an operation counts
    (:mod:`~meho_backplane.operations.governed_subops`):
    each step is on the card under the connector of its list and under
    *connector_id*, the connector of the call, the two connectors its level
    is checked on. Each operation is expanded once.
    """
    from meho_backplane.operations.governed_subops import governed_subops_for

    expanded: set[str] = {op_id}
    found: list[list[str]] = []
    pending: list[str] = [op_id]
    while pending:
        for surface in governed_subops_for(pending.pop()):
            for step in surface.sub_op_ids:
                for on in dict.fromkeys((surface.connector_id, connector_id)):
                    if [on, step] not in found:
                        found.append([on, step])
                if step not in expanded:
                    expanded.add(step)
                    pending.append(step)
    return found


def with_card_steps(
    proposed_effect: dict[str, Any], op_id: str, connector_id: str
) -> dict[str, Any]:
    """*proposed_effect* with the steps its card shows (:func:`card_steps_of`), when it has any.

    *connector_id* is the connector of the call. A ``card_steps`` key that
    *proposed_effect* brings is not kept.
    """
    effect = {key: value for key, value in proposed_effect.items() if key != CARD_STEPS_KEY}
    steps = card_steps_of(op_id, connector_id)
    return {**effect, CARD_STEPS_KEY: steps} if steps else effect


@dataclass(frozen=True)
class CallUnderApproval:
    """A call that asks to go ahead under the bound approval (:func:`may_go_ahead`).

    *row_level* and *level* are its row's level and its level in force now.
    *params* are the params the call runs with. *approved_call*: the call a
    person approved (a run or a step), not a step of its run.
    """

    connector_id: str
    op_id: str
    target: Any
    params: dict[str, Any]
    row_level: str
    level: str
    approved_call: bool = False


@dataclass(frozen=True)
class Stop:
    """Why a call does not go ahead under the approval: its code, and the answer."""

    code: str
    text: str


async def may_go_ahead(call: CallUnderApproval) -> Stop | None:
    """Why *call* does not go ahead under the bound approval; ``None``: it goes ahead.

    All must hold; what cannot be told does not hold:

    * the card has its levels (``safety_level`` and ``registered_level``);
    * the approved call has the operation, connector, target and params the
      person approved (params compared with the stored params hash), and it
      goes ahead once in a run (:func:`_claim`, under the database claim of
      the run); a later call like it does not go ahead, also as a step the
      card lists;
    * any other call is a step the card lists;
    * the level did not rise above the card, or the rule for a rise covers
      it (:func:`_rise_covered`);
    * the person who approved: the recorded role is there, and the one
      approve rule lets that person approve the card's level and the level
      of the call now.

    The one exception: with no bound approval the approved call itself goes ahead.
    """
    run = _approved_run_var.get()
    if run is None:
        return None if call.approved_call else Stop(NO_APPROVAL_OF_THE_RUN, _NO_APPROVAL_TEXT)
    if not _card_has_levels(run):
        return Stop(CARD_HAS_NO_LEVEL, "the approval card has no level, so it covers no call")
    exact = _is_the_call(run, call, run.op_id, run.params_hash, run.target)
    if call.approved_call and not exact:
        return Stop(NOT_THE_APPROVED_CALL, "the call is not the one the person approved")
    listed = run.card_steps is not None and (call.connector_id, call.op_id) in run.card_steps
    if exact and not _claim(run):
        if not (call.approved_call or listed):
            return Stop(NOT_ON_THE_APPROVAL_CARD, "the call is not on the approval card")
        return Stop(APPROVED_CALL_USED, "the approval of this call was used in this run")
    if not exact and not listed:
        return Stop(NOT_ON_THE_APPROVAL_CARD, "the call is not on the approval card")
    return await _rise_stop(run, call, exact=exact) or await _approver_stop(run, call, exact=exact)


def _card_has_levels(run: ApprovedRun) -> bool:
    """True when the card has a ``registered_level`` and a ``safety_level``, each a known level."""
    return run.approved_level in _RISK_ORDER and run.approved_in_force in _RISK_ORDER


def _is_the_call(
    run: ApprovedRun,
    call: CallUnderApproval,
    op_id: str,
    params_hash: str | None,
    record: TargetShape,
) -> bool:
    """True when *call* is *op_id* with the params of *params_hash*, on its recorded target.

    *record* is the target record (the one rule of a target record,
    :func:`~meho_backplane.operations.approval_resume_checks.recorded_target`).
    With no target, the call has none. With a target, the call's target has
    its id and hash: the same connection settings and the same host as the
    call that waited; another host on the same target is not the call. A
    broken record matches no call.
    """
    from meho_backplane.operations._validate import params_hash_matches

    if (call.op_id, call.connector_id) != (op_id, run.connector_id):
        return False
    if record is None:
        # No target: the call has no target object at all, whatever its id.
        on_target = call.target is None
    elif isinstance(record, RecordedTarget):
        on_target = getattr(call.target, "id", None) == record.id and not (
            target_changed_since_record(call.target, record)
        )
    else:
        on_target = False
    return on_target and params_hash is not None and params_hash_matches(call.params, params_hash)


def _claim(run: ApprovedRun) -> bool:
    """Claim the one use of the approved call; with no wait in between, one task of the run wins."""
    if run.spent:
        return False
    run.spent.append(True)
    return True


async def _rise_covered(run: ApprovedRun, level: str) -> bool:
    """True when the approval of *run* covers a rise of a call to *level*: the one rule for a rise.

    A rise to ``destructive`` is not covered. A rise to ``dangerous`` is
    covered when the decision records that the person who approved may
    approve a ``dangerous`` change (:func:`_approver_may_approve_high_risk`).
    A rise to a lower level is covered.
    """
    if _rank(level) >= _RISK_ORDER.index("destructive"):
        return False
    if level == "dangerous":
        return await _approver_may_approve_high_risk(run)
    return True


async def _rise_stop(run: ApprovedRun, call: CallUnderApproval, *, exact: bool) -> Stop | None:
    """Why the call's level rose above the card and the rule for a rise does not cover it.

    The approved call compares its row's level with the card's
    ``registered_level`` (``risk_raised``) and its level in force with the
    card's ``safety_level`` (``level_rose_since_approval``). A step compares
    its level in force with the card's ``safety_level`` (``level_above_the_approval``).
    """
    card = cast(str, run.approved_in_force)
    if not exact:
        if _rank(call.level) <= _rank(card) or await _rise_covered(run, call.level):
            return None
        return Stop(LEVEL_ABOVE_THE_APPROVAL, "the level of the step is above the approval")
    registered = cast(str, run.approved_level)
    if _rank(call.row_level) > _rank(registered) and not await _rise_covered(run, call.row_level):
        why = (
            "higher than the approved one"
            if call.row_level == "destructive"
            else "and the person who approved it may not approve that level"
        )
        text = f"the risk level of {run.op_id!r} is now {call.row_level!r}, {why}"
        return Stop(RISK_RAISED, text)
    if _rank(call.level) <= _rank(card) or await _rise_covered(run, call.level):
        return None
    return Stop(
        LEVEL_ROSE_SINCE_APPROVAL,
        f"the risk level of this call rose since it was approved, from {card!r} to "
        f"{call.level!r} (rule {LEVEL_ROSE_SINCE_APPROVAL})",
    )


async def _approver_stop(run: ApprovedRun, call: CallUnderApproval, *, exact: bool) -> Stop | None:
    """Why the person who approved may not approve the call by the policy now.

    The one approve rule is asked for the card's level (``approver_level``)
    and for the level of the call now, each on its own: a policy entry holds
    for one level. A decision row with no recorded role counts as no.
    """
    for level in dict.fromkeys((run.approver_level, call.level)):
        answer = await _approve_rule_now(run, level, call.op_id)
        if answer is None:
            return Stop(
                APPROVER_ROLE_NOT_RECORDED,
                "the decision does not record the role of the person who approved it",
            )
        if answer[0]:
            continue
        if not exact:
            return Stop(
                APPROVER_MAY_NOT_APPROVE_STEP_LEVEL,
                f"the person who approved the run may not approve a {level!r} step",
            )
        return Stop(
            APPROVER_MAY_NOT_APPROVE_NOW,
            f"the person who approved it may not approve a {level!r} change by the policy "
            f"now (rule {answer[1]})",
        )
    return None


async def _call_level_now(
    run: ApprovedRun,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
    registered: str,
) -> str:
    """The call's level in force now, stamped as at the park with *registered*."""
    from meho_backplane.operations.call_level import call_level
    from meho_backplane.operations.decide_call import _card_level
    from meho_backplane.operations.dispatcher import stamp_card_levels

    level = await call_level(run.tenant_id, descriptor, target, params, machine=run.machine)
    card: dict[str, Any] = {}
    stamp_card_levels(card, registered, _card_level(level))
    return cast(str, card["safety_level"])


def _no_record_refusal(op_id: str) -> str:
    return (
        f"the grants of the agent that asked for {op_id!r} cannot be checked, because the "
        "approval request has no record of the agent"
    )


def _who_to_check(
    operator: Operator, op_id: str, *, requester_runs: bool
) -> tuple[Operator, Any] | str | None:
    """The login whose rights count and the context to bind.

    ``None`` when there is no agent to check; a refusal text when an agent
    asked but its card has no readable record.
    """
    if requester_runs:
        return operator, nullcontext()
    requester = approved_agent_requester()
    if requester is None:
        return None
    principal, act = requester
    if principal is None:
        return _no_record_refusal(op_id)
    return principal, structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: act})


def _refusal_text(
    run: ApprovedRun | None, why: str, *, new_approval: bool, no_record: bool = False
) -> str:
    """The answer to a refused approved run: the reason, and what to do next."""
    head = "the approved call" if run is None else f"approval request {run.request_id}"
    if no_record:
        return f"{head} did not run: {why}. The agent must ask again with a new request."
    if new_approval:
        return (
            f"{head} did not run: {why}, so this approval does not cover it. "
            "The request stays approved. Ask again with a new request."
        )
    return (
        f"{head} did not run: a new call of the login that asked would be refused now "
        f"({why}). The request stays approved. Run it again when the rights allow it, "
        "or ask again with a new request."
    )


def _refusal(
    run: ApprovedRun | None,
    why: str,
    *,
    new_approval: bool,
    code: str,
    no_record: bool = False,
) -> RightsRefusal:
    text = _refusal_text(run, why, new_approval=new_approval, no_record=no_record)
    return RightsRefusal(why, text, new_approval, code)


async def approved_run_refusal(
    *,
    operator: Operator,
    requester_runs: bool,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
    params: dict[str, Any],
    preview_hash: str | None,
) -> RightsRefusal | None:
    """Why the approved call may not run now, or ``None``.

    *requester_runs* is ``True`` when *operator* is the login that asked.
    The approved call is the top-level call; a call at another depth is
    refused, and a step of a multi-step operation keeps its own checks
    (:func:`approved_step_refusal_now`). When the run re-enters the parent
    the request records, the top-level call must be that parent, on the
    approved connector and target. The check only decides: it records no
    grant use.
    """
    run = _approved_run_var.get()
    if composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL:
        why = "the approved call runs only as the top-level call"
        return _refusal(run, why, new_approval=True, code=NOT_THE_APPROVED_CALL)
    # Before an approved multi-step operation starts, whoever approved it, its
    # step lists are checked again: a step the tenant may not use now refuses
    # the whole run, so no step of it runs.
    from meho_backplane.operations._audit import policy_rule_var
    from meho_backplane.operations._validate import refused_before_model_rule, unavailable_step

    unavailable = await unavailable_step(operator.tenant_id, descriptor)
    if unavailable is not None:
        # The denial's audit row names the rule, as the gate's own refusal does.
        policy_rule_var.set(refused_before_model_rule(STEP_NOT_AVAILABLE))
        # The answer is the sentence of the refusal of a first call.
        return RightsRefusal(unavailable, unavailable, False, STEP_NOT_AVAILABLE)
    rights = await _asker_rights_refusal(
        run,
        operator=operator,
        requester_runs=requester_runs,
        descriptor=descriptor,
        connector_id=connector_id,
        target=target,
        params=params,
        preview_hash=preview_hash,
    )
    if rights is not None:
        return rights
    row_level = descriptor.safety_level
    call = CallUnderApproval(
        connector_id=connector_id,
        op_id=descriptor.op_id,
        target=target,
        params=params,
        row_level=row_level,
        level=(
            row_level
            if run is None
            else await _call_level_now(run, descriptor, target, params, row_level)
        ),
        approved_call=True,
    )
    if run is not None and run.parent is not None:
        # The parent of the approved step starts only when the card has its
        # levels, the decision records the role of the person who approved,
        # and the approve rule lets that person approve the card's level by
        # the policy at the run; the one use of the approval stays with the step.
        if not _is_the_call(run, call, *run.parent):
            why = "the call is not the parent the request records"
            return _refusal(run, why, new_approval=True, code=NOT_THE_APPROVED_CALL)
        if not _card_has_levels(run):
            why = "the approval card has no level, so it covers no call"
            return _refusal(run, why, new_approval=True, code=CARD_HAS_NO_LEVEL)
        answer = await _approve_rule_now(run, run.approver_level, run.op_id)
        if answer is None:
            why = "the decision does not record the role of the person who approved it"
            return _refusal(run, why, new_approval=True, code=APPROVER_ROLE_NOT_RECORDED)
        if not answer[0]:
            why = (
                f"the person who approved it may not approve a {run.approver_level!r} change "
                f"by the policy now (rule {answer[1]})"
            )
            return _refusal(run, why, new_approval=True, code=APPROVER_MAY_NOT_APPROVE_NOW)
        # Nothing of the run is sent when the approval does not cover the saved step now.
        saved = await _saved_step_stop(run)
        if saved is not None:
            _log.info("approved_step_needs_new_approval", op_id=run.op_id, code=saved.code)
            text = _step_refusal_text(f"{POLICY_DENIED}: {saved.text}", run.parent[0])
            return RightsRefusal(saved.text, text, True, saved.code, step_op_id=run.op_id)
        return None
    stop = await may_go_ahead(call)
    if stop is None:
        return None
    _log.info("approved_run_needs_new_approval", op_id=descriptor.op_id, code=stop.code)
    return _refusal(run, stop.text, new_approval=True, code=stop.code)


async def _asker_rights_refusal(
    run: ApprovedRun | None,
    *,
    operator: Operator,
    requester_runs: bool,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
    params: dict[str, Any],
    preview_hash: str | None,
) -> RightsRefusal | None:
    """Why a new call of the one who asked, made now on *target*, would be refused; or ``None``.

    The policy gate of who asked, decide-only (:func:`_who_to_check`). An
    agent's request with no readable record of the agent is refused.
    """
    from meho_backplane.db.models import PermissionVerdict
    from meho_backplane.operations._validate import policy_gate

    who = _who_to_check(operator, descriptor.op_id, requester_runs=requester_runs)
    if isinstance(who, str):
        return _refusal(run, who, new_approval=True, no_record=True, code=REQUESTER_RECORD_MISSING)
    if who is None:
        return None
    principal, binding = who
    with binding:
        verdict, reason = await policy_gate(
            operator=principal,
            descriptor=descriptor,
            target=target,
            connector_id=connector_id,
            preview_hash=preview_hash,
            params=params,
            decide_only=True,
        )
    if verdict is not PermissionVerdict.DENY:
        return None
    _log.info(
        "approved_run_rights_refused",
        op_id=descriptor.op_id,
        requester_sub=principal.sub,
        operator_sub=operator.sub,
    )
    # The code of the rule that refused, as for a first call (``agent_grant_denied``, ...).
    why = reason or POLICY_DENIED
    return _refusal(run, why, new_approval=False, code=deny_reason_code(why))


async def approved_call_refusal_on(
    *,
    operator: Operator,
    requester_runs: bool,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
    params: dict[str, Any],
) -> RightsRefusal | None:
    """Why the approved call, running now, may not act on *target*; or ``None``.

    For an operation that finds the object it changes from its approved
    params: the one check of the approved call
    (:func:`approved_run_refusal`) ran in the dispatcher on the call as it
    was approved, which names no target. This checks again with *target*:
    the rights of the one who asked on it, the card's levels, the rise of
    the level of the call on *target* (its "high risk" mark counts) and
    whether the person who approved may approve the card's level and that
    level by the policy now. It does not ask again whether this is the
    approved call, and takes no use of the approval: the one check did both.
    """
    run = _approved_run_var.get()
    rights = await _asker_rights_refusal(
        run,
        operator=operator,
        requester_runs=requester_runs,
        descriptor=descriptor,
        connector_id=connector_id,
        target=target,
        params=params,
        preview_hash=None,
    )
    if rights is not None or run is None:
        return rights
    if not _card_has_levels(run):
        why = "the approval card has no level, so it covers no call"
        return _refusal(run, why, new_approval=True, code=CARD_HAS_NO_LEVEL)
    registered = descriptor.safety_level
    call = CallUnderApproval(
        connector_id=connector_id,
        op_id=descriptor.op_id,
        target=target,
        params=params,
        row_level=registered,
        level=await _call_level_now(run, descriptor, target, params, registered),
        approved_call=True,
    )
    stop = await _rise_stop(run, call, exact=True) or await _approver_stop(run, call, exact=True)
    if stop is None:
        return None
    _log.info("approved_call_refused_on_its_object", op_id=descriptor.op_id, code=stop.code)
    return _refusal(run, stop.text, new_approval=True, code=stop.code)


def _step_refusal_text(reason: str, parent_op: str | None = None) -> str:
    """The answer to a refused approved step: a step cannot run again on its own."""
    parent = (parent_op,) if parent_op is not None else composite_dispatch_var.get()
    operation = "the multi-step operation" if parent is None else repr(parent[0])
    return (
        f"{reason} (the approved step did not run. A step of a multi-step operation "
        f"cannot run again on its own: start a new run of {operation}.)"
    )


async def _saved_step_stop(run: ApprovedRun) -> Stop | None:
    """Why the approval does not cover the saved step now, before the parent enters.

    The rule of the step's own check (:func:`approved_step_refusal_now`),
    without taking the one use of the approval. ``None`` with no params of
    the step, no level and flag the handler declared for it, or no stored
    row of it: then the step is checked when it runs.
    """
    from meho_backplane.operations.step_level import step_check

    if run.step is None or run.step_declared is None:
        return _saved_step_not_known(run)
    if run.connector_id is None or not _card_has_levels(run):
        return None
    params, target = run.step
    # The step's row as the gate built it at the park: the level and flag the handler declared.
    check = await step_check(
        run.tenant_id,
        run.connector_id,
        run.op_id,
        target,
        machine=run.machine,
        declared=run.step_declared,
        params=params,
    )
    if not check.stored:
        return None
    registered = check.row.safety_level
    call = CallUnderApproval(
        connector_id=run.connector_id,
        op_id=run.op_id,
        target=target,
        params=params,
        row_level=registered,
        level=await _call_level_now(run, check.row, target, params, registered),
        approved_call=True,
    )
    return await _rise_stop(run, call, exact=True) or await _approver_stop(run, call, exact=True)


def _saved_step_not_known(run: ApprovedRun) -> Stop | None:
    """The answer for a saved step MEHO cannot check before the parent enters.

    A card made before the upgrade has no ``step_declared``, and a caller
    that passes no saved step gives none. Such a step is checked when it runs.
    """
    del run
    return None


async def approved_step_refusal_now(
    *,
    requester: Operator,
    act: str | None,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
    params: dict[str, Any],
    level: LevelInForce,
) -> Stop | None:
    """Why the approved step of a multi-step operation may not run now, or ``None``.

    Read when MEHO runs the parent of an approved step again, before the
    step clears. *descriptor* is the step with its level now (after the
    override rows). *params* are the step's params.
    Two checks, as for a single call:

    * **The approval** (:func:`may_go_ahead`). The row's level is the
      step's level.
    * **The rights of who asked**: the policy gate of *requester*, the one
      who asked for the run rebuilt from the request's record, with *act*,
      the acting agent of a hosted run, and the step's params. The gate
      decides at *level*, the level of the step check
      (:func:`~meho_backplane.operations.step_level.step_check`), as the
      step gate does. A ``deny`` refuses the step.

    The answer has the code of the refusal and the text for the caller.
    """
    from meho_backplane.db.models import PermissionVerdict
    from meho_backplane.operations._validate import policy_gate

    run = _approved_run_var.get()
    registered = descriptor.safety_level
    stop = await may_go_ahead(
        CallUnderApproval(
            connector_id=connector_id,
            op_id=descriptor.op_id,
            target=target,
            params=params,
            row_level=registered,
            level=(
                registered
                if run is None
                else await _call_level_now(run, descriptor, target, params, registered)
            ),
            approved_call=True,
        )
    )
    if stop is not None:
        _log.info("approved_step_needs_new_approval", op_id=descriptor.op_id, code=stop.code)
        return Stop(stop.code, _step_refusal_text(f"{POLICY_DENIED}: {stop.text}"))
    with act_binding(act):
        verdict, reason = await policy_gate(
            operator=requester,
            descriptor=descriptor,
            target=target,
            connector_id=connector_id,
            params=params,
            decide_only=True,
            level=level,
        )
    if verdict is not PermissionVerdict.DENY:
        return None
    _log.info("approved_step_grant_refused", op_id=descriptor.op_id, requester_sub=requester.sub)
    why = reason or POLICY_DENIED
    return Stop(deny_reason_code(why), _step_refusal_text(why))
