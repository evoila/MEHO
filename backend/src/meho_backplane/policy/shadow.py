# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shadow mode of the old policy evaluator. No code of MEHO calls this module.

The shadow never runs: MEHO has no switch for it, and no call path asks
these functions. The module stays until the old evaluator is removed.

What the functions do when a test calls them:

* :func:`shadow_call` runs after today's policy gate
  (:func:`~meho_backplane.operations._validate.policy_gate`). It builds
  the :class:`~meho_backplane.policy.evaluate.Asker` and
  :class:`~meho_backplane.policy.evaluate.Asked` of the call, does the
  lookups the evaluator needs (read only: it uses no grant and writes
  nothing), and compares the two verdicts.
* :func:`shadow_approval` runs after today's "may this person approve
  this request?" check and compares the two answers.

Each compare adds one to ``policy_shadow_compared_total``. On a difference
it writes one ``policy_shadow_mismatch`` log line with both answers and adds
one to the ``policy_shadow_mismatch_total`` metric. Today's answer is always
the one that counts. A failure inside the shadow is logged as
``policy_shadow_failed``, adds one to ``policy_shadow_failed_total`` and
never reaches the caller. Each metric has the label ``kind`` (``call`` or
``approval``).

The counts and every difference are also kept in the database
(:mod:`meho_backplane.policy.shadow_results`), so they outlive the log and
a restart. A difference row holds no parameter value and no secret.

:func:`shadow_call` also keeps the rule the evaluator matched
(:func:`~meho_backplane.policy.stamp.take_rule`), marked as a rule
that did not decide (#6044).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import structlog
from prometheus_client import Counter
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.delegation import acting_agent_login, resolve_actor_sub
from meho_backplane.auth.operator import Operator, PrincipalKind, is_human_principal
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor, PermissionVerdict
from meho_backplane.delete_names import STANDING_GRANT_DELETE_PATTERNS
from meho_backplane.policy.approvals_part import Stricter
from meho_backplane.policy.approve import ApprovalAsk, may_approve
from meho_backplane.policy.evaluate import (
    Asked,
    Asker,
    AskerKind,
    Decision,
    Lookups,
    RuleRef,
    Verdict,
    admin_console_rights_change,
    evaluate,
)
from meho_backplane.policy.shadow_results import Difference, Outcome, record, record_soon
from meho_backplane.policy.stamp import RuleStamp, forget_rule, keep_rule

__all__ = [
    "POLICY_SHADOW_COMPARED_TOTAL",
    "POLICY_SHADOW_FAILED_TOTAL",
    "POLICY_SHADOW_MISMATCH_TOTAL",
    "approval_ask_of",
    "asked_of",
    "asker_of",
    "evaluate_call",
    "shadow_approval",
    "shadow_call",
]

_log = structlog.get_logger(__name__)

#: Differences between the evaluator and today's checks, by kind
#: (``call`` or ``approval``). Zero is the goal before any switch turns on.
POLICY_SHADOW_MISMATCH_TOTAL: Counter = Counter(
    "policy_shadow_mismatch_total",
    "Differences between the policy evaluator in shadow mode and today's checks.",
    ["kind"],
)

#: Answers the evaluator compared with today's checks, by kind. With no
#: compares, "no difference" says nothing.
POLICY_SHADOW_COMPARED_TOTAL: Counter = Counter(
    "policy_shadow_compared_total",
    "Answers the policy evaluator in shadow mode compared with today's checks.",
    ["kind"],
)

#: Compares that failed inside the shadow, by kind.
POLICY_SHADOW_FAILED_TOTAL: Counter = Counter(
    "policy_shadow_failed_total",
    "Compares of the policy evaluator in shadow mode that failed.",
    ["kind"],
)

_KIND: dict[PrincipalKind, AskerKind] = {
    PrincipalKind.USER: "person",
    PrincipalKind.AGENT: "agent",
    PrincipalKind.SERVICE: "service",
    PrincipalKind.RUNNER: "runner",
}

_FROM_TODAY: dict[PermissionVerdict, Verdict] = {
    PermissionVerdict.AUTO_EXECUTE: Verdict.RUN,
    PermissionVerdict.NEEDS_APPROVAL: Verdict.WAIT,
    PermissionVerdict.DENY: Verdict.DENY,
}


def asker_of(operator: Operator, *, acting_agent: str | None = None) -> Asker:
    """The :class:`Asker` of *operator*; *acting_agent* is the agent of a hosted run."""
    roles = {operator.tenant_role.value}
    if operator.approver:
        roles.add("approver")
    if operator.self_approver:
        roles.add("sa_operator")
    if operator.platform_admin:
        roles.add("platform_admin")
    web = operator.web_session and is_human_principal(operator)
    return Asker(
        kind=_KIND.get(operator.principal_kind, "runner"),
        sub=operator.sub,
        tenant_id=operator.tenant_id,
        roles=frozenset(roles),
        via="web" if web else "token",
        acting_agent=acting_agent,
        tenant_chosen=operator.tenant_chosen,
    )


def _op_class(descriptor: EndpointDescriptor, params: dict[str, Any] | None) -> frozenset[str]:
    from meho_backplane.op_classes import is_root_shell, needs_per_call_approval
    from meho_backplane.operations.grant_approval import is_rights_change_op
    from meho_backplane.operations.rights_change_console import params_write_credential
    from meho_backplane.operations.role_floors import asks_for_change
    from meho_backplane.operations.service_grants import (
        delete_grant_reason,
        descriptor_credential_reason,
        descriptor_credential_waits,
    )
    from meho_backplane.policy.floors import ASKS_FOR_CHANGE

    op_id = descriptor.op_id
    patterns = STANDING_GRANT_DELETE_PATTERNS
    marks = {
        "root_shell": is_root_shell(op_id),
        "per_call_approval": needs_per_call_approval(
            op_id, getattr(descriptor, "product", None), getattr(descriptor, "impl_id", None)
        ),
        "credential": descriptor_credential_reason(descriptor) is not None,
        "credential_waits": (
            descriptor_credential_waits(descriptor) or params_write_credential(op_id, params)
        ),
        "delete_shaped": delete_grant_reason(op_id, patterns, descriptor) is not None,
        "classified_always_wait": descriptor.policy_always_wait,
        "rights_change": is_rights_change_op(op_id),
        ASKS_FOR_CHANGE: asks_for_change(descriptor, params),
    }
    return frozenset(name for name, on in marks.items() if on)


def asked_of(
    descriptor: EndpointDescriptor,
    *,
    connector_id: str | None,
    target: Any,
    params: dict[str, Any] | None = None,
) -> Asked:
    """The :class:`Asked` of one call of *descriptor* with *params*.

    Category and labels stay empty: no customer rule reads them in part 1.
    """
    from meho_backplane.operations._validate import _is_mutating
    from meho_backplane.operations.caller_address import has_caller_address

    target_id = getattr(target, "id", None) if target is not None else None
    return Asked(
        connector_id=connector_id,
        op_id=descriptor.op_id,
        risk=descriptor.safety_level,
        always_wait=bool(descriptor.requires_approval),
        mutating=_is_mutating(descriptor),
        caller_address=has_caller_address(descriptor.parameter_schema),
        op_class=_op_class(descriptor, params),
        target=str(target_id) if target_id is not None else None,
    )


async def _agent_grant(operator: Operator, op_id: str, target: Any) -> tuple[Verdict, str] | None:
    from meho_backplane.auth.permissions import matched_grant

    target_id = getattr(target, "id", target) if target is not None else None
    async with get_sessionmaker()() as session:
        found = await matched_grant(
            session=session, operator=operator, op_id=op_id, target_id=target_id
        )
    if found is None:
        return None
    verdict, source = found
    return _FROM_TODAY[verdict], source


async def _service_lookups(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str | None,
    preview_hash: str | None,
    decide_only: bool,
    params: dict[str, Any] | None,
) -> dict[str, Any]:
    """Read scope, standing grant and run approval of a service login. Writes nothing.

    When the op's check by params says no grant may clear the call
    (:func:`~meho_backplane.operations.grant_cover_check.grant_cover_refusal`),
    neither is looked up, the same as in the policy gate.
    """
    from meho_backplane.operations.approval_queue import load_approve_policy
    from meho_backplane.operations.call_level import call_level
    from meho_backplane.operations.grant_cover_check import grant_cover_refusal
    from meho_backplane.operations.run_approval_gate import consult_and_record_run_approval
    from meho_backplane.operations.service_grants import consult_and_record_grant
    from meho_backplane.operations.service_read_scopes import read_scope_denial

    found: dict[str, Any] = {
        "read_scope_denial": await read_scope_denial(operator=operator, target=target)
    }
    if connector_id is None:
        return found
    if await grant_cover_refusal(operator, descriptor, target, connector_id, params) is not None:
        return {**found, "standing_grant": None, "run_approval": None}
    if decide_only or descriptor.safety_level != "destructive" or preview_hash is not None:
        grant_id = await consult_and_record_grant(
            operator=operator,
            descriptor=descriptor,
            target=target,
            connector_id=connector_id,
            record=False,
        )
        found["standing_grant"] = str(grant_id) if grant_id is not None else None
    # This evaluator has no decision of its own to take the level and the
    # policy from, so it reads both as the policy gate does.
    level = await call_level(operator.tenant_id, descriptor, target, params)
    run_id = await consult_and_record_run_approval(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        level=level.level,
        policy=await load_approve_policy(operator.tenant_id),
        record=False,
    )
    found["run_approval"] = str(run_id) if run_id is not None else None
    return found


async def evaluate_call(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str | None,
    preview_hash: str | None = None,
    decide_only: bool = False,
    params: dict[str, Any] | None = None,
) -> Decision:
    """Do the lookups for one call and return the evaluator's decision. Writes nothing."""
    actor_sub = resolve_actor_sub()
    asker = asker_of(operator, acting_agent=actor_sub)
    asked = asked_of(descriptor, connector_id=connector_id, target=target, params=params)
    found: dict[str, Any] = {}
    if asker.kind == "agent":
        found["agent_grant"] = await _agent_grant(operator, descriptor.op_id, target)
    if actor_sub is not None:
        agent = acting_agent_login(operator, actor_sub)
        found["acting_agent_grant"] = await _agent_grant(agent, descriptor.op_id, target)
    if asker.kind == "service":
        found.update(
            await _service_lookups(
                operator=operator,
                descriptor=descriptor,
                target=target,
                connector_id=connector_id,
                preview_hash=preview_hash,
                decide_only=decide_only,
                params=params,
            )
        )
    if admin_console_rights_change(asker, asked):
        from meho_backplane.operations.rights_change_console import console_check

        check = await console_check(
            operator,
            connector_id=connector_id,
            descriptor=descriptor,
            target=target,
            params=params,
        )
        found["rights_change_refusal"] = check.refusal
        found["rights_change_waits"] = check.waits
    return evaluate(asker, asked, Lookups(**found))


def _shadow_stamp(decision: Decision) -> RuleStamp:
    """The rule of *decision*, marked as not deciding: in shadow mode today's checks decide."""
    rule = decision.rule
    return RuleStamp(
        source=rule.source,
        rule_id=rule.rule_id,
        text=rule.text,
        policy_version=rule.policy_version,
        decided=False,
        verdict=decision.verdict.value,
    )


async def shadow_call(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str | None,
    today: tuple[PermissionVerdict, str | None],
    preview_hash: str | None = None,
    decide_only: bool = False,
    params: dict[str, Any] | None = None,
) -> None:
    """Compare the evaluator with today's verdict *today* for one call. Never raises.

    Keeps the rule the evaluator matched
    (:func:`~meho_backplane.policy.stamp.keep_rule`).
    """
    forget_rule()
    try:
        decision = await evaluate_call(
            operator=operator,
            descriptor=descriptor,
            target=target,
            connector_id=connector_id,
            preview_hash=preview_hash,
            decide_only=decide_only,
            params=params,
        )
        keep_rule(_shadow_stamp(decision))
        difference = _call_difference(
            operator=operator,
            descriptor=descriptor,
            connector_id=connector_id,
            today=today,
            decision=decision,
            decide_only=decide_only,
        )
    except Exception:
        _log.exception("policy_shadow_failed", kind="call", op_id=descriptor.op_id)
        POLICY_SHADOW_FAILED_TOTAL.labels(kind="call").inc()
        await record(operator, kind="call", outcome="failed")
        return
    POLICY_SHADOW_COMPARED_TOTAL.labels(kind="call").inc()
    outcome: Outcome = "same" if difference is None else "differed"
    await record(operator, kind="call", outcome=outcome, difference=difference)


def _rule_label(rule: RuleRef) -> str:
    return f"{rule.source}:{rule.rule_id}"


def _call_difference(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    connector_id: str | None,
    today: tuple[PermissionVerdict, str | None],
    decision: Decision,
    decide_only: bool,
) -> Difference | None:
    """``None`` when the two verdicts agree; else log and count the difference."""
    today_verdict, today_reason = today
    if decision.verdict is _FROM_TODAY[today_verdict]:
        return None
    POLICY_SHADOW_MISMATCH_TOTAL.labels(kind="call").inc()
    _log.warning(
        "policy_shadow_mismatch",
        kind="call",
        tenant_id=str(operator.tenant_id),
        operator_sub=operator.sub,
        principal_kind=operator.principal_kind.value,
        connector_id=connector_id,
        op_id=descriptor.op_id,
        safety_level=descriptor.safety_level,
        decide_only=decide_only,
        today_verdict=today_verdict.value,
        today_reason=today_reason,
        shadow_verdict=decision.verdict.value,
        shadow_rule_source=decision.rule.source,
        shadow_rule_id=decision.rule.rule_id,
        shadow_rule_text=decision.rule.text,
        shadow_trace=list(decision.trace),
    )
    return Difference(
        op_id=descriptor.op_id,
        connector_id=connector_id,
        today_answer=_FROM_TODAY[today_verdict].value,
        shadow_answer=decision.verdict.value,
        shadow_rule=_rule_label(decision.rule),
    )


def approval_ask_of(operator: Operator, request: ApprovalRequest) -> ApprovalAsk:
    """The :class:`ApprovalAsk` of *request*, as *operator* would see it."""
    from meho_backplane.db.models import ApprovalRequestStatus
    from meho_backplane.operations.approval_queue import (
        ApprovalRoleFloorError,
        approval_risk_level,
    )
    from meho_backplane.operations.grant_approval import check_grant_approval, is_rights_change
    from meho_backplane.operations.people_behind import behind_subs, people_behind_unknown

    effect = request.proposed_effect or {}
    waits_because = effect.get("waits_because")
    grant_refusal: str | None = None
    try:
        check_grant_approval(operator, request)
    except ApprovalRoleFloorError as exc:
        grant_refusal = exc.reason_text
    return ApprovalAsk(
        requester_sub=request.principal_sub,
        op_id=request.op_id,
        risk=approval_risk_level(request),
        pending=request.status == ApprovalRequestStatus.PENDING.value,
        waits_because=waits_because if isinstance(waits_because, str) else None,
        rights_change=is_rights_change(request),
        grant_refusal=grant_refusal,
        people_behind=behind_subs(request.people_behind),
        requester_unknown=people_behind_unknown(request.principal_kind, request.people_behind),
    )


def shadow_approval(
    operator: Operator,
    request: ApprovalRequest,
    *,
    today: bool,
    after: AsyncSession | None = None,
    stricter: Stricter | None = None,
) -> None:
    """Compare the evaluator with today's answer *today* to "may approve?". Never raises.

    With *after*, the result is stored only when the session *after* is
    closed (:func:`~meho_backplane.policy.shadow_results.record_soon`).
    *stricter* are the stricter entries of the stored policy files that
    the decision read; the evaluator asks the approve rule with them.
    """
    try:
        ask = replace(approval_ask_of(operator, request), stricter=stricter)
        allowed, rule = may_approve(asker_of(operator), ask)
    except Exception:
        _log.exception("policy_shadow_failed", kind="approval", op_id=request.op_id)
        POLICY_SHADOW_FAILED_TOTAL.labels(kind="approval").inc()
        record_soon(operator, kind="approval", outcome="failed", after=after)
        return
    POLICY_SHADOW_COMPARED_TOTAL.labels(kind="approval").inc()
    if allowed == today:
        record_soon(operator, kind="approval", outcome="same", after=after)
        return
    POLICY_SHADOW_MISMATCH_TOTAL.labels(kind="approval").inc()
    _log.warning(
        "policy_shadow_mismatch",
        kind="approval",
        tenant_id=str(operator.tenant_id),
        operator_sub=operator.sub,
        principal_kind=operator.principal_kind.value,
        approval_request_id=str(request.id),
        op_id=request.op_id,
        today_may_approve=today,
        shadow_may_approve=allowed,
        shadow_rule_source=rule.source,
        shadow_rule_id=rule.rule_id,
        shadow_rule_text=rule.text,
    )
    record_soon(
        operator,
        kind="approval",
        outcome="differed",
        difference=Difference(
            op_id=request.op_id,
            connector_id=request.connector_id,
            today_answer=_approval_answer(today),
            shadow_answer=_approval_answer(allowed),
            shadow_rule=_rule_label(rule),
        ),
        after=after,
    )


def _approval_answer(allowed: bool) -> str:
    return "may_approve" if allowed else "may_not_approve"
