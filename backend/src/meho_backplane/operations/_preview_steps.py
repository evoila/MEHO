# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The step check of ``preview_operation`` (#5492).

A multi-step operation checks MEHO policy again before each write step
(:func:`~meho_backplane.operations.composite.enforce_subop_policy`). A
grant on the operation alone does not let the steps run: a step without
its own grant waits for approval. So the preview must not say "runs at
once" only because the operation has a grant.

The steps come from every list declared for the operation
(:mod:`~meho_backplane.operations.governed_subops`). Each step is checked
on the connector of its list and on the connector of the call, and the
stricter answer counts. A list has every
step the operation may run, reads too, and on some connectors more than
one way to do the work. The preview cannot know which steps the call will
run, because it never contacts the target. So it checks every listed step
that is not a declared read (its own registered row declares the effect
``read``), and the call reads as covered only when each of them is. A
declared read that writes or makes a credential (its declared class) is
checked too, because the step gate makes it wait. For an agent's call the
declared reads are checked as well, each at its own level, because an
agent grant can ask approval for a read alone (#8027); a read counts only
when it waits. That can say "waits"
for a call that then does not need the step; it never says "runs at
once" for a call whose step will wait.

The preview does not know the params of a step either. A step whose
operation checks its params (a Keycloak write: it waits in a protected
realm) is asked with no params. When the policy lets the step run and
only that check makes it wait, the step runs in an ordinary realm and
waits in a protected one. The preview says "waits", and its reason says
both cases in one line
(:data:`~meho_backplane.operations.decide_call.REALM_NOT_KNOWN`).

A listed step can itself be a multi-step operation with its own list.
The check then goes into that list too, at every level.

Each step is checked with the same :func:`policy_gate` the step gate runs,
with the same declared facts (``dangerous``, no ``requires_approval``,
the level every shipped write step uses), raised by the override rows of
the step's operation and by the classification like at the step gate, and
with ``decide_only=True``, so nothing is written and no grant is used.

The dispatcher checks the same list for an agent call before anything runs
(:func:`agent_step_refusal`): a write step that no grant covers
refuses the whole call with ``agent_no_grant``, and a write step that a
``deny`` grant meets refuses it with ``agent_grant_denied`` (#6285). A
multi-step operation that changes something and declares no steps is
refused with ``agent_steps_not_declared`` (#6298). The dispatcher runs the
check again when an approved call resumes. So the call never stops
half-way.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.auth.permissions import agent_grant_name
from meho_backplane.broadcast.history import WRITE_OP_CLASSES
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.operations._audit import descriptor_op_class
from meho_backplane.operations._lookup import connector_key
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.deny_reasons import (
    AGENT_GRANT_DENIED,
    AGENT_NO_GRANT,
    AGENT_STEPS_NOT_DECLARED,
    deny_reason_code,
    is_agent_no_grant,
)
from meho_backplane.operations.governed_subops import steps_declared
from meho_backplane.operations.write_steps import (
    WriteStep,
    declared_read_steps,
    declared_write_steps,
)
from meho_backplane.policy.stamp import forget_rule, keep_rule, take_rule

if TYPE_CHECKING:
    from meho_backplane.operations.decide_call import PolicyDocuments

__all__ = [
    "agent_acts",
    "agent_step_refusal",
    "has_steps_to_check",
    "preview_step_verdict",
]


async def _step_verdict(
    *,
    operator: Operator,
    step: WriteStep,
    target: Any,
    documents: PolicyDocuments | None = None,
    connector_id: str | None = None,
) -> tuple[PermissionVerdict, str | None]:
    """The gate's answer for one write step, as the step gate gives it.

    *connector_id* is the connector of the call. The step is checked on it
    and on the connector its list names, and the stricter check counts
    (:func:`~meho_backplane.operations.step_level.stricter_step_check`);
    without it, on the list's connector only. The gate decides at the level
    of that check. Before the call runs, the stored row of the step's
    operation stands in for what its handler declares. *documents* are
    policy files to decide with in place of the stored ones.
    """
    # Imported late: the step check and the decision code import this module's importers.
    from meho_backplane.operations.decide_call import machine_call
    from meho_backplane.operations.step_level import stricter_step_check

    [check, *_], _ = await stricter_step_check(
        operator.tenant_id,
        step.connector_id,
        connector_id or step.connector_id,
        step.op_id,
        target,
        machine=machine_call(operator, resolve_actor_sub()),
    )
    row = check.row
    return await policy_gate(
        operator=operator,
        descriptor=row,
        target=target,
        connector_id=connector_key(row.product, row.version, row.impl_id),
        decide_only=True,
        documents=documents,
        level=check.answer,
    )


def _steps_to_check(
    operator: Operator, op_id: str, connector_id: str
) -> list[tuple[WriteStep, bool]]:
    """The steps the preview checks, each with ``True`` for a write step.

    The write steps; for an agent's call the read steps too, because an
    agent grant can ask approval for a read step alone (#8027).
    """
    steps = [(step, True) for step in declared_write_steps(op_id, connector_id)]
    if agent_acts(operator):
        steps += [(step, False) for step in declared_read_steps(op_id, connector_id)]
    return steps


def _counted(verdict: PermissionVerdict, *, write: bool) -> PermissionVerdict:
    """The verdict of a step as the preview counts it.

    A read step counts only when it waits; the up-front check refuses no
    read. Any other answer of a read step reads as "runs", and its kept
    rule is dropped.
    """
    if write or verdict is PermissionVerdict.NEEDS_APPROVAL:
        return verdict
    forget_rule()
    return PermissionVerdict.AUTO_EXECUTE


async def preview_step_verdict(
    *,
    operator: Operator,
    op_id: str,
    connector_id: str,
    target: Any,
    documents: PolicyDocuments | None = None,
) -> tuple[PermissionVerdict, str] | None:
    """The verdict of the operation's write steps, or ``None`` when all may run.

    ``None`` also when the operation lists no steps. A denied step gives
    ``DENY``; else a step that waits gives ``NEEDS_APPROVAL``. For an
    agent's call (:func:`agent_acts`) the declared read steps are checked
    too, each at its own level, and a read step counts only when it waits:
    an agent grant can ask approval for a read alone (#8027). The reason
    names the steps, and says both cases for a step that waits only in a
    protected realm. The steps come from
    :func:`~meho_backplane.operations.write_steps.declared_write_steps`, with
    the list for *connector_id*, the connector of the call. The kept rule
    (:func:`~meho_backplane.policy.stamp.take_rule`) is then the rule of the
    step that decided: the denied step, or the first step that waits.
    *documents* are policy files to decide with in place of the stored ones
    (``meho policy explain --file``): the steps read them too.
    """
    # Imported late: the decision code imports the modules that import this one.
    from meho_backplane.operations.decide_call import REALM_NOT_KNOWN, REALM_RULE

    waiting: list[str] = []
    realm_not_known: list[str] = []
    waiting_rule = None
    for step, write in _steps_to_check(operator, op_id, connector_id):
        step_op_id = step.op_id
        verdict, reason = await _step_verdict(
            operator=operator,
            step=step,
            target=target,
            documents=documents,
            connector_id=connector_id,
        )
        verdict = _counted(verdict, write=write)
        if verdict is PermissionVerdict.DENY:
            return verdict, f"the step {step_op_id} is denied: {reason or 'denied'}"
        if verdict is PermissionVerdict.NEEDS_APPROVAL:
            rule = take_rule()
            if not waiting and not realm_not_known:
                waiting_rule = rule
            # Asked with no params: the policy lets the step run, the realm is not known.
            if rule is not None and rule.label() == REALM_RULE:
                realm_not_known.append(step_op_id)
            else:
                waiting.append(step_op_id)
    forget_rule()
    if not waiting and not realm_not_known:
        return None
    if waiting_rule is not None:
        keep_rule(waiting_rule)
    lines: list[str] = []
    if waiting:
        lines.append(
            f"these steps have no grant: {', '.join(waiting)}. When the call "
            "runs one of them, that step waits for approval"
        )
    if realm_not_known:
        lines.append(f"for the steps {', '.join(realm_not_known)}, {REALM_NOT_KNOWN}")
    return PermissionVerdict.NEEDS_APPROVAL, ". ".join(lines)


def agent_acts(operator: Operator) -> bool:
    """True when an agent makes this call: an agent login, or a hosted agent run."""
    return operator.principal_kind is PrincipalKind.AGENT or resolve_actor_sub() is not None


def _agent_label(operator: Operator) -> str:
    """The agent a grant is for: the run's agent, or ``agent:<name>`` of the login."""
    return resolve_actor_sub() or agent_grant_name(operator)


def _how_to_change_grant(agent: str) -> str:
    return (
        f"An admin changes the grant with `meho agent grant list --principal {agent}` "
        "and `meho agent grant revoke <grant-id>`, or in the console under Agents."
    )


def _undeclared_write_composite(descriptor: EndpointDescriptor) -> bool:
    """True for a multi-step operation that changes something and lists no steps."""
    return (
        descriptor.source_kind == "composite"
        and descriptor_op_class(descriptor) in WRITE_OP_CLASSES
        and not steps_declared(descriptor.op_id)
    )


def has_steps_to_check(descriptor: EndpointDescriptor) -> bool:
    """True when :func:`agent_step_refusal` has something to check for this operation.

    That is a listed write step, or a multi-step write that lists no steps.
    """
    connector_id = connector_key(descriptor.product, descriptor.version, descriptor.impl_id)
    return bool(
        declared_write_steps(descriptor.op_id, connector_id)
    ) or _undeclared_write_composite(descriptor)


def _steps_not_declared_refusal(operator: Operator, descriptor: EndpointDescriptor) -> str:
    """Refuse an agent's call of a multi-step write that lists no steps (#6298).

    MEHO cannot check the agent's grants for steps it does not know, so the
    call could stop half-way at a step the grants refuse.
    """
    agent = _agent_label(operator)
    return (
        f"{AGENT_STEPS_NOT_DECLARED}: agent {agent} may not run the multi-step "
        f"operation {descriptor.op_id!r}: it changes something, but its connector "
        "does not list its steps, so MEHO cannot check the agent's grants for each "
        "step and refuses the call before it starts. The connector must declare "
        "the steps of the operation (register_governed_subops), or declare that it "
        "has none (declare_no_governed_subops)."
    )


async def agent_step_refusal(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
) -> str | None:
    """The refusal for a write step the agent's grants refuse, or ``None``.

    A write step is refused when the call reaches it if no grant covers
    it, or if a ``deny`` grant meets it (#6285). The multi-step operation
    would then stop half-way. The dispatcher calls this before it stores an
    approval request or runs a
    step, and again when an approved call resumes (#6298), with the same
    step list the preview checks, and refuses the whole call instead. A
    step with no grant gives a reason that starts with ``agent_no_grant:``.
    A step with a ``deny`` grant gives a reason that names the agent, the
    step and the grant's own text, so its code is ``agent_grant_denied``.

    A multi-step operation that changes something and declares no steps
    is refused for an agent with ``agent_steps_not_declared:`` (#6298).
    """
    op_id = descriptor.op_id
    if agent_acts(operator) and _undeclared_write_composite(descriptor):
        return _steps_not_declared_refusal(operator, descriptor)
    for step in declared_write_steps(op_id, connector_id):
        step_op_id = step.op_id
        verdict, reason = await _step_verdict(
            operator=operator, step=step, target=target, connector_id=connector_id
        )
        if verdict is not PermissionVerdict.DENY or not reason:
            continue
        if is_agent_no_grant(reason):
            return (
                f"{AGENT_NO_GRANT}: the operation {op_id!r} has a write step "
                f"{step_op_id} that no grant covers, so MEHO refuses the call "
                f"before any step runs ({reason})"
            )
        if deny_reason_code(reason) == AGENT_GRANT_DENIED:
            agent = _agent_label(operator)
            return (
                f"agent {agent} may not run the operation {op_id!r}: it has a write "
                f"step {step_op_id} that a grant denies, so MEHO refuses the call "
                f"before any step runs ({reason}). {_how_to_change_grant(agent)}"
            )
    return None
