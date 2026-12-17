# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The one decision for a call: run, wait for a person, or refuse.

:func:`decide_call` is what ``policy_gate`` asks after its own three
refusals (a revoked agent, a caller who may not ask, an MCP profile). It
reads the facts of one call (:class:`CallFacts`) and answers with a
:class:`~meho_backplane.db.models.PermissionVerdict` and a reason.

The order:

1. **Role refusals.** A person below the operation's role floor is refused
   (rule ``model:role_floor``). An agent login, a service login and a
   hosted agent run below that role are not refused here: for them no rule
   lets the call run (no agent rule, no standing grant, no run approval,
   and not the rule that runs a ``safe`` call), so the call waits for a
   person who has the role, and the person who approves is checked at
   the approval. In a hosted agent run the person's floor refuses a call
   that would run with no person. An agent grant that refuses the call
   refuses it (``model:agent_grant_refused``); a matching grant row that
   says "needs approval" makes a ``safe`` call wait
   (``model:agent_grant_waits``). A call on a
   high-risk target of an imported operation whose facts nobody confirmed
   and that has no preview is refused (``model:unconfirmed_on_high_risk``).
2. **The level in force**
   (:func:`~meho_backplane.operations.call_level.call_level`): the level the operation was
   registered with, the stored raises of the install and the tenant, the
   declared steps, the high-risk mark of the target
   (:func:`~meho_backplane.targets.high_risk.is_high_risk`) and the preview
   fact (:func:`~meho_backplane.operations._preview.has_blast_radius_preview`).
   The fact "has a preview" comes from what the server registered, never
   from the call.
3. **Run or wait** (:func:`~meho_backplane.policy.model.decide`). Its first
   step: while a stored ``approvals`` part cannot be read, every call waits
   (``model:policy_not_readable_waits``). Then the level,
   the caller column, the role, the agent rules, the outer limits and the
   operation rules of the policy files. They are the stored files, or the
   files the asker gives (:attr:`CallFacts.documents`): ``meho policy
   explain --file`` and the import card ask about a file that is not
   stored.
4. **A cover.** A waiting call of a service login may run under a live
   standing grant or a live run approval, by level only: never at
   ``destructive``. The read scope of the service login is asked for every
   read, also under a cover: a read outside the scope is refused
   (``model:read_scope``), and the cover is not used.
5. **A check of the call's input.** An operation can register a check of
   its params that says the call needs a person
   (:func:`~meho_backplane.operations.grant_cover_check.grant_cover_refusal`):
   a Keycloak write in a protected realm (MEHO's own login realm,
   ``master``, the target's admin realm). Such a call never runs at once:
   no rule, no agent rule and no cover lets it run. It waits for a person.
   A Keycloak write without a per-call mark names the rule
   ``model:protected_realm_waits``, for every kind of caller and every
   policy file, also when the policy alone makes it wait. A write with a
   per-call mark has no such check: it waits on every call, in every realm,
   and names the rule of its per-call wait.
   A call with no params (the import card, the pre-check of a step, the
   check of a second target) waits by this check when the policy lets it
   run, or when a standing grant or a run approval would cover it in an
   ordinary realm. Its reason then says both cases in one line
   (:data:`REALM_NOT_KNOWN`). When the policy makes it wait and nothing
   would cover it, it keeps the rule of the policy. ``meho policy explain``
   asks with empty params, so the check reads the realm of the target, as
   for a call.

An **open row** is a typed or multi-step operation that leaves out one of
the nine facts (:func:`~meho_backplane.operations.attribute_rules.leaves_out_a_fact`).
Every connector package operation is one today. For an open row the code's
approval mark, a credential op class, an address parameter and the root
shell mark make the level at least ``dangerous``; no agent rule counts; and
a standing grant or a run approval covers it exactly as before this model,
also with the refusal of a fixed rule
(:func:`~meho_backplane.policy.fixed_rules.fixed_rule_for`).

A call with a rule for the call itself always waits, with no cover: one
that sets a parameter marked "wait when set", and one that handles a
credential by its input or by its connector's mark (for example a read
inside a guest machine through a generic call). A call whose input makes it
a delete counts at least as ``dangerous``.

A hosted agent run asks twice: once for the caller, once for the run's
agent in the ``service_agent`` column; the stricter answer wins.

A step of a multi-step operation is asked about with a row built in
memory. Its facts are resolved once
(:func:`~meho_backplane.operations.call_level.with_stored_facts`), and the
level, the open-row check, the agent rules and the cover all read that
row, so the step gets the answer of the same call made directly.

Every answer names the rule that decided (``model:<rule>``) and the level
in force (:class:`CallDecision`), and keeps both for the audit row and the
approval card (:func:`~meho_backplane.policy.stamp.keep_rule`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Final, NamedTuple, cast

import structlog

from meho_backplane.auth.caller_kind import caller_kind
from meho_backplane.auth.delegation import acting_agent_login, resolve_actor_sub
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole, is_human_principal
from meho_backplane.auth.permissions import matched_grant, resolve_verdict
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.operations._preview import has_blast_radius_preview
from meho_backplane.operations.call_level import (
    as_registered,
    call_level,
    is_open_row,
    stored_row_of,
    with_stored_facts,
)
from meho_backplane.operations.card_reads import remembered
from meho_backplane.operations.role_floors import asker_floor_denial, role_floor_denial
from meho_backplane.policy.approvals_part import Role, operation_rule_for
from meho_backplane.policy.fixed_rules import fixed_rule_for
from meho_backplane.policy.level import LevelInForce
from meho_backplane.policy.model import (
    POLICY_NOT_READABLE_WAITS,
    AgentLimits,
    Cover,
    ModelAnswer,
    PolicyCells,
    cells_for_call,
    column_of,
    decide,
    stricter,
)
from meho_backplane.policy.stamp import RuleStamp, keep_rule
from meho_backplane.policy.store import connector_id_of
from meho_backplane.targets.high_risk import is_high_risk

if TYPE_CHECKING:
    from meho_backplane.operations.approval_queue import ApprovePolicy

__all__ = [
    "REALM_NOT_KNOWN",
    "REALM_RULE",
    "ROLE_WAIT_NOTE",
    "RULE_TEXTS",
    "CallDecision",
    "CallFacts",
    "PolicyDocuments",
    "decide_call",
    "machine_call",
    "model_role",
    "recorded_level_reasons",
]

_log = structlog.get_logger(__name__)

#: One plain sentence for each rule that can decide a call.
RULE_TEXTS: Final[dict[str, str]] = {
    "model:role_floor": "the caller's role is below the role this operation needs",
    "model:agent_grant_refused": "an agent grant refuses this call",
    "model:agent_grant_waits": "an agent grant makes this call wait for a person",
    "model:unconfirmed_on_high_risk": (
        "the target is high risk, and nobody has confirmed the facts of this imported "
        "operation, which has no preview; a person confirms them in the review drawer first"
    ),
    "model:read_scope": "the call is outside the read scope of this service login",
    "model:destructive_waits": "a destructive operation always waits for a person's approval",
    "model:always_waits": "every call of this operation waits for a person's approval",
    "model:operation_waits": "the policy file says this operation always waits for approval",
    POLICY_NOT_READABLE_WAITS: (
        "the stored policy of the install or of this tenant cannot be read, so every call "
        "waits until a Platform Admin has stored the policy again"
    ),
    "model:safe_runs": "a safe operation runs at once",
    "model:person_runs_caution": "a person in the web console runs a caution operation at once",
    "model:waits_for_person": "a person approves this call",
    "model:agent_cell_runs": "the agent rules let this kind of caller run this level",
    "model:above_limit_waits": (
        "the agent rules let it run, but the level is above the limit for this caller, "
        "so a person approves it"
    ),
    "model:standing_grant_runs": "a standing grant covers this call",
    "model:run_approval_runs": "a run approval covers this call",
    "model:protected_realm_waits": (
        "the call writes a sign-in realm that MEHO protects (MEHO's own login realm, "
        "master, or the admin realm of the target), or MEHO could not read the realm, "
        "so a person approves it"
    ),
}

#: The rule of a call that waits by the check of its input.
REALM_RULE: Final[str] = "model:protected_realm_waits"

#: The text of that rule for an asker that gives no params: the policy lets the
#: call run, and the realm it writes is not known.
#: Named beside the unreadable-policy rule when the call is also a Keycloak
#: write in a protected realm (:data:`REALM_RULE`).
PROTECTED_REALM_NOTE: Final[str] = (
    "the call is also a Keycloak write in a protected realm, which a person approves"
)

REALM_NOT_KNOWN: Final[str] = (
    "this check does not know the realm of the write: in an ordinary realm the realm "
    "check lets it pass, and the other checks of the call still apply; in a protected "
    "realm (MEHO's own login realm, master, or the admin realm of the target) a person "
    "approves it"
)

#: The end of the wait reason of an agent, a service login or a hosted run below the role.
ROLE_WAIT_NOTE: Final[str] = (
    "the caller's role is below the role this operation needs, so no rule lets it run, "
    "also not for a safe read; a person who has that role approves it"
)

_ROLE_OF: Final[dict[TenantRole, Role]] = {
    TenantRole.READ_ONLY: "Reader",
    TenantRole.OPERATOR: "Operator",
    TenantRole.TENANT_ADMIN: "Admin",
}


class PolicyDocuments(NamedTuple):
    """The install's and the tenant's policy file (the tenant's is ``None`` when it has none)."""

    install: Any
    tenant: Any


@dataclass(frozen=True)
class CallFacts:
    """What ``policy_gate`` knows about one call.

    *documents* are the policy files to decide with, in place of the stored
    ones: a file that is not imported. *level* is the level in force of this
    same call when the asker has worked it out already
    (:func:`~meho_backplane.operations.call_level.call_level`): the import
    card asks about one operation for several roles and two files.
    """

    operator: Operator
    descriptor: EndpointDescriptor
    target: Any
    connector_id: str | None
    preview_hash: str | None = None
    params: dict[str, Any] | None = None
    decide_only: bool = False
    documents: PolicyDocuments | None = None
    level: LevelInForce | None = None


class CallDecision(NamedTuple):
    """The answer for one call: the verdict, its reason, the rule and the level in force.

    *level* is ``None`` when the call was refused before the level was
    worked out (an agent grant, an imported operation on a high-risk target).
    """

    verdict: PermissionVerdict
    reason: str | None
    rule: str
    level: LevelInForce | None


def model_role(operator: Operator) -> Role:
    """The caller's role in the words of the model; a platform admin is ``Platform Admin``."""
    if operator.platform_admin:
        return "Platform Admin"
    return _ROLE_OF.get(operator.tenant_role, "Reader")


async def _policy_documents(operator: Operator) -> PolicyDocuments:
    """The install's and the tenant's stored policy files; the default file for the install.

    Read once per tenant in a request that decides many operations
    (:func:`~meho_backplane.operations.card_reads.one_request`).
    """
    from meho_backplane.policy.service import builtin_install_document
    from meho_backplane.policy.store import _documents

    async def load() -> PolicyDocuments:
        async with get_sessionmaker()() as session:
            install, tenant = await _documents(session, operator.tenant_id)
        install_document = install.document if install is not None else builtin_install_document()
        return PolicyDocuments(install_document, tenant.document if tenant is not None else None)

    return cast("PolicyDocuments", await remembered(("policy_documents", operator.tenant_id), load))


async def _level(facts: CallFacts, machine: bool) -> LevelInForce:
    """The level in force of the call (:func:`~meho_backplane.operations.call_level.call_level`).

    A stored row asked with no target and no params gets one answer per
    tenant and kind of caller in a request that decides many operations
    (:func:`~meho_backplane.operations.card_reads.one_request`). A call with
    a target or params, a wrapper or step row built in memory, or a row
    carrying an in-memory credential or always-wait mark is worked out every
    time.
    """
    operator, descriptor = facts.operator, facts.descriptor

    async def load() -> LevelInForce:
        return await call_level(
            operator.tenant_id, descriptor, facts.target, facts.params, machine=machine
        )

    if (
        facts.target is not None
        or facts.params is not None
        or descriptor.id is None
        or not isinstance(descriptor, EndpointDescriptor)
        or getattr(descriptor, "credential_call", False)
        or getattr(descriptor, "policy_always_wait", False)
    ):
        return await load()
    key = (
        "call_level",
        operator.tenant_id,
        descriptor.id,
        machine,
        descriptor.code_safety_level,
        descriptor.safety_level,
        bool(descriptor.requires_approval),
        bool(descriptor.code_requires_approval),
    )
    return cast("LevelInForce", await remembered(key, load))


def _unconfirmed_on_high_risk(descriptor: EndpointDescriptor, target: Any) -> bool:
    """An imported operation with facts nobody confirmed, no preview, on a high-risk target."""
    if descriptor.source_kind != "ingested" or target is None or not is_high_risk(target):
        return False
    if has_blast_radius_preview(descriptor.op_id):
        return False
    return descriptor.effect is None


@dataclass(frozen=True)
class _Inputs:
    level: LevelInForce
    role: Role
    cells: PolicyCells
    limits: AgentLimits
    op_rule: Any
    #: The policy files of this decision, as the approve rule reads them.
    approve_policy: ApprovePolicy
    #: An agent, a service login or a hosted run whose role is below the operation's role.
    below_role: bool = False
    #: The wait reason's words for each run approval that lists the call but
    #: does not cover it; the cover lookup fills it, and the wait reason has the first.
    refused_run_approvals: list[str] = field(default_factory=list)
    #: The answer of the read scope of a service login, asked once per call: the
    #: cover lookup and the run read the same answer (:func:`_read_scope_refusal`).
    read_scope: dict[str, str | None] = field(default_factory=dict)


def _ask(inputs: _Inputs, column: str, cover: Cover | None = None) -> ModelAnswer:
    return decide(
        inputs.level.level,
        cast("Any", column),
        inputs.role,
        inputs.cells,
        inputs.limits,
        inputs.op_rule,
        cover,
        always_waits=inputs.level.always_waits,
    )


def _policy_not_readable_text(op_rule: Any) -> str:
    """The text of :data:`POLICY_NOT_READABLE_WAITS` that names the policy that cannot be read."""
    where = getattr(op_rule, "not_readable", "") or "the install or of this tenant"
    return (
        f"the stored policy of {where} cannot be read, so every call waits until a Platform "
        "Admin has stored the policy again"
    )


def _reason(rule: str, level: LevelInForce, text: str | None = None) -> str:
    text = text or RULE_TEXTS.get(rule, rule)
    return f"{text} (level in force: {level.level}; {', '.join(level.reasons)}; rule {rule})"


#: The part of a wait reason that :func:`_reason` writes.
_LEVEL_PART: Final[re.Pattern[str]] = re.compile(
    r"\(level in force: [a-z]+; (?P<reasons>[^;()]*); rule "
)


def recorded_level_reasons(wait_reason: str | None) -> tuple[str, ...]:
    """The ids of the rules that set the level, read back from a stored wait reason.

    The policy decision writes them into the wait reason (:func:`_reason`),
    and the audit row of the request keeps that text. Empty for a text with
    no such part.
    """
    found = _LEVEL_PART.search(wait_reason or "")
    if found is None:
        return ()
    return tuple(part.strip() for part in found.group("reasons").split(",") if part.strip())


def _card_level(level: LevelInForce | None) -> str | None:
    """The level in force for the approval card, or ``None`` when the gate gave no level.

    Every card holds the level in force in ``safety_level``, also when only
    the floor of an open row (``open_row_floor``) raised the call. The
    approve rule and the card's text read it. The row's own level stays in
    ``registered_level``.
    """
    if level is None:
        return None
    return level.level


def _stamp(rule: str, verdict: str, level: LevelInForce | None, text: str | None = None) -> None:
    source, _, rule_id = rule.partition(":")
    keep_rule(
        RuleStamp(
            source=source,
            rule_id=rule_id,
            text=text or RULE_TEXTS.get(rule, rule),
            decided=True,
            verdict=verdict,
            level=_card_level(level),
        )
    )


def _refuse(rule: str, reason: str, level: LevelInForce | None = None) -> CallDecision:
    _stamp(rule, "deny", level)
    return CallDecision(PermissionVerdict.DENY, reason, rule, level)


def _agents(operator: Operator, actor_sub: str | None) -> list[Operator]:
    """The agent logins of a call: the caller when it is an agent, and a hosted run's agent."""
    agents: list[Operator] = []
    if operator.principal_kind is PrincipalKind.AGENT:
        agents.append(operator)
    if actor_sub is not None:
        agents.append(acting_agent_login(operator, actor_sub))
    return agents


async def _agent_grant_verdict(
    operator: Operator, descriptor: EndpointDescriptor, target: Any
) -> tuple[PermissionVerdict, str]:
    """The answer of the agent grant rows for an agent login."""
    target_id = getattr(target, "id", target) if target is not None else None
    async with get_sessionmaker()() as session:
        return await resolve_verdict(
            session=session,
            operator=operator,
            op_id=descriptor.op_id,
            safety_level=descriptor.safety_level,
            target_id=target_id,
        )


async def _agent_grant_waits(facts: CallFacts, actor_sub: str | None) -> bool:
    """True when a matching agent grant row says "needs approval" for a ``safe`` call.

    Only the row's own answer counts. The role limit of the person behind
    the agent makes no ``safe`` call wait: what is ``safe``, every caller
    may run.
    """
    target = facts.target
    target_id = getattr(target, "id", target) if target is not None else None
    for agent in _agents(facts.operator, actor_sub):
        async with get_sessionmaker()() as session:
            matched = await matched_grant(
                session=session,
                operator=agent,
                op_id=facts.descriptor.op_id,
                target_id=target_id,
            )
        if matched is not None and matched[0] is PermissionVerdict.NEEDS_APPROVAL:
            return True
    return False


async def _first_refusal(facts: CallFacts, actor_sub: str | None) -> tuple[str, str] | None:
    operator, descriptor = facts.operator, facts.descriptor
    for agent in _agents(operator, actor_sub):
        verdict, reason = await _agent_grant_verdict(agent, descriptor, facts.target)
        if verdict is PermissionVerdict.DENY:
            label = (
                f"agent {agent.sub} acting for {operator.sub}: " if agent is not operator else ""
            )
            return "model:agent_grant_refused", f"{label}{reason}"
    if _unconfirmed_on_high_risk(descriptor, facts.target):
        return "model:unconfirmed_on_high_risk", RULE_TEXTS["model:unconfirmed_on_high_risk"]
    return None


def _person_role_floor(facts: CallFacts) -> str | None:
    """Why a person below the operation's role may not run it, or ``None``.

    The floor refuses people. An agent login or a service login below the
    role waits for a person who has it (:attr:`_Inputs.below_role`); the
    person who approves is checked at the approval.
    """
    operator = facts.operator
    if not is_human_principal(operator):
        return None
    denial = asker_floor_denial(facts.descriptor.op_id, operator)
    if denial is None:
        return None
    _log.info(
        "policy_gate_role_floor_denied",
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
        op_id=facts.descriptor.op_id,
        actual_role=operator.tenant_role.value,
    )
    return f"{denial} (rule model:role_floor)"


async def _input_needs_person(facts: CallFacts) -> bool:
    """True when the operation's check of this call's input says a person approves it.

    The same check that keeps a standing grant and a run approval from
    covering the call (:func:`~meho_backplane.operations.grant_cover_check.grant_cover_refusal`).
    """
    from meho_backplane.operations.grant_cover_check import grant_cover_refusal

    refusal = await grant_cover_refusal(
        facts.operator, facts.descriptor, facts.target, facts.connector_id or "", facts.params
    )
    return refusal is not None


async def _cover(facts: CallFacts, inputs: _Inputs) -> tuple[Cover, str] | None:
    """A live standing grant or run approval that covers a waiting service call.

    A run approval's cover asks the approve rule at the level in force and
    with the policy files of this decision (*inputs*).
    """
    from meho_backplane.operations._validate import _grant_or_run_approval
    from meho_backplane.operations.grant_cover_check import grant_cover_refusal

    if facts.connector_id is None:
        return None
    if is_open_row(facts.descriptor) and fixed_rule_for(facts.descriptor, facts.operator):
        # As before the policy model: no grant covers a fixed rule of an open row.
        return None
    if await grant_cover_refusal(
        facts.operator, facts.descriptor, facts.target, facts.connector_id, facts.params
    ):
        return None
    # A read the scope refuses is refused at the run (:func:`_run`): the cover is not used.
    scope_refuses = await _read_scope_refusal(facts, inputs, covered=True) is not None
    target_id_str = str(getattr(facts.target, "id", None)) if facts.target is not None else None
    cleared = await _grant_or_run_approval(
        operator=facts.operator,
        descriptor=facts.descriptor,
        target=facts.target,
        connector_id=facts.connector_id,
        target_id_str=target_id_str,
        preview_hash=facts.preview_hash,
        params=facts.params,
        decide_only=facts.decide_only or scope_refuses,
        level=inputs.level.level,
        policy=inputs.approve_policy,
        refused=inputs.refused_run_approvals,
    )
    return cleared


async def _cover_in_an_ordinary_realm(
    facts: CallFacts, inputs: _Inputs
) -> tuple[Cover, str] | None:
    """With no params: the grant or run approval that would cover the call in an ordinary realm.

    A call with no params does not name the realm it writes, so the input check
    of the operation keeps every cover from it (:func:`_cover`). This looks up
    the cover anyway, records nothing, and lets nothing run: the call still
    waits, by the realm rule. ``None`` when the call has params, when no input
    check stops the cover, or when nothing would cover it.
    """
    from meho_backplane.operations._validate import _grant_or_run_approval
    from meho_backplane.operations.grant_cover_check import grant_cover_refusal

    if facts.params is not None or facts.connector_id is None:
        return None
    if is_open_row(facts.descriptor) and fixed_rule_for(facts.descriptor, facts.operator):
        return None
    if not await grant_cover_refusal(
        facts.operator, facts.descriptor, facts.target, facts.connector_id, None
    ):
        return None
    target_id_str = str(getattr(facts.target, "id", None)) if facts.target is not None else None
    return await _grant_or_run_approval(
        operator=facts.operator,
        descriptor=facts.descriptor,
        target=facts.target,
        connector_id=facts.connector_id,
        target_id_str=target_id_str,
        preview_hash=facts.preview_hash,
        params=None,
        decide_only=True,
        level=inputs.level.level,
        policy=inputs.approve_policy,
    )


def _coverable(answer: ModelAnswer) -> bool:
    return answer.answer == "wait" and answer.rule not in (
        "model:destructive_waits",
        "model:always_waits",
        "model:operation_waits",
        POLICY_NOT_READABLE_WAITS,
        REALM_RULE,
    )


async def _caller_answer(
    facts: CallFacts, inputs: _Inputs, column: str
) -> tuple[ModelAnswer, str | None]:
    """The caller's own answer, with a cover for a waiting service login."""
    answer = _ask(inputs, column)
    if (
        column == "service_agent"
        and facts.operator.principal_kind is PrincipalKind.SERVICE
        and not inputs.below_role
        and _coverable(answer)
    ):
        found = await _cover(facts, inputs)
        if found is not None:
            covered = _ask(inputs, column, found[0])
            if covered.answer == "run":
                return covered, found[1]
        realm_cover = await _cover_in_an_ordinary_realm(facts, inputs)
        if realm_cover is not None and _ask(inputs, column, realm_cover[0]).answer == "run":
            # A cover lets the call run in an ordinary realm only: it waits, and says both cases.
            return ModelAnswer("wait", REALM_RULE), None
    return answer, None


async def _answer(
    facts: CallFacts, inputs: _Inputs, own_column: str, actor_sub: str | None
) -> tuple[ModelAnswer, str | None]:
    """The model's answer; a hosted agent run takes the stricter of two answers."""
    if actor_sub is None:
        return await _caller_answer(facts, inputs, own_column)
    answer = _ask(inputs, "service_agent")
    if answer.answer == "wait" and facts.operator.principal_kind is not PrincipalKind.AGENT:
        return answer, None
    own, cover_reason = await _caller_answer(facts, inputs, own_column)
    return stricter(answer, own), cover_reason


def _is_read(descriptor: EndpointDescriptor) -> bool:
    """True when the call of *descriptor* is a read, for the read scope under a cover.

    A call is a read when its HTTP method is ``GET`` or ``HEAD`` (a ``safe``
    call with no method), or when its row declares a read that changes
    nothing. For a step of a multi-step operation the stored row of the
    step's operation counts. The row as it was registered counts too: a
    raised level or the level a multi-step operation gives a step never
    turns a read into a change.
    """
    from meho_backplane.operations._validate import _is_mutating
    from meho_backplane.operations.declared_effects import row_says_read

    row = stored_row_of(descriptor) or descriptor
    return (
        not _is_mutating(as_registered(row)) or not _is_mutating(row) or row_says_read(descriptor)
    )


async def _read_scope_refusal(facts: CallFacts, inputs: _Inputs, *, covered: bool) -> str | None:
    """Why the read scope of a service login refuses this call, or ``None``.

    The scope is asked for every call of a service login that runs at once.
    Under a standing grant or a run approval (*covered*) it is asked for a
    read (:func:`_is_read`): a cover never widens the targets the login may
    read. A change under a cover keeps the rules of the cover. The scope is
    read once per call (:attr:`_Inputs.read_scope`), so the cover lookup and
    the run never see two different answers.
    """
    from meho_backplane.operations._validate import _service_read_scope_denial

    if facts.operator.principal_kind is not PrincipalKind.SERVICE:
        return None
    if covered and not _is_read(facts.descriptor):
        return None
    if "denial" not in inputs.read_scope:
        inputs.read_scope["denial"] = await _service_read_scope_denial(
            operator=facts.operator, target=facts.target
        )
    return inputs.read_scope["denial"]


async def _run(
    facts: CallFacts, answer: ModelAnswer, cover_reason: str | None, inputs: _Inputs
) -> CallDecision:
    level = inputs.level
    denial = await _read_scope_refusal(facts, inputs, covered=cover_reason is not None)
    if denial is not None:
        return _refuse("model:read_scope", denial, level)
    _stamp(answer.rule, "run", level)
    return CallDecision(PermissionVerdict.AUTO_EXECUTE, cover_reason, answer.rule, level)


async def _wait(
    facts: CallFacts, answer: ModelAnswer, inputs: _Inputs, *, realm: bool
) -> CallDecision:
    from meho_backplane.operations._validate import CREDENTIAL_WAIT_NOTE, _null_target_park_hint

    level = inputs.level
    # With no params only a call that the policy or a cover lets run waits by the realm rule.
    text = REALM_NOT_KNOWN if answer.rule == REALM_RULE and facts.params is None else None
    if answer.rule == POLICY_NOT_READABLE_WAITS:
        text = _policy_not_readable_text(inputs.op_rule)
        if realm:
            text = f"{text}; {PROTECTED_REALM_NOTE}"
    reason = _reason(answer.rule, level, text)
    if "credential_call" in level.reasons:
        reason = f"{reason}; {CREDENTIAL_WAIT_NOTE}"
    if inputs.below_role:
        reason = f"{reason}; {ROLE_WAIT_NOTE}"
    elif (
        facts.operator.principal_kind is PrincipalKind.SERVICE
        and facts.connector_id is not None
        and _coverable(answer)
    ):
        hint = await _null_target_park_hint(
            operator=facts.operator,
            descriptor=facts.descriptor,
            target=facts.target,
            connector_id=facts.connector_id,
        )
        if hint is not None:
            reason = f"{reason}; {hint}"
        if inputs.refused_run_approvals:
            reason = f"{reason}; {inputs.refused_run_approvals[0]}"
    _stamp(answer.rule, "wait", level, text)
    return CallDecision(PermissionVerdict.NEEDS_APPROVAL, reason, answer.rule, level)


def machine_call(operator: Operator, actor_sub: str | None) -> bool:
    """True when an agent, a service login or a hosted agent run makes the call.

    The level in force of a call reads it
    (:func:`~meho_backplane.operations.call_level.call_level`). *actor_sub*
    is the acting agent of a hosted run, or ``None``.
    """
    return (
        operator.principal_kind in (PrincipalKind.AGENT, PrincipalKind.SERVICE)
        or actor_sub is not None
    )


async def _inputs(facts: CallFacts, actor_sub: str | None) -> _Inputs:
    from meho_backplane.operations.approval_queue import ApprovePolicy

    operator, descriptor = facts.operator, facts.descriptor
    machine = machine_call(operator, actor_sub)
    level = facts.level if facts.level is not None else await _level(facts, machine)
    documents = (
        facts.documents if facts.documents is not None else await _policy_documents(operator)
    )
    role = model_role(operator)
    resolved_connector = facts.connector_id
    if not resolved_connector and descriptor.impl_id and descriptor.version:
        resolved_connector = connector_id_of(descriptor)
    cells, limits = cells_for_call(
        documents.install,
        documents.tenant,
        role=role,
        connector_id=resolved_connector,
    )
    below_role = machine and role_floor_denial(descriptor.op_id, operator.tenant_role) is not None
    return _Inputs(
        level=level,
        role=role,
        # No agent rule counts for an open row, and none below the operation's role.
        cells=PolicyCells.default() if is_open_row(descriptor) or below_role else cells,
        limits=limits,
        op_rule=operation_rule_for(descriptor.op_id, documents.install, documents.tenant),
        approve_policy=ApprovePolicy(documents.install, documents.tenant),
        below_role=below_role,
    )


async def decide_call(facts: CallFacts) -> CallDecision:
    """Run, wait or refuse for one call, with the level in force; see the module text."""
    operator = facts.operator
    actor_sub = resolve_actor_sub()
    # One row for the level, the open-row check, the agent rules and the cover.
    facts = replace(facts, descriptor=await with_stored_facts(operator.tenant_id, facts.descriptor))
    refusal = await _first_refusal(facts, actor_sub)
    if refusal is not None:
        return _refuse(*refusal)
    inputs = await _inputs(facts, actor_sub)
    own_column = column_of(caller_kind(operator, None)) or "personal_agent"
    floor = _person_role_floor(facts)
    if floor is not None and (actor_sub is None or _ask(inputs, "service_agent").answer == "run"):
        # A hosted agent run whose agent waits keeps waiting; the person who approves is checked.
        return _refuse("model:role_floor", floor, inputs.level)
    answer, cover_reason = await _answer(facts, inputs, own_column, actor_sub)
    _log.info(
        "policy_gate_decided",
        operator_sub=operator.sub,
        principal_kind=operator.principal_kind.value,
        tenant_id=str(operator.tenant_id),
        op_id=facts.descriptor.op_id,
        level_in_force=inputs.level.level,
        level_reasons=list(inputs.level.reasons),
        answer=answer.answer,
        rule=answer.rule,
    )
    if (
        answer.answer == "run"
        and inputs.level.level == "safe"
        and await _agent_grant_waits(facts, actor_sub)
    ):
        answer = ModelAnswer("wait", "model:agent_grant_waits")
    if answer.answer == "run" and inputs.below_role:
        # Below the operation's role no rule lets a machine login run, also not a safe read.
        answer = ModelAnswer("wait", "model:waits_for_person")
    realm = (answer.answer == "run" or facts.params is not None) and await _input_needs_person(
        facts
    )
    if realm and answer.rule != POLICY_NOT_READABLE_WAITS:
        answer = ModelAnswer("wait", REALM_RULE)
    if answer.answer == "run":
        return await _run(facts, answer, cover_reason, inputs)
    return await _wait(facts, answer, inputs, realm=realm)
