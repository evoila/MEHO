# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``meho policy explain``: why a call runs, waits or is denied, and who may approve it.

Nothing runs and nothing is written. The answer comes from the same code
the call uses:

* **The answer**: the preview's policy fields
  (:func:`~meho_backplane.operations._request_preview.governance_and_gate`),
  which call :func:`~meho_backplane.operations._validate.policy_gate` with
  ``decide_only=True``. No audit row, no approval request, no grant use.
  The policy gate alone gives the answer.
* **The classification**: the risk level and the approval flag of the
  operation. No call reads the classification entries of a policy file,
  so the answer lists none.
* **Who may approve**: the roles of the one list of who may decide
  (:func:`~meho_backplane.operations.approval_deciders.deciders_of`), for
  the request the call would store, at the level in force of the call. The
  web console shows the same list for the same request.
* **May the person who asked approve their own request**:
  :mod:`meho_backplane.policy.explain_own_approval`.

Who asks:

* the caller (``me``), or
* a person, an agent or a service login with the given login groups and no
  grants (``groups`` and ``principal``). Such a login has no standing
  grant, no agent grant and no read scope, so the answer is the one of the
  shipped rules and the policy.

A policy file that is not imported (``file``) takes the place of the
stored policy of its scope: the policy gate decides with it (its agent
rules, its limits and its approvals part), and its stricter approve
entries set who may approve. Nothing of the file is stored. A stored approval
request (``request_id``) answers with the rule stored on it.

The checks after the policy gate that can still refuse the call are asked
too, the same ones the call asks (:mod:`meho_backplane.policy.explain_checks`).

Explain asks about a call with no parameters. For an operation whose
answer depends on its parameters, the answer is the one of a call
without parameters. Each check after the gate that explain does not ask
and that can still refuse the call is named in ``not_checked``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final
from uuid import UUID

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.delegation import ACTOR_SUB_KEY
from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    EndpointDescriptor,
    PermissionVerdict,
)
from meho_backplane.operations.approval_deciders import Deciders, deciders_of, who_may_decide
from meho_backplane.operations.approval_queue import ApprovePolicy, load_approve_policy
from meho_backplane.operations.decide_call import PolicyDocuments
from meho_backplane.operations.grant_approval import deciders_read_call_facts
from meho_backplane.policy.classification import (
    Scope,
)
from meho_backplane.policy.explain_asker import asker_view
from meho_backplane.policy.explain_checks import not_checked, refusal_after_gate
from meho_backplane.policy.explain_models import (
    Answer,
    ExplainApprovers,
    ExplainClassification,
    ExplainStoredRequest,
    ExplainToday,
    PolicyExplainResponse,
)
from meho_backplane.policy.explain_own_approval import (
    DEPENDS_ON_VALUES,
    own_approval_view,
    request_of_call,
)
from meho_backplane.policy.service import builtin_install_document
from meho_backplane.policy.stamp import forget_rule, keep_preview_rule, preview_rule_level
from meho_backplane.policy.store import (
    _documents,
)

__all__ = [
    "CallQuestion",
    "explain_call",
    "explain_request",
    "without_policy",
]


_FROM_TODAY: Final[dict[PermissionVerdict, Answer]] = {
    PermissionVerdict.AUTO_EXECUTE: "run",
    PermissionVerdict.NEEDS_APPROVAL: "wait",
    PermissionVerdict.DENY: "deny",
}


@dataclass(frozen=True)
class CallQuestion:
    """One question about a call: who asks, which operation, and on which target.

    *file_document* is a checked policy file (``document_of``) that takes
    the place of the stored policy of *file_scope*.
    """

    asker: Operator
    me: bool
    connector_id: str
    op_id: str
    groups: Sequence[str] = ()
    target: str | None = None
    file_document: Mapping[str, Any] | None = field(default=None)
    file_scope: Scope = "tenant"


# ---------------------------------------------------------------------------
# The policy files explain decides with
# ---------------------------------------------------------------------------


async def _file_documents(
    *, tenant_id: UUID, file_document: Mapping[str, Any] | None, file_scope: Scope
) -> PolicyDocuments | None:
    """The pair of policy files the gate decides with when a file was given.

    The file takes the place of the stored policy of its scope. ``None``
    without a file: the gate then reads the stored files.
    """
    if file_document is None:
        return None
    async with get_sessionmaker()() as session:
        install, tenant = await _documents(session, tenant_id)
    install_document = install.document if install is not None else None
    tenant_document = tenant.document if tenant is not None else None
    if file_scope == "install":
        install_document = dict(file_document)
    else:
        tenant_document = dict(file_document)
    return PolicyDocuments(
        builtin_install_document() if install_document is None else install_document,
        tenant_document,
    )


def _classification_view(descriptor: EndpointDescriptor) -> ExplainClassification:
    return ExplainClassification(
        risk_level=descriptor.safety_level,
        requires_approval=bool(descriptor.requires_approval),
        category=descriptor.policy_category,
        labels=dict(descriptor.policy_labels or {}),
        entries=[],
    )


# ---------------------------------------------------------------------------
# Explain one call
# ---------------------------------------------------------------------------


def _error(envelope: Mapping[str, Any], *, connector_id: str, op_id: str) -> PolicyExplainResponse:
    return PolicyExplainResponse(
        status="error",
        connector_id=str(envelope.get("connector_id") or connector_id),
        op_id=op_id,
        error=str(envelope.get("error") or "The operation could not be resolved."),
        extras=dict(envelope.get("extras") or {}),
    )


async def _resolve(
    question: CallQuestion,
) -> tuple[EndpointDescriptor, str, Any] | PolicyExplainResponse:
    """The descriptor, connector id and target of the call, as the preview finds them."""
    from meho_backplane.operations._request_preview import _resolve_descriptor
    from meho_backplane.operations.meta_tools import _resolve_target_or_error

    target, target_error = await _resolve_target_or_error(
        question.asker, question.op_id, question.target, bind_audit_target=False
    )
    if target_error is not None:
        return _error(target_error, connector_id=question.connector_id, op_id=question.op_id)
    resolved = await _resolve_descriptor(
        operator=question.asker,
        connector_id=question.connector_id,
        op_id=question.op_id,
        target=target,
    )
    if isinstance(resolved, dict):
        return _error(resolved, connector_id=question.connector_id, op_id=question.op_id)
    descriptor, connector_id = resolved
    return descriptor, connector_id, target


async def _gate_answer(
    question: CallQuestion,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
    documents: PolicyDocuments | None,
) -> tuple[dict[str, Any], PermissionVerdict, str | None]:
    """The policy fields of the call, the gate's own answer and the level in force.

    They come from ``policy_gate`` with ``decide_only=True``, with
    *documents* in place of the stored policy files when a file was given.
    The level in force is the one the call decision worked out, as the
    dispatcher stamps it on the approval card; ``None`` when the decision
    kept none. A question with groups unbinds the hosted agent of the
    caller's run, so its grants are never read: the made-up login asks alone.
    """
    from meho_backplane.operations._request_preview import governance_and_gate

    actor = {} if question.me else {ACTOR_SUB_KEY: None}
    try:
        with structlog.contextvars.bound_contextvars(**actor):
            fields, gate = await governance_and_gate(
                operator=question.asker,
                descriptor=descriptor,
                target=target,
                connector_id=connector_id,
                params={},
                documents=documents,
            )
            return fields, gate, preview_rule_level()
    finally:
        forget_rule()  # the gate kept a rule; explain writes no row
        keep_preview_rule(None)  # and its request row names no rule


async def _request_of_call(
    question: CallQuestion,
    descriptor: EndpointDescriptor,
    connector_id: str,
    level_in_force: str | None,
) -> ApprovalRequest:
    """The request the call would store, built in memory, with the people behind the asker.

    The people behind an agent, service or runner login are read as the
    park reads them. A question with groups unbinds the hosted agent of
    the caller's run, as for the rest of the answer.
    """
    from meho_backplane.operations.people_behind import find_people_behind

    asker = question.asker
    async with get_sessionmaker()() as session:
        people_behind = await find_people_behind(
            session,
            tenant_id=asker.tenant_id,
            sub=asker.sub,
            client_id=asker.client_id,
            kind=asker.principal_kind.value,
            runner_id=asker.runner_id,
        )
    actor = {} if question.me else {ACTOR_SUB_KEY: None}
    with structlog.contextvars.bound_contextvars(**actor):
        return request_of_call(
            asker, descriptor, connector_id, level_in_force, people_behind=people_behind
        )


def _approvers_of_call(request: ApprovalRequest, policy: ApprovePolicy) -> ExplainApprovers:
    """Who may approve the request of a call that explain asks about.

    Explain asks without the values of the call. Where the approve reads
    facts that only the call has, the list depends on them, and the answer
    says so instead of naming roles.
    """
    if deciders_read_call_facts(request.op_id):
        return ExplainApprovers(roles=[], reason=DEPENDS_ON_VALUES)
    return _approvers_view(deciders_of(request, policy))


async def explain_call(question: CallQuestion) -> PolicyExplainResponse:
    """Explain one call. Runs nothing and writes nothing."""
    resolved = await _resolve(question)
    if isinstance(resolved, PolicyExplainResponse):
        return resolved
    descriptor, connector_id, target = resolved
    documents = await _file_documents(
        tenant_id=question.asker.tenant_id,
        file_document=question.file_document,
        file_scope=question.file_scope,
    )
    governance, gate, level_in_force = await _gate_answer(
        question, descriptor, connector_id, target, documents
    )
    today_verdict = PermissionVerdict(governance["policy_verdict"])
    reason = governance.get("policy_reason")
    # Asked for the gate's own answer, before the step check, as the call does.
    refusal = await refusal_after_gate(
        operator=question.asker, descriptor=descriptor, target=target, answer=_FROM_TODAY[gate]
    )
    if refusal is not None:
        today_verdict, reason = PermissionVerdict.DENY, refusal
    answer = _FROM_TODAY[today_verdict]
    approvers = own_approval = None
    if answer == "wait":
        policy = (
            ApprovePolicy(*documents)
            if documents is not None
            else await load_approve_policy(question.asker.tenant_id)
        )
        request = await _request_of_call(question, descriptor, connector_id, level_in_force)
        approvers = _approvers_of_call(request, policy)
        own_approval = own_approval_view(asker=question.asker, request=request, policy=policy)
    return PolicyExplainResponse(
        status="ok",
        connector_id=connector_id,
        op_id=descriptor.op_id,
        target=question.target,
        file=question.file_document is not None,
        asker=asker_view(question.asker, me=question.me, groups=question.groups),
        answer=answer,
        decided_by="today",
        approvers=approvers,
        own_approval=own_approval,
        today=ExplainToday(
            verdict=answer,
            policy_verdict=today_verdict.value,
            reason=reason,
        ),
        classification=_classification_view(descriptor),
        not_checked=not_checked(descriptor=descriptor, answer=answer),
    )


def _approvers_view(found: Deciders) -> ExplainApprovers:
    return ExplainApprovers(roles=list(found.roles), rule=found.rule, reason=found.refusal)


def without_policy(response: PolicyExplainResponse) -> PolicyExplainResponse:
    """The answer for a caller who is not a tenant admin or a platform admin.

    It keeps the answer, the reason, the risk level and who may approve,
    with the rule of the approve rule that says so. The entries of the
    policy and their places in it are left out: the matching classification
    entries with their category and labels. The reasons of ``own_approval``
    keep their sentence, without the places of policy entries.
    """
    update: dict[str, Any] = {}
    if response.classification is not None:
        update["classification"] = ExplainClassification(
            risk_level=response.classification.risk_level,
            requires_approval=response.classification.requires_approval,
        )
    if response.own_approval is not None:
        update["own_approval"] = response.own_approval.without_place()
    return response.model_copy(update=update)


# ---------------------------------------------------------------------------
# Explain a stored approval request
# ---------------------------------------------------------------------------


async def _deciders_of_request(session: AsyncSession, request: ApprovalRequest) -> Deciders:
    """Who may decide the stored *request*, as the request window of the web console says it.

    For a request that waits, the deadline check and the check that the
    change can still run are asked first, as at the click. A request that
    is decided is not asked them: nothing runs for it any more.
    """
    policy = await load_approve_policy(request.tenant_id, session)
    if request.status == ApprovalRequestStatus.PENDING.value:
        return await who_may_decide(request, policy)
    return deciders_of(request, policy)


async def explain_request(*, tenant_id: UUID, request_id: UUID) -> PolicyExplainResponse:
    """The rule stored on the approval request *request_id* of *tenant_id*, and who may approve it.

    The approvers are the answer of
    :func:`~meho_backplane.operations.approval_deciders.who_may_decide`, the
    list the request window of the web console shows.

    Raises :class:`~meho_backplane.operations.approval_queue.ApprovalNotFoundError`
    when the tenant has no such request.
    """
    from meho_backplane.operations.approval_queue import get_request

    async with get_sessionmaker()() as session:
        request = await get_request(session, tenant_id=tenant_id, request_id=request_id)
        # A stored card that cannot be read has no level; the list then names no role.
        effect = request.proposed_effect
        level = effect.get("safety_level") if isinstance(effect, dict) else None
        level = level if isinstance(level, str) else None
        stored = ExplainStoredRequest(
            request_id=request.id,
            op_id=request.op_id,
            connector_id=request.connector_id,
            status=request.status,
            risk_level=level,
            policy_rule=dict(request.policy_rule) if request.policy_rule else None,
            policy_version=request.policy_version,
            approvers=_approvers_view(await _deciders_of_request(session, request)),
        )
    return PolicyExplainResponse(
        status="ok",
        connector_id=stored.connector_id,
        op_id=stored.op_id,
        request=stored,
    )
