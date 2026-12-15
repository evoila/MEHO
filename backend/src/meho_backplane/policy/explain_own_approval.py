# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``own_approval`` part of ``meho policy explain``.

May the person who asked approve the request that their call makes? The
answer is the one of the approve step: :func:`request_of_call` builds
that request in memory, as the park would store it, and
:func:`own_approval_view` asks
:func:`~meho_backplane.operations.approval_rights.approve_right_any_status`
about it. That is the check the approve sign and the approve itself run,
in the same order: a machine login never approves, a change of rights only
an admin in the web console, the one approve rule
(:func:`~meho_backplane.policy.approve_rule.may_approve`) with the
stricter entries of the policy files explain decides with, and the role
floor. Nothing is stored.

The rule of the part, in the order of the approve step:

* First, who may decide at all
  (:func:`~meho_backplane.operations.approval_rights.decide_refusal`, the
  check the approve step and the approve sign run first). An agent login
  or a service login never approves: ``web`` and ``token`` are ``False``
  for every operation, and both reasons are the text of the approve sign,
  "Only a person can approve. AI tools and other machine logins never
  approve."
* For a person, where the approve step reads a fact that only the call has, ``web`` and
  ``token`` are ``None`` and both reasons are :data:`DEPENDS_ON_VALUES`.
  Such facts are the values of the call, and the facts of the approval
  card that MEHO reads from the values or from the target (for example
  the login-realm fact). These are the operations registered with
  :func:`~meho_backplane.operations.grant_approval.register_rights_change_check`,
  :func:`~meho_backplane.operations.grant_approval.register_grant_op` or
  :func:`~meho_backplane.operations.role_floors.register_requester_check`;
  :func:`~meho_backplane.operations.grant_approval.approve_reads_call_facts`
  decides it.
* For every other operation of a person, ``web`` and ``token`` are
  ``True`` or ``False``, as the approve step decides for that caller, and a refusal
  has the approve step's reason.

The part answers for the person and the request. The approve still checks
at the click what can change until then: the sign-in, the deadline and the
preview binding.

It asks twice: once as a click in the web console, once with a token (the
command line or REST). The request says it waits only because it came with
a token when the call's own check says so
(:func:`~meho_backplane.operations._validate.waits_only_for_token_call`),
the same check the park uses for ``waits_because``.

Only for a call that waits.
"""

from __future__ import annotations

from typing import Any

from meho_backplane.auth.operator import Operator, is_human_principal
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, EndpointDescriptor
from meho_backplane.operations._validate import TOKEN_CALL_WAIT, waits_only_for_token_call
from meho_backplane.operations.approval_queue import ApprovePolicy
from meho_backplane.operations.approval_rights import approve_right_any_status, decide_refusal
from meho_backplane.operations.grant_approval import (
    ASKED_IN_WEB_CONSOLE,
    approve_reads_call_facts,
    is_rights_change,
)
from meho_backplane.policy.explain_models import ExplainOwnApproval

__all__ = ["DEPENDS_ON_VALUES", "own_approval_view", "request_of_call"]

#: Both reasons when the approve step reads a fact that only the call has.
DEPENDS_ON_VALUES = "This depends on the values of the call. Explain asks without them."


def request_of_call(
    asker: Operator,
    descriptor: EndpointDescriptor,
    connector_id: str,
    level_in_force: str | None = None,
    *,
    people_behind: list[dict[str, Any]] | None = None,
) -> ApprovalRequest:
    """The request that *asker*'s call of *descriptor* would store, built in memory.

    The fields the approve checks read, set as the park sets them
    (:func:`~meho_backplane.operations.approval_queue.create_pending_request`).
    The card holds the two levels as the dispatcher stamps them
    (:func:`~meho_backplane.operations.dispatcher.stamp_card_levels`):
    *level_in_force*, the level the call decision worked out, in
    ``safety_level``, and the level of the operation's own row in
    ``registered_level``. So the approve rule is asked at the level in
    force, as at the real approve.
    The call has no parameters, as every explain question. *people_behind*
    are the people behind an agent, service or runner login that asks
    (:func:`~meho_backplane.operations.people_behind.find_people_behind`).
    Call it with the call's actor bound, as the call has it.
    """
    from meho_backplane.operations.dispatcher import stamp_card_levels

    effect: dict[str, object] = {}
    stamp_card_levels(effect, descriptor.safety_level, level_in_force)
    if waits_only_for_token_call(asker, descriptor):
        effect["waits_because"] = TOKEN_CALL_WAIT
    request = ApprovalRequest(
        tenant_id=asker.tenant_id,
        principal_sub=asker.sub,
        principal_kind=asker.principal_kind.value,
        op_id=descriptor.op_id,
        connector_id=connector_id,
        params={},
        proposed_effect=effect,
        status=ApprovalRequestStatus.PENDING.value,
        rights_change=False,
        people_behind=people_behind,
    )
    if is_rights_change(request):
        request.rights_change = True
        web = asker.web_session and is_human_principal(asker)
        request.proposed_effect = {**effect, ASKED_IN_WEB_CONSOLE: web}
    return request


def own_approval_view(
    *, asker: Operator, request: ApprovalRequest, policy: ApprovePolicy
) -> ExplainOwnApproval | None:
    """Whether *asker* may approve the request of their own call.

    Call it only for a call that waits. *request* is the request the call
    would store (:func:`request_of_call`), with the level in force on its
    card; the approve rule is asked at it. *policy* is the pair of policy
    files explain decides with (the stored ones, or a file's).
    """
    refusal = decide_refusal(asker)
    if refusal is not None:
        reason = (refusal.message, refusal.message)
        return ExplainOwnApproval.of(web=False, web_reason=reason, token=False, token_reason=reason)
    if approve_reads_call_facts(request.op_id):
        reason = (DEPENDS_ON_VALUES, DEPENDS_ON_VALUES)
        return ExplainOwnApproval.of(web=None, web_reason=reason, token=None, token_reason=reason)
    answers: dict[str, tuple[bool, tuple[str, str]]] = {}
    for way, web in (("web", True), ("token", False)):
        login = asker.model_copy(update={"web_session": web})
        right = approve_right_any_status(login, request, policy=policy)
        answers[way] = (right.may_approve, (right.message, right.message))
    return ExplainOwnApproval.of(
        web=answers["web"][0],
        web_reason=answers["web"][1],
        token=answers["token"][0],
        token_reason=answers["token"][1],
    )
