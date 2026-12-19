# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Render helpers for the approvals UI surface.

Initiative #1775 (G10.7 Operator-console hardening), Task #1778. Extended
by Task #1827 (G10.8) when the surface grew from a pending-only modal to a
full-page console with status-filterable decision history. Pulled out of
:mod:`~meho_backplane.ui.routes.approvals.routes` so the projection +
cookie helpers are unit-testable on their own and the route module stays
under the chassis ~600-line cap.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Final

from fastapi.responses import HTMLResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from meho_backplane.auth.caller_record import CALLER_KIND_KEY, caller_record_on
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations._preview import stored_requester_record
from meho_backplane.operations.approval_chain_blocks import (
    ChainBlock,
    chain_block_headline,
    chain_block_message,
    pending_chain_blocks,
)
from meho_backplane.operations.approval_deciders import Deciders
from meho_backplane.operations.approval_outcome import (
    AWAITING_APPROVAL,
    ResumeOutcome,
    resume_outcome,
    resume_outcome_from_envelope,
    with_approval_guidance,
)
from meho_backplane.operations.approval_outcome_check import (
    outcome_check,
    outcome_unknown,
    run_started_at,
)
from meho_backplane.operations.approval_queue import (
    EXPIRED_REASON_MESSAGES,
    ApprovalNotFoundError,
    ChainPosition,
    Delegation,
    approval_expired_reason,
    approval_result_state,
    get_request,
    pending_chain_positions,
    result_state_of_envelope,
)
from meho_backplane.operations.approved_reveal import runs_when_called_again
from meho_backplane.operations.grant_approval import is_rights_change, platform_admin_reason
from meho_backplane.operations.people_behind import entries_of, people_behind_line
from meho_backplane.operations.platform_admin_card import card_for_reader
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME
from meho_backplane.ui.references import (
    OperationRef,
    resolve_operations,
    subject_ref,
    work_ref_of,
)
from meho_backplane.ui.routes.approvals.raised_level import raised_line, read_recorded_reasons

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator

__all__ = [
    "RESULT_STATE_PILL",
    "STATUS_PILL_CLASS",
    "WAITS_FOR_STEP_APPROVAL",
    "caller_line",
    "chain_of_row",
    "console_result_state",
    "parked_request_chain",
    "project_outcome",
    "project_request_to_view",
    "project_run_envelope",
    "set_csrf_cookie",
]

#: DaisyUI badge modifier per request status, for the history view's pill.
#: Pending is the actionable state (warning); approved/rejected are the two
#: terminal decisions (success / error); expired is a quiet timeout
#: (neutral); withdrawn means the sender took it back (#4987), also quiet
#: (neutral). An unknown status falls back to a plain ghost badge rather
#: than raising, so a future status value degrades to a visible pill
#: instead of a ``StrictUndefined`` template error.
STATUS_PILL_CLASS: Final[dict[str, str]] = {
    "pending": "badge-warning",
    "approved": "badge-success",
    "rejected": "badge-error",
    "expired": "badge-neutral",
    "withdrawn": "badge-neutral",
}


#: Label + DaisyUI badge modifier per run state of an approved request
#: (#3543). Shown next to the ``approved`` pill so "approved, and the run
#: failed" reads differently from "approved, and the change landed".
RESULT_STATE_PILL: Final[dict[str, tuple[str, str]]] = {
    "not_started": ("not run yet", "badge-ghost"),
    "started": ("running", "badge-info"),
    "executed": ("ran OK", "badge-success"),
    "failed": ("run failed", "badge-error"),
    "uncertain": ("outcome unknown", "badge-warning"),
    # The console's own background run of the approval is still going (#5110).
    "running": ("running", "badge-info"),
    # The background run ended, but no result was stored (#5110).
    "ended_no_result": ("no result: check it", "badge-warning"),
    # Another caller runs it, and it started too long ago with no result (#5110).
    "started_no_result": ("no result", "badge-warning"),
    # A step of the run made a request of its own.
    "waits_for_step_approval": ("a step asked for approval", "badge-info"),
}

#: The console's run state of an approved request whose run ended
#: ``awaiting_approval``: a step made a request of its own. The stored
#: state is ``failed``, but nothing failed, so the console says so.
WAITS_FOR_STEP_APPROVAL: Final[str] = "waits_for_step_approval"


def console_result_state(result_state: str | None, outcome: dict[str, Any] | None) -> str | None:
    """*result_state*, or :data:`WAITS_FOR_STEP_APPROVAL` when the run waits for a step.

    *outcome* is the projected run summary (:func:`project_outcome`).
    """
    if result_state == "failed" and outcome and outcome["result_status"] == AWAITING_APPROVAL:
        return WAITS_FOR_STEP_APPROVAL
    return result_state


#: What the console says for a run MEHO refused before it ran, by the error
#: code of the stored result. Such a result reads as a failed run, but nothing
#: ran and the vendor got no call. Each sentence says what happened, that the
#: operation did not run, and that the requester must ask again.
RESUME_REFUSAL_MESSAGES: dict[str, str] = {
    "release_changed_while_waiting": (
        "MEHO was updated after this request was made, so the approval does not "
        "cover the running release. The operation did not run. The requester "
        "must ask again."
    ),
    "target_changed_since_approval": (
        "The connection settings of the target changed after this request was "
        "made, so the approval does not cover the run. The operation did not "
        "run. The requester must ask again."
    ),
    "target_gone_since_approval": (
        "The target of this request no longer exists: it was deleted or revoked "
        "after the request was made. The operation did not run. The requester "
        "must ask again."
    ),
    "approval_resume_params_unavailable": (
        "The request was approved, but MEHO does not have the settings it needs "
        "to run it. The operation did not run. The requester can run it again "
        "and send the settings with it, or ask again."
    ),
    "preview_changed_since_approval": (
        "The preview of this request is not the one that was approved, so the "
        "approval does not cover the run. The operation did not run. The "
        "requester must ask again."
    ),
}


def project_outcome(outcome: ResumeOutcome | None) -> dict[str, Any] | None:
    """Project a run summary (#3543) into a template dict, with an audit link.

    ``refused_message`` is set for a run MEHO refused before it ran
    (:data:`RESUME_REFUSAL_MESSAGES`), and ``None`` for a run that happened.
    """
    if outcome is None:
        return None
    audit_id = str(outcome.audit_id) if outcome.audit_id else None
    waiting_id = str(outcome.waiting_request_id) if outcome.waiting_request_id else None
    return {
        "resumed_at": outcome.resumed_at,
        "result_status": outcome.result_status,
        "error_code": outcome.error_code,
        "audit_id": audit_id,
        "audit_href": f"/ui/audit?audit_id={audit_id}" if audit_id else None,
        "guidance": outcome.guidance,
        "execution_outcome": outcome.execution_outcome,
        "exit_code": outcome.exit_code,
        "refused_message": RESUME_REFUSAL_MESSAGES.get(outcome.error_code or ""),
        "waiting_request_id": waiting_id,
        "waiting_request_href": f"/ui/approvals/{waiting_id}" if waiting_id else None,
    }


def project_run_envelope(
    envelope: dict[str, Any], *, parked_op_id: str, parked_op_class: str | None = None
) -> dict[str, Any]:
    """Project the result of an approved run into ``result_state`` + ``outcome`` (#3543).

    *envelope* is the run's result in its JSON form: the stored result of
    the background run the console started (#5110).
    """
    outcome = project_outcome(
        resume_outcome_from_envelope(
            with_approval_guidance(
                envelope, parked_op_id=parked_op_id, parked_op_class=parked_op_class
            )
        )
    )
    return {
        "result_state": console_result_state(result_state_of_envelope(envelope).value, outcome),
        "outcome": outcome,
    }


def project_request_to_view(
    row: ApprovalRequest,
    delegation: Delegation | None = None,
    chain: ChainPosition | None = None,
    target_name: str | None = None,
    operation: OperationRef | None = None,
    *,
    chain_blocks: Sequence[ChainBlock] = (),
    reader: Operator | None = None,
    deciders: Deciders | None = None,
) -> dict[str, Any]:
    """Project an :class:`ApprovalRequest` ORM row into a template dict.

    The templates render only the operator-relevant subset: the pending
    detail fields (op_id, connector_id, ``proposed_effect``, requester
    ``principal_sub``, created_at) plus the decided-row shape the history
    view + decided-modal banner need (``status``, ``reviewed_by``,
    ``decided_at``, ``expires_at``, ``work_ref``, ``principal_act``) and the
    id (for the form action URLs). Datetimes are pre-formatted to ISO
    strings here so the templates never touch the ORM row (which carries
    lazy-load + secret-bearing fields).

    Everything the row carries that something can put a name to is in
    :func:`_project_references`; ``people_behind`` in
    :func:`_project_people_behind`.

    The internal ``params`` / ``params_hash`` columns are **never**
    projected: they are the swap-defence + re-dispatch input the approvals
    contract keeps off every read view and broadcast frame
    (``docs/codebase/approvals.md``). The status pill class is resolved by
    the template from :data:`STATUS_PILL_CLASS`, not baked in here, so the
    projection stays presentation-free.

    ``delegation`` (#3692) is the delegated-decision block -- who instructed
    the approver, their words, and the refs -- or ``None``. It is read off
    the decision audit row (no column), so only the callers that loaded it
    pass it; the key is always present so the templates stay
    ``StrictUndefined``-safe.

    ``reveal_secret`` is ``True`` when the requester asked for the hidden
    values of the answer. Approving runs nothing: the operation runs once,
    when the requester gets the values.

    ``calls_again`` is ``True`` when the answer of the operation has a field
    only the caller gets (:func:`runs_when_called_again`). Approving runs
    nothing here too: the person who asked sends the call again.

    ``withdrawn_at`` / ``withdraw_reason``: when and why the sender
    withdrew the request. ``result_state`` and ``outcome``: whether
    an approved request ran and how it ended (``None`` before that).

    ``chain`` and ``chain_blocked`` say where the request sits in its
    change ticket and what already went wrong in it: see
    :func:`_project_chain_keys`. Only the callers that read them pass them.

    ``expired_reason`` / ``expired_message`` (#5030) say why an ``expired``
    request expired (its deadline passed, or MEHO was updated while it
    waited) and tell the requester to ask again; ``release_id`` is the
    release the request was made under. The reason keys are ``None`` for a
    request that is not expired.

    ``policy_rule`` and ``policy_version`` (#6044): see
    :func:`_project_policy_rule`. The approver keys: :func:`_project_rights`.

    ``who_can_approve`` and ``rights_change_line`` say who may decide the
    request, from *deciders*: see :func:`_project_rights`. Only the request
    window passes *deciders*.

    ``target_id``, ``target_name`` and ``run_started_at`` (#5026): see
    :func:`_project_target_and_run_start`. ``outcome_unknown`` and
    ``outcome_check`` (#5026): see :func:`_project_outcome_check`.

    ``proposed_effect``: the card as *reader* reads it (:func:`card_for_reader`,
    without the platform admin parts when *reader* is ``None``).

    ``caller_line`` names the kind of caller who asked (:func:`caller_line`).
    """
    return {
        "id": str(row.id),
        "op_id": row.op_id,
        **_project_references(row, operation),
        "connector_id": row.connector_id,
        "principal_sub": row.principal_sub,
        "principal_act": row.principal_act,
        **_project_people_behind(row),
        "proposed_effect": card_for_reader(
            row.op_id, row.proposed_effect, reader=reader, whole=True
        ),
        "reveal_secret": bool(row.reveal_secret),
        "calls_again": runs_when_called_again(row),
        "status": row.status,
        "reviewed_by": row.reviewed_by,
        **_project_times(row),
        "withdraw_reason": row.withdraw_reason,
        "delegation": delegation.to_payload() if delegation is not None else None,
        **_project_run(row),
        **_project_chain_keys(chain, chain_blocks),
        **_project_expiry(row),
        **_project_rights(row, deciders),
        **_project_policy_rule(row),
        **_project_target_and_run_start(row, target_name),
        **_project_outcome_check(row),
        "caller_line": caller_line(row, reader),
    }


def caller_line(row: ApprovalRequest, reader: Operator | None) -> str | None:
    """The line that names the kind of caller who asked, or ``None``.

    Read from ``proposed_effect["caller_kind"]``, stored when the call
    started to wait. ``None`` for a request with no kind. "Your personal agent asked" only for
    the person behind it (*reader*); another reader sees that person named.
    """
    if not caller_record_on():
        return None
    kind = (row.proposed_effect or {}).get(CALLER_KIND_KEY)
    if kind == "personal_agent" and reader is not None and reader.sub == row.principal_sub:
        return "Your personal agent asked."
    who = row.principal_name or row.principal_sub
    lines = {
        "personal_agent": f"The personal agent of {who} asked.",
        "service_agent": f"The service agent {_service_agent_name(row)} asked.",
        "person": f"{who} asked in the web console.",
        "runner": f"The runner {row.principal_sub} asked.",
        "system": "MEHO itself asked.",
    }
    return lines.get(kind) if isinstance(kind, str) else None


def asked_by_name(row: ApprovalRequest) -> str:
    """Who asked, as one short name for the touch card.

    The person's name; ``agent:<name>`` for an agent; the login id only
    when MEHO has no name for it.
    """
    name = row.principal_name
    if row.principal_kind == "agent":
        if not name:
            return _service_agent_name(row)
        return name if name.startswith("agent:") else f"agent:{name}"
    return name or row.principal_sub


def _service_agent_name(row: ApprovalRequest) -> str:
    """The agent of a ``service_agent`` request: ``agent:<name>`` when known.

    The acting agent of a delegated call, else the client id of the stored
    requester record (a direct agent token's ``sub`` is an account id),
    else the stored name of the login, else the login.
    """
    if row.principal_act:
        return row.principal_act
    record = stored_requester_record(row.proposed_effect)
    client_id = record.get("client_id") if isinstance(record, dict) else None
    if isinstance(client_id, str) and client_id:
        return client_id
    return row.principal_name or row.principal_sub


def _project_expiry(row: ApprovalRequest) -> dict[str, Any]:
    """Why an ``expired`` request expired, and the release it was made under."""
    expired_reason = approval_expired_reason(row)
    return {
        "expired_reason": expired_reason.value if expired_reason else None,
        "expired_message": EXPIRED_REASON_MESSAGES[expired_reason] if expired_reason else None,
        "release_id": row.release_id,
    }


def _project_rights(row: ApprovalRequest, deciders: Deciders | None) -> dict[str, Any]:
    """Who may approve: the texts of the request window.

    *deciders* is the one list of who may decide the request
    (:func:`~meho_backplane.operations.approval_deciders.who_may_decide`),
    the list ``meho policy explain`` shows. ``None`` where the surface does
    not show it; every text below is then ``None``.

    * ``who_can_approve``: the roles that may approve a waiting request,
      for example "An Operator, an Admin or a Platform Admin.". When no
      role may, "Nobody." and the refusal the approve gives every person.
      ``None`` for a request that does not wait any more.
    * ``rights_change_line``: for a change of rights, the lowest role that
      may decide it. ``None`` when no role may: the window then names no
      approver.
    * ``platform_admin_reason``: ``None`` unless the request is a change in
      MEHO's own login realm that can give platform admin rights
      (:func:`~meho_backplane.operations.grant_approval.platform_admin_reason`),
      and ``None`` when no role may decide the request.
    * ``level_raised``: the line that says why the level of the call is
      above the level of its operation, or ``None``. It is the reason the
      policy decision recorded for the request, which :func:`operations_for`
      read
      (:func:`~meho_backplane.ui.routes.approvals.raised_level.raised_line`).
    """
    rights_change = is_rights_change(row)
    nobody = deciders is not None and deciders.lowest is None
    who_can_approve = rights_change_line = None
    if deciders is not None and row.status == "pending":
        who_can_approve = (
            f"Nobody. {deciders.refusal}"
            if deciders.lowest is None
            else f"{_capital(deciders.in_words)}."
        )
    if rights_change and deciders is not None and deciders.lowest_in_words is not None:
        rights_change_line = f"{_capital(deciders.lowest_in_words)} approves it in the web console"
    return {
        "rights_change": rights_change,
        "rights_change_line": rights_change_line,
        "platform_admin_reason": None if nobody else platform_admin_reason(row),
        "level_raised": raised_line(row),
        "who_can_approve": who_can_approve,
    }


def _capital(text: str) -> str:
    return text[:1].upper() + text[1:]


def _project_policy_rule(row: ApprovalRequest) -> dict[str, Any]:
    """The policy rule keys of the template dict (#6044).

    ``policy_rule`` is the rule that matched the call when it was made
    (``{"source", "rule_id", "text", "decided"}``) and ``policy_version``
    the policy file version. Both are ``None`` on a request stored
    with no rule.
    """
    return {"policy_rule": row.policy_rule, "policy_version": row.policy_version}


def _project_target_and_run_start(row: ApprovalRequest, target_name: str | None) -> dict[str, Any]:
    """The target and latest-run keys of the template dict (#5026).

    ``run_started_at`` is when the latest run started: the latest re-run,
    else the first run. ``None`` before the first run. The modal shows it
    as the start of the run, so a re-run shows its own start.
    ``outcome.resumed_at`` stays the start of the first run.

    ``target_id`` is the id of the target the request names, or ``None``.
    ``target_name`` is its name in this tenant, when the caller resolved it
    (the "outcome unknown" list does, with
    :func:`~meho_backplane.operations.approval_context.resolve_target_names`);
    else ``None``, and the row falls back to the id.
    """
    started = run_started_at(row)
    return {
        "target_id": str(row.target_id) if row.target_id else None,
        "target_name": target_name,
        "run_started_at": started.isoformat() if started is not None else None,
    }


def _project_outcome_check(row: ApprovalRequest) -> dict[str, Any]:
    """The two outcome-unknown keys of the template dict (#5026).

    ``outcome_unknown`` is ``{"reason", "advice", "run_started_at"}`` when
    the request is on the "outcome unknown" list, else ``None``.
    ``run_started_at`` is the start of the latest run, the time the minutes
    of the list count from. ``outcome_check`` is
    ``{"verdict", "note", "checker", "checked_at"}`` once a person marked it
    as checked, else ``None``.
    """
    unknown = outcome_unknown(row)
    check = outcome_check(row)
    return {
        "outcome_unknown": (
            {
                "reason": unknown.reason.value,
                "advice": unknown.advice,
                "run_started_at": unknown.run_started_at,
            }
            if unknown
            else None
        ),
        "outcome_check": (
            {
                "verdict": check.verdict.value,
                "note": check.note,
                "checker": subject_ref(check.checked_by, check.checked_by_name),
                "checked_at": check.checked_at,
            }
            if check
            else None
        ),
    }


def _project_times(row: ApprovalRequest) -> dict[str, str | None]:
    """The four times of *row* as ISO strings, ``None`` when unset."""
    times = {
        "created_at": row.created_at,
        "decided_at": row.decided_at,
        "expires_at": row.expires_at,
        "withdrawn_at": row.withdrawn_at,
    }
    return {key: value.isoformat() if value else None for key, value in times.items()}


def _project_run(row: ApprovalRequest) -> dict[str, Any]:
    """``result_state`` (the console's, see :func:`console_result_state`) and ``outcome``."""
    result_state = approval_result_state(row)
    outcome = project_outcome(resume_outcome(row))
    state = result_state.value if result_state is not None else None
    return {"result_state": console_result_state(state, outcome), "outcome": outcome}


async def operations_for(
    sessionmaker: async_sessionmaker[AsyncSession],
    *,
    tenant_id: uuid.UUID,
    rows: Sequence[ApprovalRequest],
) -> dict[tuple[str, str], OperationRef]:
    """What each row's operation does, for every surface that renders one.

    Every approvals surface projects its rows through
    :func:`project_request_to_view`, so every one of them needs this or the
    row says the catalogue has no description. One statement per render,
    keyed by ``(connector_id, op_id)`` -- the pair the resolver needs,
    because an op id is unique per connector and not globally.

    For a row whose level was raised, it also reads why the policy decision
    raised it, so the card can say it
    (:func:`~meho_backplane.ui.routes.approvals.raised_level.read_recorded_reasons`).
    """
    if not rows:
        return {}
    async with sessionmaker() as db_session:
        await read_recorded_reasons(db_session, tenant_id=tenant_id, rows=rows)
        return await resolve_operations(
            db_session,
            tenant_id=tenant_id,
            operations=[(row.connector_id, row.op_id) for row in rows],
        )


def operation_of(
    operations: dict[tuple[str, str], OperationRef], row: ApprovalRequest
) -> OperationRef | None:
    """The resolved operation for one row, or ``None`` when none resolved."""
    return operations.get((row.connector_id, row.op_id))


def _project_references(row: ApprovalRequest, operation: OperationRef | None) -> dict[str, Any]:
    """What the request's identifiers mean, where anything knows.

    Every identifier the row carries that something can put a name to, in
    one place: the operation, the two principals, and the change ticket.

    ``op_summary`` / ``op_group`` come from the operation catalogue, and
    ``None`` is the honest answer for an op with no descriptor row: the
    template says the name is not known rather than showing the id in its
    place. ``requester`` / ``reviewer`` are :class:`SubjectRef` values --
    the display name alongside the ``sub``, or the ``sub`` alone.
    ``work_ref_ref`` is the same label and link the audit drawer renders,
    so one change ticket reads the same on both surfaces; ``work_ref``
    keeps the raw string beside it.
    """
    return {
        "op_summary": operation.summary if operation else None,
        "op_group": operation.group_name if operation else None,
        "requester": subject_ref(row.principal_sub, row.principal_name, row.principal_kind),
        "reviewer": subject_ref(row.reviewed_by, row.reviewed_by_name),
        "work_ref": row.work_ref,
        "work_ref_ref": work_ref_of(row.work_ref),
    }


def _project_people_behind(row: ApprovalRequest) -> dict[str, Any]:
    """The people behind the machine login that asked.

    ``people_behind`` is the list for the request modal, and
    ``people_behind_line`` the line for the request card. Both are ``None``
    for a person's request. An empty list when MEHO knows nobody behind the
    login: the modal and the card then say "not known".
    """
    line = people_behind_line(row.principal_kind, row.people_behind)
    people = [
        {"why_text": entry.why_text, "person": subject_ref(entry.sub, entry.name)}
        for entry in entries_of(row.people_behind)
    ]
    return {"people_behind": people if line is not None else None, "people_behind_line": line}


def _chain_position(chain: ChainPosition | None) -> dict[str, Any] | None:
    """The ``chain`` dict for one step number, or ``None`` for no number."""
    if chain is None:
        return None
    return {"work_ref": chain.work_ref, "step": chain.step, "total": chain.total}


def _project_chain_keys(
    chain: ChainPosition | None, blocks: Sequence[ChainBlock]
) -> dict[str, Any]:
    """The two change-ticket keys: where this step sits, and what broke.

    ``chain`` (#3596) is ``{"work_ref", "step", "total"}`` when the request
    is step ``step`` of ``total`` **pending** requests under one change
    ticket, else ``None``.

    ``chain_blocked`` names the earlier steps of the same ticket that are
    finished and did not run OK, oldest first, and is empty when there are
    none. It is a different question: the step numbers count the requests
    that still wait, so a refused step leaves them and the request after it
    reads as step 1 with nothing said. Each sentence is built from the one
    copy in
    :data:`~meho_backplane.operations.approval_chain_blocks.CHAIN_BLOCK_REASON_TEXT`,
    so the panel, the list row and the modal cannot drift apart.

    ``chain_blocked_headline`` is the short badge for the row, and is
    ``None`` when nothing is blocked. It is read from the reasons rather
    than fixed in the template, because a step whose run may already have
    changed something must not be announced as one that did not run.
    """
    return {
        "chain": _chain_position(chain),
        # One badge for the whole row: the strongest thing true of every
        # blocked step. ``chain_blocked`` carries the sentences.
        "chain_blocked_headline": chain_block_headline(blocks) if blocks else None,
        "chain_blocked": [
            {
                "id": str(block.request_id),
                "op_id": block.op_id,
                "reason": block.reason.value,
                "message": chain_block_message(block),
            }
            for block in blocks
        ],
    }


async def chain_of_row(
    tenant_id: uuid.UUID, row: ApprovalRequest
) -> tuple[ChainPosition | None, tuple[ChainBlock, ...]]:
    """The step number and the blocked earlier steps of one request.

    For the surfaces that re-render a single row on their own (the live
    row refresh), which have no list query to read both off. A request
    with no ``work_ref`` cannot be in a chain, so it needs no read.
    """
    if row.work_ref is None:
        return None, ()
    async with get_sessionmaker()() as db_session:
        positions = await pending_chain_positions(
            db_session, tenant_id=tenant_id, work_ref=row.work_ref
        )
        blocks = await pending_chain_blocks(db_session, tenant_id=tenant_id, work_ref=row.work_ref)
    return positions.get(row.id), blocks.get(row.id, ())


async def parked_request_chain(
    tenant_id: uuid.UUID, envelope: dict[str, Any] | None
) -> dict[str, Any] | None:
    """Find the step of a just-parked request in its change ticket (#3596).

    A "waiting for approval" result fragment (operations run, vault write)
    calls this with the ``call_operation`` envelope. For an
    ``awaiting_approval`` envelope it loads the parked request named by
    ``extras.approval_request_id`` and numbers it among the pending
    requests of its ``work_ref``. Returns ``{"work_ref", "step", "total"}``
    when that change ticket has two or more pending requests, so the
    fragment can say "Step k of N" and link to the ticket's oldest-first
    view. Returns ``None`` for any other envelope, for a request with no
    ``work_ref`` or no pending siblings, and for an id that is missing or
    outside *tenant_id* (fail-open: the fragment keeps its per-request
    link).
    """
    if not envelope or envelope.get("status") != "awaiting_approval":
        return None
    raw_id = (envelope.get("extras") or {}).get("approval_request_id")
    if not raw_id:
        return None
    try:
        request_id = uuid.UUID(str(raw_id))
    except ValueError:
        return None
    async with get_sessionmaker()() as db_session:
        try:
            row = await get_request(db_session, tenant_id=tenant_id, request_id=request_id)
        except ApprovalNotFoundError:
            return None
        if row.work_ref is None:
            return None
        positions = await pending_chain_positions(
            db_session, tenant_id=tenant_id, work_ref=row.work_ref
        )
    return _chain_position(positions.get(row.id))


def set_csrf_cookie(response: HTMLResponse, csrf_token: str) -> None:
    """Set the ``meho_csrf`` double-submit cookie on *response*.

    Mirrors the SameSite=Strict + Secure + non-HttpOnly posture every UI
    surface's CSRF cookie carries (HTMX must read it to populate
    ``X-CSRF-Token``; the HMAC binding to the session id defeats the
    cookie-injection vector JS-read would otherwise open). The cookie value
    MUST equal the token the rendered modal echoes via ``hx-headers`` -- the
    CSRF middleware rejects a mismatch.
    """
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=True,
        samesite="strict",
        path="/ui",
    )
