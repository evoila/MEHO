# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Agent-runtime resume substrate: wait for an approval decision (G11.1-T9 / #1117).

This module is the agent-side half of the **operator/agent split** that the
G11.2 approval substrate established:

* The operator decides — via REST ``/decide``, CLI, or the console — and the
  decision row commits durably (see :mod:`meho_backplane.operations.approval_queue`).
* The agent run that bridged the ``requires_approval`` op is left awaiting that
  decision. Until #1117 the only resume path was the REST ``/approve`` endpoint
  with the original ``params``, which re-dispatches inline. Every other operator
  path captured the decision but left the agent run dead-on-arrival: the agent
  was paused in a ``call_operation`` frame and nothing told it the decision
  landed.

The helper here closes that gap. It reads the stored
:class:`~meho_backplane.db.models.ApprovalRequest` row, tenant-scoped through
:func:`~meho_backplane.operations.approval_queue.get_request`, until the row
shows a decision or the timeout elapses. The caller (the agent's wrapped
``call_operation`` tool) then either re-dispatches with ``_approved=True``
(approved), reports the rejection or expiry back to the model (no dispatch),
or surfaces a timeout as a structured tool result the agent can reason about.

The stored row is the only source (#3732, #3758)
=================================================

The wait reads the row once at the start (a decision that landed before the
wait started is seen at once), then every :data:`_POLL_SECONDS` while the row
stays ``pending``, and once more at the deadline. That is one primary-key
read per interval, only while an agent waits.

Until #3758 the wait also listened to the Broadcast stream for
``approval.*`` events as a fast path. Broadcast now carries deliberate agent
announcements only, so no approval event is published there and the wait
does not read Valkey at all. A Valkey outage cannot delay or hide a
decision.

So a ``"timeout"`` means the row was still ``pending`` (or could not be
read) at the deadline.

An approval status is not an execution result. ``approved`` only allows the
caller to try the existing exactly-one-resumer claim and re-dispatch; the
dispatcher's envelope reports what actually happened.

Failure handling
================

A stored-row read that fails (database error, row not visible to this
tenant) is logged and treated as "no decision seen yet"; the wait keeps
reading until the deadline. Only when the deadline passes with no decision
seen does the wait return ``"timeout"``, which the wrapper maps to a
structured awaiting-approval-timeout tool result. ``asyncio.CancelledError``
always propagates; nothing retries after a cancel.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import TYPE_CHECKING, Any, Final, Literal, cast

import structlog
from sqlalchemy.exc import SQLAlchemyError

from meho_backplane.operations.requester_run_text import (
    HOSTED_WAIT_ENDED_STEP,
    REQUESTER_RUNS_ONCE,
)

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.schemas import OperationResult
    from meho_backplane.db.models import ApprovalRequest

__all__ = [
    "AWAITING_APPROVAL_TIMEOUT_ERROR_CODE",
    "ApprovalDecision",
    "resume_or_surface_awaiting_approval",
    "wait_for_approval_decision",
]

_log = structlog.get_logger(__name__)

#: One :class:`Literal` return shape per outcome the caller switches on.
#: ``approved`` / ``rejected`` / ``expired`` / ``withdrawn`` mirror the terminal states of the
#: stored approval row; ``timeout`` means no decision was seen before the
#: deadline (the row was still ``pending``, or could not be read).
ApprovalDecision = Literal["approved", "rejected", "expired", "withdrawn", "timeout"]

#: Gap between two reads of the stored approval row while the wait runs.
#: Bounds how late an agent sees a decision. One primary-key read per
#: interval per waiting agent.
_POLL_SECONDS: Final[float] = 2.0


async def _read_stored_decision(
    *,
    tenant_id: uuid.UUID,
    approval_request_id: uuid.UUID,
) -> ApprovalDecision | None:
    """Read the stored approval row; return its terminal state, or ``None``.

    ``None`` means "no decision seen": the row is still ``pending``, or it
    could not be read. A read that fails (database error, or no row visible
    to *tenant_id*) is logged and never raises, so a database hiccup does
    not end the wait early. :func:`get_request` scopes the read to the
    tenant, so a row of another tenant is never seen.
    ``asyncio.CancelledError`` is not caught and propagates.

    Local imports: ``approval_queue`` is imported lazily everywhere in this
    module (see :func:`_resume_approved_or_already_resumed`).
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations.approval_queue import ApprovalNotFoundError, get_request

    try:
        async with get_sessionmaker()() as session:
            request = await get_request(
                session,
                tenant_id=tenant_id,
                request_id=approval_request_id,
            )
            status = request.status
    except (ApprovalNotFoundError, SQLAlchemyError, OSError) as exc:
        _log.warning(
            "approval_wait_durable_read_unavailable",
            approval_request_id=str(approval_request_id),
            tenant_id=str(tenant_id),
            error_class=type(exc).__name__,
        )
        return None
    if status in ("approved", "rejected", "expired", "withdrawn"):
        _log.info(
            "approval_wait_durable_decision_observed",
            approval_request_id=str(approval_request_id),
            tenant_id=str(tenant_id),
            decision=status,
        )
        return cast("ApprovalDecision", status)
    return None


async def wait_for_approval_decision(
    *,
    tenant_id: uuid.UUID,
    approval_request_id: uuid.UUID,
    timeout_seconds: float,
) -> ApprovalDecision:
    """Read the stored approval row until it shows a decision, or time out.

    Reads the row at once, then every :data:`_POLL_SECONDS` while it is
    ``pending``, and once more at the deadline.

    Args:
        tenant_id: The operator's tenant. Scopes the stored-row read, so
            another tenant's decision is never seen.
        approval_request_id: The ``approval_request.id`` the agent awaits
            (``extras["approval_request_id"]`` on the envelope).
        timeout_seconds: Overall wait cap (the caller passes
            ``Settings.agent_approval_wait_timeout_seconds``).

    Returns:
        ``"approved"`` (the caller tries the resume claim and re-dispatches),
        ``"rejected"``, ``"expired"`` or ``"withdrawn"`` (the caller never
        dispatches), or
        ``"timeout"`` (the final read still found the row ``pending``, or
        could not read it).

    ``asyncio.CancelledError`` (the run is cancelled mid-wait) propagates
    verbatim; nothing retries after it.
    """
    deadline = time.monotonic() + timeout_seconds
    _log.info(
        "approval_wait_started",
        approval_request_id=str(approval_request_id),
        tenant_id=str(tenant_id),
        timeout_seconds=timeout_seconds,
    )
    while True:
        stored = await _read_stored_decision(
            tenant_id=tenant_id, approval_request_id=approval_request_id
        )
        if stored is not None:
            return stored
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            await asyncio.sleep(min(_POLL_SECONDS, remaining))
        except asyncio.CancelledError:
            _log.info(
                "approval_wait_cancelled",
                approval_request_id=str(approval_request_id),
                tenant_id=str(tenant_id),
            )
            raise
    _log.info(
        "approval_wait_timeout",
        approval_request_id=str(approval_request_id),
        tenant_id=str(tenant_id),
    )
    return "timeout"


#: ``extras["error_code"]`` value on a wrapped ``call_operation`` envelope that
#: signals "we waited for the approval decision and timed out". Distinct from
#: the plain ``awaiting_approval`` code (which means "decision still pending,
#: no wait was attempted") so the model can tell the two cases apart and the
#: caller's tests can pin on a stable string.
AWAITING_APPROVAL_TIMEOUT_ERROR_CODE: Final[str] = "awaiting_approval_timeout"


def _build_awaiting_approval_timeout_envelope(
    *,
    original_envelope: dict[str, Any],
    approval_request_id: uuid.UUID,
    timeout_seconds: float,
) -> dict[str, Any]:
    """Annotate the original ``awaiting_approval`` envelope with a timeout marker.

    Returned to the model verbatim — preserves the original envelope's keys
    (so the model still sees the ``op_id``, the ``approval_request_id``, and
    the human-readable ``error`` prose) but overwrites the ``error_code`` with
    :data:`AWAITING_APPROVAL_TIMEOUT_ERROR_CODE` and the ``error`` message with
    a wait-context string. The audit row is untouched. Reached only when the
    final re-read still found the row ``pending`` or could not read it, so
    the decision may still come later.

    For a call that the one who asked runs once after its approval
    (``extras["requester_runs_once"]``), ``extras["next_step"]`` becomes
    :data:`~meho_backplane.operations.requester_run_text.HOSTED_WAIT_ENDED_STEP`:
    the answer was not collected, and the agent asks again with a new call.
    """
    extras = dict(original_envelope.get("extras") or {})
    extras["error_code"] = AWAITING_APPROVAL_TIMEOUT_ERROR_CODE
    extras["approval_request_id"] = str(approval_request_id)
    extras["wait_timeout_seconds"] = timeout_seconds
    if extras.get(REQUESTER_RUNS_ONCE):
        # This tool cannot run the approved request later, so the step of
        # the first answer (a field this tool does not have) is replaced.
        extras["next_step"] = HOSTED_WAIT_ENDED_STEP
    annotated = dict(original_envelope)
    annotated["extras"] = extras
    annotated["error"] = (
        f"awaiting_approval_timeout: no approval decision observed for "
        f"request {approval_request_id} within {timeout_seconds:.0f}s. "
        "The decision row remains the durable source of truth — re-issue, "
        "or query the approval status before retrying."
    )
    return annotated


def _extract_approval_request_id(awaiting_envelope: dict[str, Any]) -> uuid.UUID:
    """Lift the request id off the envelope's ``extras`` or raise.

    The dispatcher's :func:`~meho_backplane.operations._errors.result_awaiting_approval`
    always populates ``extras["approval_request_id"]`` with the UUID. A
    missing or unparseable value is a dispatcher contract violation and
    surfaces as :class:`ValueError`, so the agent run fails cleanly rather
    than burning a 30-minute wait on an un-resumable request.
    """
    extras = awaiting_envelope.get("extras") or {}
    raw_request_id = extras.get("approval_request_id")
    if not raw_request_id:
        raise ValueError(
            "awaiting_approval envelope is missing extras['approval_request_id']; "
            "cannot resume — dispatcher contract broken",
        )
    try:
        return uuid.UUID(str(raw_request_id))
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"awaiting_approval envelope has unparseable approval_request_id "
            f"{raw_request_id!r}; cannot resume",
        ) from exc


def _final_extras(original_envelope: dict[str, Any]) -> dict[str, Any]:
    """The extras of a request that ended without a run (rejected, expired, withdrawn).

    For a call that the one who asked runs once after its approval, the
    step to run it and ``requester_runs_once`` go: no approval can come.
    """
    extras = dict(original_envelope.get("extras") or {})
    if extras.pop(REQUESTER_RUNS_ONCE, None):
        extras.pop("next_step", None)
    return extras


def _build_rejected_envelope(
    *,
    original_envelope: dict[str, Any],
    approval_request_id: uuid.UUID,
) -> dict[str, Any]:
    """Annotate the original envelope with the operator's rejection.

    Keeps ``status="awaiting_approval"`` (NOT ``denied`` — denied is the
    policy gate's verdict shape, not this layer's), rewrites ``error`` to
    the rejection-context string, and stamps ``extras["error_code"] =
    "approval_rejected"`` + ``extras["decision"] = "rejected"`` so the
    agent's model has a stable string to switch on. The decision row and
    its audit row are the durable rejection evidence; this
    envelope is the model-side view.
    """
    annotated = dict(original_envelope)
    annotated["error"] = (
        f"awaiting_approval: operator rejected request {approval_request_id}. "
        "Try a different approach or stop."
    )
    extras = _final_extras(original_envelope)
    extras["error_code"] = "approval_rejected"
    extras["decision"] = "rejected"
    annotated["extras"] = extras
    return annotated


def _build_expired_envelope(
    *,
    original_envelope: dict[str, Any],
    approval_request_id: uuid.UUID,
) -> dict[str, Any]:
    """Annotate the original envelope when the request expired without a run.

    Same shape as :func:`_build_rejected_envelope`: ``status`` stays
    ``"awaiting_approval"``, ``extras["error_code"] = "approval_expired"`` and
    ``extras["decision"] = "expired"``. The op was not run; an expired
    request is terminal and is never dispatched (#3732).
    """
    annotated = dict(original_envelope)
    annotated["error"] = (
        f"awaiting_approval: approval request {approval_request_id} expired "
        "and the operation was not run."
    )
    extras = _final_extras(original_envelope)
    extras["error_code"] = "approval_expired"
    extras["decision"] = "expired"
    annotated["extras"] = extras
    return annotated


def _build_withdrawn_envelope(
    *,
    original_envelope: dict[str, Any],
    approval_request_id: uuid.UUID,
) -> dict[str, Any]:
    """Annotate the original envelope when the sender withdrew the request.

    Same shape as :func:`_build_rejected_envelope`: ``status`` stays
    ``"awaiting_approval"``, ``extras["error_code"] = "approval_withdrawn"``
    and ``extras["decision"] = "withdrawn"``. The op was not run (#4987).
    """
    annotated = dict(original_envelope)
    annotated["error"] = (
        f"awaiting_approval: the sender withdrew approval request {approval_request_id}. "
        "The operation was not run."
    )
    extras = _final_extras(original_envelope)
    extras["error_code"] = "approval_withdrawn"
    extras["decision"] = "withdrawn"
    annotated["extras"] = extras
    return annotated


def _build_already_resumed_envelope(
    *,
    original_envelope: dict[str, Any],
    approval_request_id: uuid.UUID,
) -> dict[str, Any]:
    """Annotate the envelope when another caller claimed the run and stored no result yet.

    Exactly-one-resumer claim: the request was approved, but
    another resumer (usually the operator approval surface that granted
    it) won the claim, so this in-process waiter lost the race and must not
    dispatch again. The claim alone does not say how that run ended: the
    winner may still be running the op, or may have refused it before it
    ran. So this envelope says the outcome is not known here, nothing more.
    When the winner has stored its result, :func:`_lost_claim_envelope`
    returns that result instead of this envelope.

    Rewrites ``status`` to ``"already_resumed"`` (a benign terminal, not an
    error), stamps ``extras["error_code"] = "already_resumed"`` +
    ``extras["decision"] = "approved"`` so the agent's model has a stable
    string to switch on, and names the request in ``error``.
    """
    annotated = dict(original_envelope)
    annotated["status"] = "already_resumed"
    annotated["error"] = (
        f"approval request {approval_request_id} was approved, and another caller "
        "claimed its run before this one. That run has stored no result yet, so its "
        "outcome is not known here; it was not re-dispatched here. Read the request's "
        "stored result to learn whether the operation ran."
    )
    extras = dict(original_envelope.get("extras") or {})
    extras["error_code"] = "already_resumed"
    extras["decision"] = "approved"
    annotated["extras"] = extras
    return annotated


async def _stop_answer(
    operator: Operator,
    request: Any,
    awaiting_envelope: dict[str, Any],
    approval_request_id: uuid.UUID,
) -> dict[str, Any]:
    """The answer of the agent's wait at a stop signal, as the run after an approve gives it.

    A block of the asker ends the request
    (:func:`~meho_backplane.operations.approval_queue.stop_signal_result`).
    When the claim is taken already (for example by the block's end step),
    the answer is the stored outcome of the request, as for every lost claim
    (:func:`_lost_claim_envelope`).
    """
    from meho_backplane.operations.approval_queue import stop_signal_result

    result = await stop_signal_result(operator, request)
    if result.status == "already_resumed":
        return await _lost_claim_envelope(
            operator=operator,
            original_envelope=awaiting_envelope,
            approval_request_id=approval_request_id,
        )
    return result.model_dump(mode="json")


async def _lost_claim_envelope(
    *,
    operator: Operator,
    original_envelope: dict[str, Any],
    approval_request_id: uuid.UUID,
) -> dict[str, Any]:
    """Return the outcome of a run that another resumer claimed first.

    A lost one-resumer claim only says that another caller took the run.
    That caller may have run the op (and it may have failed), or refused
    it before it ran because the target changed or is gone, or MEHO was
    updated. The agent must see that outcome, not an "executed" answer.
    So the row is read again: a stored run result
    (:func:`~meho_backplane.operations.approval_queue.persist_resume_result`,
    written by the claim winner) is returned as the outcome, in the same
    reduced envelope shape this waiter returns when it runs the op itself.
    No stored result yet gives the :func:`_build_already_resumed_envelope`
    answer, which says the outcome is not known here. A request that expired
    before anyone started it (an approved request ends after
    ``APPROVAL_DEFAULT_TTL``) gives the usual expired answer.
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations.approval_queue import get_request

    async with get_sessionmaker()() as session:
        request = await get_request(
            session,
            tenant_id=operator.tenant_id,
            request_id=approval_request_id,
        )
    stored = request.resume_result
    _log.info(
        "approval_wait_resume_already_claimed",
        approval_request_id=str(approval_request_id),
        tenant_id=str(operator.tenant_id),
        op_id=original_envelope.get("op_id"),
        stored_result=stored is not None,
    )
    if stored is not None:
        return dict(stored)
    if request.status == "expired":
        return _build_expired_envelope(
            original_envelope=original_envelope,
            approval_request_id=approval_request_id,
        )
    return _build_already_resumed_envelope(
        original_envelope=original_envelope,
        approval_request_id=approval_request_id,
    )


# code-quality-allow: about 65 of the lines are the docstring that records the
# one-resumer claim, audit lineage and composite re-entry contracts; the body
# is one linear load -> claim -> consume handoff -> re-dispatch -> store flow.
async def _resume_approved_or_already_resumed(
    *,
    operator: Operator,
    call_arguments: dict[str, Any],
    awaiting_envelope: dict[str, Any],
    approval_request_id: uuid.UUID,
) -> dict[str, Any]:
    """Re-dispatch the approved op, or no-op if an operator surface beat us.

    Exactly-one-resumer claim (#2293): the operator surface that published
    this ``approval.approved`` event *also* re-dispatches the approved op
    via ``resume_dispatch_after_approval``. Both this in-process waiter and
    that surface must win the same atomic :func:`claim_resume` before
    dispatching, so the approved (possibly write) op executes exactly once.
    Win it here before the in-memory re-dispatch; a lost claim means
    another resumer took the run, so return that run's stored outcome (or
    say the outcome is not known yet, :func:`_lost_claim_envelope`) rather
    than double-dispatching.

    Audit lineage (#2323, completing #2086): the executed dispatch row must
    parent-link to the ``approval.request`` row so an approved chain replays
    as one subtree (request → decision + executed dispatch), not two roots.
    The operator resume path binds ``parent_audit_id`` off the parked row in
    :func:`~meho_backplane.operations.approval_queue._dispatch_resume_with_bound_context`;
    this in-process waiter re-dispatches on the *agent's own task*, where
    ``parent_audit_id_var`` still carries the original top-level value
    (``None`` for a plain agent tool call) — so without the bind below the
    resumed dispatch would emit ``parent_audit_id = NULL`` and orphan as a
    second audit root. ``agent_session_id_var`` is already bound on the
    agent task (the requester's run), so the session anchor needs no
    re-bind; only the parent link does.

    Composite sub-op park (#3421, the agent side of #3351): when the parked
    row carries ``resume_parent``, the parked ``op_id`` is a composite's
    governed sub-op, not a call the agent can re-run as is. The waiter then
    re-enters the **parent composite** ``_approved=True`` with the approved
    sub-op cleared, through the same
    :func:`~meho_backplane.operations.approval_queue.composite_resume_binding`
    the operator surface uses, so both surfaces resume the same row the same
    way. Without it the plain re-dispatch of the agent's call reached the
    sub-op gate again and parked a new request, so nothing executed. The
    re-entry runs as the agent principal (the operator surface runs as the
    reviewer); any other governed sub-op is checked against the agent's own
    grants, and one that would need a second approval waits for it, with the
    steps already done stored on the new request. A direct park
    (``resume_parent IS NULL``) re-dispatches the agent's original
    *call_arguments*, with ``connector_id`` taken from the row (see
    :func:`_redispatch_approved`).

    Both kinds dispatch against the target the row saved by id
    (:func:`~meho_backplane.operations.approval_queue.refuse_resume_if_target_changed`,
    the operator surface's check), never the name in *call_arguments*: a
    target renamed, or deleted and re-created under the same name, while the
    request waited must not receive the approved write. A saved target that
    no longer resolves, or whose connection settings changed since the
    request was made, fails closed with a ``denied`` envelope: the refusal
    takes the one-resumer claim, drops the stored run input, writes one
    audit row and is stored as the run result, like the release refusal.
    The loaded target carries the per-call host the request recorded, and a
    step's parent runs again on its own recorded target
    (:func:`~meho_backplane.operations.approval_queue.rehydrate_run_target`).
    A per-call ``fqdn`` in the agent's call that is not the recorded host is
    refused
    (:func:`~meho_backplane.operations.approval_queue.refuse_resume_if_call_host_differs`).
    The row is never changed. A request with a preview hash must
    still build the same preview
    (:func:`~meho_backplane.operations.approval_queue.refuse_resume_if_preview_changed`);
    else the run is refused and the refusal is stored as its result.

    Local imports mirror each other (and the wider module convention):
    ``meta_tools`` imports from ``operations.dispatcher`` which imports back
    through ``meho_backplane.agent.invoke``, so a module-level import here
    would set up an import-time cycle; keeping both inline resolves them
    once at first-call time.
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations.approval_handoff import discard as discard_handoff
    from meho_backplane.operations.approval_queue import (
        ApprovalNotFoundError,
        RunTargets,
        claim_resume,
        get_request,
        persist_resume_result,
        refusal_if_claim_lost_to_a_block,
        refuse_resume_if_asker_blocked,
        refuse_resume_if_call_host_differs,
        refuse_resume_if_parent_changed,
        refuse_resume_if_preview_changed,
        refuse_resume_if_release_changed,
        refuse_resume_if_step_has_no_parent,
        refuse_resume_if_target_changed,
    )
    from meho_backplane.operations.op_class_of import request_op_class
    from meho_backplane.operations.shutdown_drain import is_draining, shutting_down_result

    # #5024: a stopping pod starts no new run. Refuse before the claim and
    # before the custody row is touched, so the approved request can still
    # run later.
    op_id = str(call_arguments.get("op_id") or awaiting_envelope.get("op_id") or "")
    if is_draining():
        # The same answer as the run after an approve: a block of the asker,
        # read from the database, ends the request; else the claim stays free.
        try:
            async with get_sessionmaker()() as session:
                stopping = await get_request(
                    session, tenant_id=operator.tenant_id, request_id=approval_request_id
                )
        except ApprovalNotFoundError:
            return shutting_down_result(op_id).model_dump(mode="json")
        except Exception as exc:
            # The claim stays free; nothing runs. The line holds no error text.
            _log.warning(
                "approval_wait_stop_read_failed",
                approval_request_id=str(approval_request_id),
                error_type=type(exc).__name__,
            )
            return shutting_down_result(op_id).model_dump(mode="json")
        return await _stop_answer(operator, stopping, awaiting_envelope, approval_request_id)

    # Load the parked row (tenant-isolated). Its pre-generated
    # ``approval.request`` audit id is bound below so the resumed dispatch
    # back-links to it; pre-0053 rows carry ``request_audit_id IS NULL`` →
    # binds ``None`` (the var's default), the correct no-op for a chain that
    # never had the anchor. Its ``resume_parent`` (#3421) says whether this is
    # a composite sub-op park that must re-enter the parent composite.
    async with get_sessionmaker()() as session:
        request = await get_request(
            session,
            tenant_id=operator.tenant_id,
            request_id=approval_request_id,
        )

    # #5030: an approval covers one exact MEHO release. A request made under
    # another release is refused here and never runs.
    release_refusal = await refuse_resume_if_release_changed(operator, request)
    if release_refusal is not None:
        if release_refusal.status == "already_resumed":
            return await _lost_claim_envelope(
                operator=operator,
                original_envelope=awaiting_envelope,
                approval_request_id=approval_request_id,
            )
        return release_refusal.model_dump(mode="json")

    # The login that asked must not be blocked when the approved call runs:
    # read the block list fresh right before the claim.
    blocked_refusal = await refuse_resume_if_asker_blocked(operator, request, fresh=True)
    if blocked_refusal is not None:
        if blocked_refusal.status == "already_resumed":
            return await _lost_claim_envelope(
                operator=operator,
                original_envelope=awaiting_envelope,
                approval_request_id=approval_request_id,
            )
        return blocked_refusal.model_dump(mode="json")

    # The re-dispatch runs against the target the row saved by id, the same
    # check the operator surface runs, not the name the agent used when it
    # parked: that name may point at another target by now. A saved target
    # that no longer resolves, or whose connection settings changed, fails
    # closed here. The refusal takes the one-resumer claim and is recorded
    # like the release refusal above, so the request never runs later. A
    # lost claim returns what the claim winner stored: its own refusal, or
    # the result of its run.
    targets = await refuse_resume_if_target_changed(operator, request)
    if not isinstance(targets, RunTargets):
        target_refusal = targets
        if target_refusal.status == "already_resumed":
            return await _lost_claim_envelope(
                operator=operator,
                original_envelope=awaiting_envelope,
                approval_request_id=approval_request_id,
            )
        return target_refusal.model_dump(mode="json")
    # A step's request with no recorded parent is not the agent's own call:
    # the agent's wait refuses it, on any target.
    step_refusal = await refuse_resume_if_step_has_no_parent(operator, request)
    if step_refusal is not None:
        if step_refusal.status == "already_resumed":
            return await _lost_claim_envelope(
                operator=operator,
                original_envelope=awaiting_envelope,
                approval_request_id=approval_request_id,
            )
        return step_refusal.model_dump(mode="json")
    # The target carries the host the request recorded. A per-call ``fqdn``
    # in the agent's call that is not that host is refused.
    host_refusal = await refuse_resume_if_call_host_differs(
        operator, request, targets.run, call_arguments.get("target")
    )
    if host_refusal is not None:
        if host_refusal.status == "already_resumed":
            return await _lost_claim_envelope(
                operator=operator,
                original_envelope=awaiting_envelope,
                approval_request_id=approval_request_id,
            )
        return host_refusal.model_dump(mode="json")

    # #5024, checked again: the stop may have come during the lookups
    # above. The claim and the custody row come next, so this is the last
    # point at which both are still untouched.
    if is_draining():
        return await _stop_answer(operator, request, awaiting_envelope, approval_request_id)

    # The claim asks in the same statement that the login that asked is not blocked.
    if not await claim_resume(approval_request_id, asker=request):
        blocked = await refusal_if_claim_lost_to_a_block(operator, request)
        if blocked is not None:
            return blocked.model_dump(mode="json")
        return await _lost_claim_envelope(
            operator=operator,
            original_envelope=awaiting_envelope,
            approval_request_id=approval_request_id,
        )

    # Only the claim winner touches the credential-write custody row. A direct
    # park discards it: the agent already owns the original inputs in memory.
    # A composite sub-op park whose row only names the parent consumes it,
    # because the parent's params live only in the encrypted copy. The
    # decrypted parent stays in a local and is never written to the ORM row.
    # The params the checks of the request read: the agent's own call has the
    # params of the call; a step has its own saved params, on the row or in
    # the one-time store.
    own_params: dict[str, Any] = (
        call_arguments.get("params") or {}
        if request.resume_parent is None
        else dict(request.params or {})
    )
    resume_parent = request.resume_parent
    parent_from_store = resume_parent is not None and request.execution_handle is not None
    if parent_from_store:
        handoff = await _consume_step_input(operator, request)
        if not isinstance(handoff, dict):
            # MEHO cannot read the stored input: the request is a failed run.
            return handoff.model_dump(mode="json")
        resume_parent = cast("dict[str, Any] | None", handoff.get("resume_parent"))
        own_params = dict(cast("dict[str, Any]", handoff.get("params") or {}))
    else:
        async with get_sessionmaker()() as session:
            await discard_handoff(session, approval_request_id, operator.tenant_id)
            await session.commit()

    # The parent of a step must be the one stored with the request.
    parent_refusal = await refuse_resume_if_parent_changed(
        operator, request, resume_parent, from_store=parent_from_store
    )
    if parent_refusal is not None:
        return parent_refusal.model_dump(mode="json")

    preview_refusal = await refuse_resume_if_preview_changed(
        operator, request, targets.own, own_params
    )
    if preview_refusal is not None:
        return preview_refusal.model_dump(mode="json")

    # The re-dispatch threads ``_approved=True``: the approval is not asked
    # for again, and the agent's rights are checked again for the run.
    envelope = await _redispatch_approved(
        operator=operator,
        request=request,
        call_arguments=call_arguments,
        resume_parent=resume_parent,
        resolved_target=targets.run,
        saved_step=(own_params, targets.own),
    )
    # #3486: store the outcome, as the operator resume does, so the list and
    # show views move the request from ``started`` to ``executed`` or
    # ``failed``. Fail-soft: the dispatch's own audit row already committed.
    await persist_resume_result(
        approval_request_id,
        envelope,
        parked_op_id=request.op_id,
        parked_op_class=request_op_class(request.op_id, request.proposed_effect),
    )
    return envelope


async def _consume_step_input(
    operator: Operator, request: ApprovalRequest
) -> dict[str, Any] | OperationResult:
    """Read and delete the stored input of a step's run: its params and its parent.

    When MEHO cannot read it, the answer is the stored failed run
    (:func:`~meho_backplane.operations.approval_queue.failed_start_without_input`).
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations.approval_handoff import ApprovalHandoffError
    from meho_backplane.operations.approval_handoff import consume as consume_handoff
    from meho_backplane.operations.approval_queue import failed_start_without_input

    try:
        async with get_sessionmaker()() as session:
            handoff = await consume_handoff(
                session, cast(uuid.UUID, request.execution_handle), request.id, request.tenant_id
            )
            await session.commit()
    except ApprovalHandoffError as error:
        return await failed_start_without_input(operator, request, error)
    return handoff


async def _redispatch_approved(
    *,
    operator: Operator,
    request: ApprovalRequest,
    call_arguments: dict[str, Any],
    resume_parent: dict[str, Any] | None,
    resolved_target: Any,
    saved_step: tuple[dict[str, Any], Any] | None = None,
) -> dict[str, Any]:
    """Run the approved call once more on the agent's task and return its envelope.

    Binds ``parent_audit_id`` off the parked row so the executed dispatch
    back-links to the ``approval.request`` audit row (#2323). #3421: same
    composite re-entry as the operator surface. A composite sub-op park
    re-enters its parent composite with the approved sub-op cleared; a direct
    park (``resume_parent IS NULL``) re-dispatches the agent's original call
    with two changes: the target is *resolved_target*, the one the row saved
    by id with the host the request recorded, and ``connector_id`` is the
    catalog the row stored. A parent runs again on its own recorded target. The park
    may have run on a sibling catalog of the one the agent named (#3600), and
    that stored catalog is the one policy checked and the approver saw. The
    dispatcher never switches catalogs on an approved call, so the resume
    either runs on that catalog or is refused when the target's detected
    version no longer fits it.
    """
    from meho_backplane.auth.principal_block import checking_logins_for_steps
    from meho_backplane.operations._audit import parent_audit_id_var
    from meho_backplane.operations.approval_queue import (
        asker_agent_name,
        composite_resume_binding,
        requester_of,
    )
    from meho_backplane.operations.approved_run_rights import bind_approved_run
    from meho_backplane.operations.meta_tools import call_operation_with_approval

    parent_token = parent_audit_id_var.set(request.request_audit_id)
    try:
        with (
            # Each step of the run also checks the person who asked.
            checking_logins_for_steps(
                request.principal_sub, request.tenant_id, asker_agent_name(request)
            ),
            # The rights of who asked are checked again for the run.
            bind_approved_run(request, parent=resume_parent, step=saved_step),
            composite_resume_binding(
                subop_op_id=request.op_id,
                subop_params_hash=request.params_hash,
                resume_parent=resume_parent,
                requester=requester_of(request),
                proposed_effect=request.proposed_effect,
            ) as parent_call,
        ):
            if parent_call is None:
                # ``target`` is cleared so the name is never looked up again;
                # the target the row saved by id (or ``None`` for a
                # tenant-wide op) is passed as is.
                return await call_operation_with_approval(
                    operator,
                    {**call_arguments, "connector_id": request.connector_id, "target": None},
                    resolved_target=resolved_target,
                )
            parent_op_id, parent_params = parent_call
            _log.info(
                "approval_wait_resume_composite_parent",
                approval_request_id=str(request.id),
                tenant_id=str(operator.tenant_id),
                subop_op_id=request.op_id,
                parent_op_id=parent_op_id,
                target_id=str(request.target_id) if request.target_id else None,
            )
            # ``target`` is cleared so the stale name is never looked up; the
            # saved target (or ``None`` for a tenant-wide op) is passed as is.
            return await call_operation_with_approval(
                operator,
                {
                    **call_arguments,
                    "connector_id": request.connector_id,
                    "op_id": parent_op_id,
                    "params": parent_params,
                    "target": None,
                },
                resolved_target=resolved_target,
            )
    finally:
        parent_audit_id_var.reset(parent_token)


async def resume_or_surface_awaiting_approval(
    *,
    operator: Operator,
    call_arguments: dict[str, Any],
    awaiting_envelope: dict[str, Any],
    timeout_seconds: float,
) -> dict[str, Any]:
    """Wait for an awaited approval decision and re-dispatch on approval.

    The single re-entry point the wrapped ``call_operation`` tool calls when
    a dispatch returned ``status="awaiting_approval"``. Reads the
    ``approval_request_id`` off the envelope, blocks on
    :func:`wait_for_approval_decision`, and:

    * **approved** — re-invokes the dispatcher with ``_approved=True`` and the
      original in-memory ``params`` from *call_arguments*, returns the new
      envelope (the executed op's result, with the correct audit attribution
      threaded by the dispatcher). A parked composite sub-op instead
      re-enters its parent composite with that sub-op cleared (#3421).
    * **rejected** — returns the original ``awaiting_approval`` envelope
      annotated with a rejection error code, so the model sees a structured
      tool result.
    * **expired** — returns the envelope annotated with the
      ``approval_expired`` error code. Nothing is dispatched.
    * **timeout** — returns the envelope annotated with the
      :data:`AWAITING_APPROVAL_TIMEOUT_ERROR_CODE` so the agent can reason
      about it (try later / abort).

    Args:
        operator: The agent's :class:`~meho_backplane.auth.operator.Operator`.
            The dispatcher records the resumed dispatch under this principal,
            so the audit chain stays correct (subject = the agent principal
            that made the original call; the approval row holds the human
            reviewer's identity as the decision evidence).
        call_arguments: The original ``call_operation`` ``arguments`` dict
            (``connector_id`` / ``op_id`` / ``target`` / ``params``). The
            *params* are the load-bearing piece — the approval row stores
            only a hash for the swap-defence check; the agent's in-memory
            params are the authoritative source for the re-dispatch.
        awaiting_envelope: The dispatcher's ``OperationResult`` already
            serialised to a dict via ``model_dump(mode="json")``. Its
            ``extras["approval_request_id"]`` is the request id the wait
            keys on. Returned annotated on rejection / timeout.
        timeout_seconds: Overall wait cap. Caller pulls it from
            ``Settings.agent_approval_wait_timeout_seconds`` (tests pin a
            sub-second value).

    Returns:
        The envelope the wrapped ``call_operation`` returns to the model:
        the dispatcher's envelope on approval (it, not the approval, says
        whether the op succeeded, failed or is uncertain), the rejection- or
        expiry-annotated envelope, or the timeout-annotated envelope when no
        decision was seen before the deadline.

    Raises:
        ValueError: ``extras["approval_request_id"]`` is missing or not a
            valid UUID — a dispatcher contract violation; the wait would be
            un-resumable, so we fail loud rather than burn the timeout.
    """
    approval_request_id = _extract_approval_request_id(awaiting_envelope)

    decision = await wait_for_approval_decision(
        tenant_id=operator.tenant_id,
        approval_request_id=approval_request_id,
        timeout_seconds=timeout_seconds,
    )

    if decision == "approved":
        return await _resume_approved_or_already_resumed(
            operator=operator,
            call_arguments=call_arguments,
            awaiting_envelope=awaiting_envelope,
            approval_request_id=approval_request_id,
        )

    if decision in ("rejected", "expired", "withdrawn"):
        _log.info(
            f"approval_wait_{decision}_surfaced_to_agent",
            approval_request_id=str(approval_request_id),
            tenant_id=str(operator.tenant_id),
            op_id=awaiting_envelope.get("op_id"),
        )
        build = {
            "rejected": _build_rejected_envelope,
            "expired": _build_expired_envelope,
            "withdrawn": _build_withdrawn_envelope,
        }[decision]
        return build(original_envelope=awaiting_envelope, approval_request_id=approval_request_id)

    # decision == "timeout"
    return _build_awaiting_approval_timeout_envelope(
        original_envelope=awaiting_envelope,
        approval_request_id=approval_request_id,
        timeout_seconds=timeout_seconds,
    )
