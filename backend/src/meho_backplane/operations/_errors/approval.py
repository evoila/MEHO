# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Results of approvals and resumed runs: parked calls, changed targets,
and composite resumes.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

import uuid
from typing import Any, Final, Literal

from meho_backplane.auth.tenant_admins import LOGIN_REALM_APPROVER, LOGIN_REALM_APPROVER_BASE
from meho_backplane.connectors import OperationResult, ResultHandle
from meho_backplane.operations._errors.common import _UPSTREAM_MESSAGE_CAP, _sanitize_free_text


def result_composite_resume_step_outcome_unknown(
    *,
    composite_op_id: str,
    step_op_id: str,
    duration_ms: float,
    waiting_op_id: str | None = None,
) -> OperationResult:
    """Stop of a composite's run after an approval at a step whose end is not known.

    Returned when the run after an approval reaches a step that the earlier
    run started but MEHO has no stored end or result for
    (:mod:`~meho_backplane.operations.composite_steps`): a step checked only
    by :func:`~meho_backplane.operations.composite.enforce_subop_policy`,
    whose own call MEHO does not see, a step that raised, or a step whose
    result could not be kept. MEHO does not know if the step's change
    happened, so it does not send it again and the run stops here.

    With *waiting_op_id*, the step *waiting_op_id* was about to wait for
    approval while the step *step_op_id* of the same run has no stored end.
    The run after that approval could only stop at *step_op_id*, so MEHO asks
    no person and stops at once.
    """
    if waiting_op_id is None:
        error = (
            f"composite_resume_step_outcome_unknown: the run of {composite_op_id!r} after "
            f"the approval reached the step {step_op_id!r}, which the earlier run started; "
            "MEHO has no stored end for it, so it did not send it again and the run stopped"
        )
    else:
        error = (
            f"composite_resume_step_outcome_unknown: the step {waiting_op_id!r} of "
            f"{composite_op_id!r} needs approval, but MEHO has no stored end for the earlier "
            f"step {step_op_id!r}; the run after an approval would stop there, so MEHO asked "
            "for no approval and the run stopped"
        )
    return OperationResult(
        status="error",
        op_id=composite_op_id,
        error=error,
        duration_ms=duration_ms,
        extras={
            "error_code": "composite_resume_step_outcome_unknown",
            "composite_op_id": composite_op_id,
            "blocked_op_id": step_op_id,
            "execution_outcome": "uncertain",
            "retry": False,
            "remediation": (
                f"Check on the target whether the step {step_op_id!r} made its change, "
                "then finish the work by hand or start a new run."
            ),
        },
    )


def result_composite_resume_read_not_sent(
    *,
    composite_op_id: str,
    step_op_id: str,
    duration_ms: float,
    waiting_op_id: str | None = None,
) -> OperationResult:
    """Stop of a composite's run at a step that reads a credential.

    A run after an approval sends a credential read of the earlier run again
    only when the read is on the short list of reads that change nothing and
    its policy lets it go ahead with no person
    (:mod:`~meho_backplane.operations.composite_steps`). Returned when the
    read is not on that list, when its policy now says something else (it
    must wait, or it is denied), or when a person approved the read in the
    earlier run. MEHO does not send the read, and the run stops here.

    With *waiting_op_id*, the step *waiting_op_id* was about to wait for
    approval after such a read *step_op_id*. The run after that approval
    would stop at the read, so MEHO asks no person and stops at once.
    """
    if waiting_op_id is None:
        error = (
            f"composite_resume_read_not_sent: the run of {composite_op_id!r} after the "
            f"approval reached the step {step_op_id!r}, which reads a credential; MEHO sends "
            "such a read again only when it changes nothing and its policy lets it go ahead "
            "with no person, so it did not send it and the run stopped"
        )
    else:
        error = (
            f"composite_resume_read_not_sent: the step {waiting_op_id!r} of "
            f"{composite_op_id!r} needs approval, but the earlier step {step_op_id!r} reads a "
            "credential that the run after an approval would not send again (a person "
            "approved it, or it may change something), so MEHO asked for no approval and "
            "the run stopped"
        )
    return OperationResult(
        status="error",
        op_id=composite_op_id,
        error=error,
        duration_ms=duration_ms,
        extras={
            "error_code": "composite_resume_read_not_sent",
            "composite_op_id": composite_op_id,
            "blocked_op_id": step_op_id,
            "retry": False,
            "remediation": (
                f"Check what the steps before {step_op_id!r} changed, then start a new run "
                f"of {composite_op_id!r} or finish the work by hand."
            ),
        },
    )


def result_composite_resume_state_missing(*, op_id: str, duration_ms: float) -> OperationResult:
    """Refusal of a sub-op marked ``after_main_effect`` that saved no resume state (#4217).

    Returned by
    :func:`~meho_backplane.operations.composite.enforce_subop_policy`. Such a
    step tells the seam that its resume continues at this step, but without
    saved state the composite can only start again from the beginning and
    repeat its earlier writes. This is a bug in the composite, so the write
    does not run and does not wait for approval.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"composite_resume_state_missing: sub-op {op_id!r} is marked "
            "after_main_effect but saved no resume state; it did not run and does "
            "not wait for approval, because an approval could repeat earlier writes"
        ),
        duration_ms=duration_ms,
        extras={"error_code": "composite_resume_state_missing", "blocked_op_id": op_id},
    )


def result_composite_resume_repeats_write(
    *,
    composite_op_id: str,
    approved_op_id: str,
    blocked_op_id: str,
    duration_ms: float,
) -> OperationResult:
    """Refusal of an earlier step during a resume that must skip it.

    Returned while a composite's run after an approval has not reached the
    approved step yet. Every step before it is a step the earlier run did:
    it comes back from the stored steps
    (:mod:`~meho_backplane.operations.composite_steps`). A governed step
    that is not among them, and is not itself ``after_main_effect``, is not
    one the approver's run may add, so it is refused before it runs,
    whatever the policy verdict. A ``dispatch_child`` step is refused the
    same way, except while the approved step is ``after_main_effect``: such
    a composite continues at that step on its own.
    """
    return OperationResult(
        status="error",
        op_id=composite_op_id,
        error=(
            f"composite_resume_repeats_write: resuming composite {composite_op_id!r} "
            f"for the approved step {approved_op_id!r} reached the earlier step "
            f"{blocked_op_id!r}, which is not a stored step of the earlier run; it did not run"
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "composite_resume_repeats_write",
            "composite_op_id": composite_op_id,
            "approved_op_id": approved_op_id,
            "blocked_op_id": blocked_op_id,
        },
    )


def result_announce_required(op_id: str, remediation: str, duration_ms: float) -> OperationResult:
    """Opt-in announce gate rejected the call before execution (#3133).

    Returned when a tenant has enabled the announce gate
    (:mod:`meho_backplane.broadcast.announce_gate`) and a caller that is
    not a person dispatched a write-class op of ``caution`` safety or higher without an
    active announce claim covering it. A person never gets it (#3762).
    This is a policy rejection, **not** a NEEDS_APPROVAL path -- there is
    no durable approval row and no four-eyes queue; the caller
    self-remediates by announcing intent and retrying.

    The ``remediation`` string is agent-readable and names
    ``meho_broadcast_announce`` so an agent can resolve the refusal
    without human intervention. ``status`` is ``"denied"`` -- the same
    envelope shape as :func:`result_denied` -- with a distinct
    ``error_code`` so a caller can tell an announce-gate rejection from a
    policy-gate denial.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: {remediation}",
        duration_ms=duration_ms,
        extras={"error_code": "announce_required", "remediation": remediation},
    )


def result_preview_binding_required(op_id: str, reason: str, duration_ms: float) -> OperationResult:
    """Destructive-tier park refused: no bindable preview was presented (#3197).

    Decision requirement 2. A ``destructive`` op refuses to park unless a
    ``preview_operation`` of the identical ``(connector_id, op_id, target,
    params)`` was executed and its ``preview_hash`` is presented on the
    call. Returned when the caller presented no hash, or the op's preview
    is not resolvable (so there is no literal effect to bind). Fail-closed:
    the op is neither executed nor parked. ``status`` is ``"denied"`` with a
    distinct ``error_code`` so an agent can tell this from a policy denial
    and self-remediate by previewing first.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: {reason}",
        duration_ms=duration_ms,
        extras={"error_code": "preview_binding_required", "reason": reason},
    )


def result_park_check_refused(op_id: str, reason: str, duration_ms: float) -> OperationResult:
    """The op's check before the wait for approval refused the call.

    The op needs approval, and its registered check
    (:func:`~meho_backplane.operations._preview.run_park_check`) found a
    param that must not be stored in an approval request, for example a
    secret given as a plain value. MEHO stores no approval request and
    sends nothing to the vendor; the caller fixes the call and sends it
    again. Preview returns the same text. ``status`` is ``"denied"`` with a
    distinct ``error_code``. *reason* comes from the check and can name an
    exception class, so it goes through :func:`_sanitize_free_text`.
    """
    reason = _sanitize_free_text(reason)
    stop = "" if reason.endswith(".") else "."
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=(
            f"denied: {reason}{stop} MEHO does not store this call for approval; "
            "fix the call and send it again"
        ),
        duration_ms=duration_ms,
        extras={"error_code": "refused_before_approval", "reason": reason},
    )


def result_preview_hash_mismatch(op_id: str, duration_ms: float) -> OperationResult:
    """Destructive-tier park refused: presented preview hash did not match (#3197).

    Decision requirement 2, the tamper-evidence half. The dispatcher
    recomputed the authoritative preview hash for the exact
    ``(connector_id, op_id, target, params)`` being dispatched and it did
    not equal the caller-presented ``preview_hash`` — the params were
    swapped between preview and call, or a stale / forged hash was
    supplied. Fail-closed: neither executed nor parked.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=(
            "denied: preview_hash does not match the resolved request; the "
            "previewed and dispatched (connector_id, op_id, target, params) "
            "must be identical — re-run preview_operation and present its hash"
        ),
        duration_ms=duration_ms,
        extras={"error_code": "preview_hash_mismatch"},
    )


def result_blast_radius_required(op_id: str, reason: str, duration_ms: float) -> OperationResult:
    """Destructive-tier park refused: no blast-radius statement on the payload (#3197).

    Decision requirement 3. A ``destructive`` op cannot park with only the
    identifier-only default: its ``proposed_effect`` must carry a
    blast-radius block (object identity, enumerated child objects,
    irreversibility class) so the reviewer reads what dies *in the queue*.
    Returned when that block is absent or malformed. Fail-closed: the op is
    neither executed nor parked. ``reason`` names the missing field so the
    connector author can populate the op's preview builder.

    ``reason`` can carry a preview builder's exception text (a builder raises
    on purpose to refuse a delete, #3944), so it goes through
    :func:`_sanitize_free_text` like every other ``str(exc)`` a result
    builder emits.
    """
    reason = _sanitize_free_text(reason)
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: destructive op requires a blast-radius statement — {reason}",
        duration_ms=duration_ms,
        extras={"error_code": "blast_radius_required", "reason": reason},
    )


def result_awaiting_approval(
    op_id: str,
    approval_request_id: uuid.UUID,
    duration_ms: float,
    *,
    reused: bool = False,
    audit_id: uuid.UUID | None = None,
    note: str | None = None,
    already_approved: bool = False,
    reveal: bool = False,
) -> OperationResult:
    """Policy gate issued a ``needs-approval`` verdict; pending row created.

    G11.2-T4 (#817). The dispatcher calls this (for an agent principal,
    via the G11.2-T3 :attr:`~meho_backplane.db.models.PermissionVerdict.NEEDS_APPROVAL`
    verdict) after creating a durable
    :class:`~meho_backplane.db.models.ApprovalRequest` row for the call.
    The ``approval_request_id`` in ``extras`` is the UUID of the pending
    row; callers (the agent runtime, REST consumers) can poll or surface
    it so a human reviewer can approve or reject via
    ``POST /api/v1/approvals/{approval_request_id}/approve`` or ``…/reject``.

    The result's ``status`` is ``"awaiting_approval"`` -- distinct from
    ``"ok"`` (executed), ``"denied"`` (outright blocked), and ``"error"``
    (internal failure). Callers that string-match ``status`` must handle
    this value; callers that only handled ``"ok"`` / ``"error"`` /
    ``"denied"`` will treat it as an unrecognised status and surface it
    as a pending call, which is the correct semantics.

    *reused* (#3486) is ``True`` when an ``idempotency_key`` retry got an
    existing request back instead of a new one. It adds
    ``extras["approval_request_reused"] = True``; the key is absent
    otherwise, so a new park's envelope is unchanged.

    *audit_id* becomes the result's ``audit_id`` receipt. With
    ``APPROVAL_SAME_CALL_REUSE`` and ``APPROVAL_RETRY_OWN_AUDIT_ROW`` off, it
    is the committed ``approval.request`` audit row of the request (its
    ``request_audit_id``). When a call gets an existing request and the
    switch of its path is on, it is the call's own ``approval.reuse`` audit
    row. ``None`` when the caller has no row id.

    *note* (#6641) is a sentence the person must read about the wait, for
    example that a platform admin must approve a change of rights in MEHO's
    own login realm and MEHO found no other platform admin in the tenant
    (:func:`~meho_backplane.auth.tenant_admins.only_admin_note`). It
    is added to ``error`` and kept in ``extras["approval_note"]``; the key is
    absent without a note.

    *already_approved* is ``True`` when a retry with the same key got back a
    request that a person already approved. The ``error`` text then says
    that the request is already approved. A *note* leaves out the part
    :data:`~meho_backplane.auth.tenant_admins.LOGIN_REALM_APPROVER` (or its
    shorter form), which is about who must approve, and keeps the rest, in ``error`` and in
    ``extras["approval_note"]``. ``status`` and the ``extras`` keys stay the
    same.

    For an operation whose answer has a field only the caller gets, and a
    request without ``reveal_secret`` (*reveal*), the approval runs nothing:
    the one who asked runs it once. ``extras["requester_runs_once"]`` is
    ``True`` and ``extras["next_step"]`` names the REST field and the
    command line flag for it
    (:func:`~meho_backplane.operations.requester_run_text.rest_cli_step`).
    """
    extras: dict[str, Any] = {
        "error_code": "awaiting_approval",
        "approval_request_id": str(approval_request_id),
    }
    if reused:
        extras["approval_request_reused"] = True
    error = f"awaiting_approval: {op_id!r} requires approval before execution"
    if already_approved:
        error = f"awaiting_approval: the approval request {approval_request_id} is already approved"
        note = note and note.removeprefix(LOGIN_REALM_APPROVER).lstrip()
        note = note and note.removeprefix(LOGIN_REALM_APPROVER_BASE).lstrip()
    if note:
        extras["approval_note"] = note
        error = f"{error}. {note}"
    from meho_backplane.operations._secret_values import has_caller_only_fields
    from meho_backplane.operations.requester_run_text import (
        REQUESTER_RUNS_ONCE,
        rest_cli_step,
    )

    if has_caller_only_fields(op_id) and not reveal:
        extras[REQUESTER_RUNS_ONCE] = True
        extras["next_step"] = rest_cli_step(approval_request_id)
    return OperationResult(
        status="awaiting_approval",
        op_id=op_id,
        error=error,
        duration_ms=duration_ms,
        extras=extras,
        audit_id=audit_id,
    )


def result_idempotency_key_conflict(
    op_id: str,
    approval_request_id: uuid.UUID,
    duration_ms: float,
) -> OperationResult:
    """The ``idempotency_key`` is held by a live request for a different call (#3486).

    The same principal already has a ``pending`` or ``approved`` request
    with this key, but for another ``op_id`` / ``connector_id`` / target /
    params / ``preview_hash`` / ``work_ref``. Nothing is parked or run.
    ``extras["approval_request_id"]`` names the request that holds the key.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=(
            "denied: idempotency_key is already used by another approval request "
            "for a different call; send the identical call, or use a new key"
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "idempotency_key_conflict",
            "approval_request_id": str(approval_request_id),
        },
    )


def result_already_resumed(
    op_id: str,
    approval_request_id: uuid.UUID,
    duration_ms: float,
) -> OperationResult:
    """Another resumer already won the exactly-one-resumer claim (#2293).

    Task #2293 (Initiative #2286). Every dispatcher of an approved op --
    the in-process agent waiter (#1117), the shared
    :func:`~meho_backplane.operations.approval_queue.resume_dispatch_after_approval`
    operator path, any future resumer -- must first win the atomic claim
    (:func:`~meho_backplane.operations.approval_queue.claim_resume`: a
    conditional ``UPDATE ... WHERE resumed_at IS NULL``). This result is
    what a **loser** returns: the approved op is already executing /
    executed via the resumer that won the claim, so this caller must
    no-op rather than re-dispatch the write a second time.

    It is deliberately **not** an error and **not** ``denied`` -- the
    governance loop succeeded, just on the other surface. The distinct
    ``status="already_resumed"`` lets the approving surface (REST
    ``/approve`` / ``/decide`` ``dispatch_status``, the MCP ``dispatch``
    block) report "already executed" to the approver without surfacing a
    failure (AC #4). Callers that only handled ``"ok"`` treat it as an
    unrecognised terminal status, which is the correct benign semantics.
    :func:`status_code_for_result` maps it to ``200``.
    """
    return OperationResult(
        status="already_resumed",
        op_id=op_id,
        error=None,
        duration_ms=duration_ms,
        extras={
            "result_status": "already_resumed",
            "approval_request_id": str(approval_request_id),
        },
    )


def result_release_changed_while_waiting(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
    request_release: str | None,
    running_release: str,
) -> OperationResult:
    """An approved request from an older MEHO release was refused before it ran (#5030).

    A person approves one exact release of MEHO. When MEHO was updated
    after the request was made, the approval does not cover the new
    release, so the operation is not run and the vendor gets no call. The
    requester asks again under the running release. ``request_release`` is
    ``None`` for a request saved before MEHO recorded the release.
    """
    reason = (
        "MEHO was updated after this request was made, so the approval does "
        "not cover the running release. The operation did not run. Ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"release_changed_while_waiting: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "release_changed_while_waiting",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
            "request_release": request_release,
            "running_release": running_release,
        },
    )


def result_resume_params_unavailable(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
) -> OperationResult:
    """An approved request did not run: MEHO does not have its params (#6064).

    The approval surface sent no params, and the request row holds none
    MEHO can run with: there are none, or MEHO already replaced the secret
    values with a marker. Nothing was sent. The request ends as a failed
    run, so the requester can run it again and send the params with it.
    """
    reason = (
        "The request was approved, but MEHO does not have the settings it needs "
        "to run it. The operation did not run. The requester can run it again "
        "and send the settings with it, or ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"approval_resume_params_unavailable: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "approval_resume_params_unavailable",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
        },
    )


def result_target_changed_since_approval(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
    target_id: uuid.UUID | None,
) -> OperationResult:
    """An approved request did not run: its target's connection settings changed.

    The person approved the call against the target as it was when the
    request was made. Someone changed a connection field of that target
    (host, port, credentials path, TLS settings or extras) since then, so
    the approval does not cover the run. Nothing was sent. The requester
    asks again.
    """
    reason = (
        "The connection settings of the target changed after this request was "
        "made, so the approval does not cover the run. The operation did not run. "
        "Ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"target_changed_since_approval: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "target_changed_since_approval",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
            "target_id": str(target_id) if target_id is not None else None,
        },
    )


def result_target_gone_since_approval(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
    target_id: uuid.UUID,
) -> OperationResult:
    """An approved request did not run: its target no longer resolves.

    The request pinned a target by id. That target was deleted or revoked
    after the request was made, so the approval covers nothing that still
    exists. Nothing was sent. The requester asks again.
    """
    reason = (
        f"approved target {target_id} no longer resolves (deleted or revoked "
        "after the request was made), so the approval does not cover the run. "
        "The operation did not run. Ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"target_gone_since_approval: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "target_gone_since_approval",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
            "target_id": str(target_id),
        },
    )


#: The code of a refused run of a request that has no record of its target and its host.
TARGET_NOT_RECORDED_CODE: Final[str] = "target_not_recorded"


def result_target_not_recorded(op_id: str, *, approval_request_id: uuid.UUID) -> OperationResult:
    """An approved request did not run: it has no record of its target and its per-call host.

    A request records the target of its call and the per-call host when it
    is stored, and a step's request also the target of its parent. A request
    with no such record does not run. Nothing was sent. The requester sends
    a new request.
    """
    reason = (
        "This request has no record of its target and its per-call host, so the "
        "approval does not cover the run. The operation did not run. Send a new request."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"{TARGET_NOT_RECORDED_CODE}: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": TARGET_NOT_RECORDED_CODE,
            "reason": reason,
            "approval_request_id": str(approval_request_id),
        },
    )


def result_preview_changed_since_approval(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
) -> OperationResult:
    """An approved request did not run: its preview differs from the approved one.

    MEHO built the preview of the call again right before the run, and its
    hash is not the one the person approved (or the preview no longer
    builds). Nothing was sent. The requester asks again.
    """
    reason = (
        "The preview of this call is not the one that was approved. "
        "The operation did not run. Ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"preview_changed_since_approval: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "preview_changed_since_approval",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
        },
    )


def result_object_changed_since_approval(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
    reason: str,
) -> OperationResult:
    """An approved request did not run: its object is not the one on the approval card.

    Right before the run, MEHO built the approval card again against the
    live system. The object it found has another identity than the one the
    person approved, an object appeared where the card said there was none,
    or the card did not build (see
    :mod:`~meho_backplane.operations.approval_object_check`). Nothing was
    sent. The requester sends a new request.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"object_changed_since_approval: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "object_changed_since_approval",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
        },
    )


def result_composite_terminal_error(
    op_id: str,
    *,
    error_code: str,
    envelope: dict[str, Any] | None,
    error_summary: str,
    duration_ms: float,
    handle: ResultHandle | None = None,
    delivery: Literal["complete", "partial", "unavailable"] | None = None,
    remediation: str | None = None,
) -> OperationResult:
    """A composite handler's terminal-error envelope mapped to a dispatch error (#3809).

    A composite whose load-bearing sub-op fails **returns** a plain-dict
    envelope carrying an ``issues[]`` entry with ``severity == "error"`` (e.g.
    ``{"status": "create_error", "library_id": None, "issues": [...]}``) rather
    than raising. Before #3809 the dispatcher recorded any returned dict on the
    success path (``result_status='ok'`` / 200), so the failed mutation read as
    success in the audit log and in a parked-then-approved run's decision
    result. This builder turns that envelope into a first-class error:
    ``status="error"`` (→ a synthetic 500 via :func:`status_code_for_result`),
    ``extras.error_code`` set to the envelope's ``status`` sentinel (the caller's
    single ``extras.error_code`` switch covers this alongside every other
    dispatch error), and the already-redacted envelope preserved verbatim in
    ``result`` so the caller keeps the ``issues`` / upstream-error detail.

    *error_summary* is the ``"<sentinel>: <message>"`` line drawn from the first
    error-severity issue; it is Tier-1-redacted + length-capped here as a second
    line of defence even though the dispatcher's connector-boundary middleware
    already redacted the envelope's string leaves.

    *envelope* is the envelope **after** the dispatcher ran it through the
    result reducer (#4223): an oversized refusal (an ``ambiguous_parent``
    naming hundreds of candidate folder ids) arrives as the reducer's bounded
    summary with the full envelope behind *handle*, the same contract a
    success payload gets. ``None`` + ``delivery="unavailable"`` when the
    reducer failed — the operation stays an error and the unbounded envelope
    is not shipped inline.

    *remediation* is the ``guidance`` the envelope names, what to do next
    (#7623). It goes into ``extras["remediation"]``, the same key a raised
    error with its own next step sets (:func:`result_connector_error`). So
    the audit row of the run keeps it, and the caller reads it also when
    the envelope is behind *handle*.
    """
    extras: dict[str, Any] = {"error_code": error_code}
    if remediation:
        extras["remediation"] = _sanitize_free_text(remediation, cap=_UPSTREAM_MESSAGE_CAP)
    return OperationResult(
        status="error",
        op_id=op_id,
        result=envelope,
        error=_sanitize_free_text(error_summary),
        duration_ms=duration_ms,
        handle=handle,
        delivery=delivery,
        extras=extras,
    )
