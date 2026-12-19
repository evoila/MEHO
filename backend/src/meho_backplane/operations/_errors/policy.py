# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Results for a call the policy stops, and for audit rows that fail.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

from typing import Any, Final

from meho_backplane.connectors import OperationResult
from meho_backplane.operations.deny_reasons import (
    AGENT_NO_GRANT,
    AGENT_STEPS_NOT_DECLARED,
    INSUFFICIENT_ROLE,
    READ_SCOPE_DENIED,
    deny_reason_code,
    is_agent_no_grant,
)

#: Stable error code for a service-principal read refused by its read
#: scope (#4992). The policy gate starts the deny reason with this code
#: and a colon; :func:`result_denied` then reports it as ``error_code``.
READ_SCOPE_DENIED_CODE: Final[str] = READ_SCOPE_DENIED


def result_denied(
    op_id: str, reason: str, duration_ms: float, *, reason_code: str | None = None
) -> OperationResult:
    """Policy gate denied the call.

    Returned when the effective verdict is
    :attr:`~meho_backplane.db.models.PermissionVerdict.DENY` — either
    because the op is ``dangerous`` and no explicit grant overrides it,
    or because an explicit ``deny`` row was found, or because the
    principal's role ceiling forced the verdict to ``deny`` (for an
    agent principal), or because a service principal's read scope does
    not cover the call's target (#4992).

    The ``reason`` string is agent-readable: it names the verdict
    source and any ceilings that were applied so an agent can diagnose
    the refusal without human intervention. ``error_code`` is ``denied``,
    or :data:`READ_SCOPE_DENIED_CODE` when the reason starts with that
    code (the gate's stable marker for a read-scope refusal), or
    ``agent_no_grant`` when an agent has no grant (#6189), or
    ``agent_steps_not_declared`` when an agent calls a multi-step operation
    whose steps are not declared (#6298), or
    ``insufficient_role`` when a caller with the Reader role asks for a
    change.

    ``reason_code`` says which rule refused the call
    (:mod:`~meho_backplane.operations.deny_reasons`). When the caller does
    not give one, it is worked out from *reason*. The dispatcher stores the
    extras on the audit row of the refusal, so the row keeps the code and
    the text too.
    """
    error_code = "denied"
    if reason.startswith(f"{READ_SCOPE_DENIED_CODE}:"):
        error_code = READ_SCOPE_DENIED_CODE
    elif is_agent_no_grant(reason):
        error_code = AGENT_NO_GRANT
    elif reason.startswith(f"{AGENT_STEPS_NOT_DECLARED}:"):
        error_code = AGENT_STEPS_NOT_DECLARED
    elif reason.startswith(f"{INSUFFICIENT_ROLE}:"):
        error_code = INSUFFICIENT_ROLE
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: {reason}",
        duration_ms=duration_ms,
        extras={
            "error_code": error_code,
            "reason_code": reason_code or deny_reason_code(reason),
            "reason": reason,
        },
    )


def result_rate_limited(
    op_id: str,
    *,
    kind: str,
    limit: int,
    retry_after_seconds: int,
    duration_ms: float,
) -> OperationResult:
    """Dispatch rejected by a per-principal / per-tenant limit (#3500).

    Returned before the op executes when the caller is over its
    per-minute dispatch rate limit (``kind='rate'``) or its concurrent-op
    cap (``kind='concurrency'``). No vendor traffic occurs; the rejection
    is audited synchronously with ``result_status='rate_limited'``.

    The structured envelope carries ``retry_after_seconds`` so an agent
    can back off intelligently, and ``status_code_for_result`` maps the
    status to a synthetic ``429`` on the audit row. The status is a
    distinct ``rate_limited`` (not ``denied``/``error``) so consumers and
    the audit ledger can tell an abuse-control rejection from a policy
    denial or a connector error.
    """
    if kind == "rate":
        reason = f"rate limit exceeded: {limit} dispatches per minute for this principal"
    else:
        reason = f"concurrent-op cap exceeded: {limit} in-flight dispatches for this principal"
    return OperationResult(
        status="rate_limited",
        op_id=op_id,
        error=f"rate_limited: {reason}; retry after {retry_after_seconds}s",
        duration_ms=duration_ms,
        extras={
            "error_code": "rate_limited",
            "kind": kind,
            "limit": limit,
            "retry_after_seconds": retry_after_seconds,
            "reason": reason,
        },
    )


def result_receipt_too_large(
    op_id: str, receipt_bytes: int, max_bytes: int, duration_ms: float
) -> OperationResult:
    """The receipt of a completed run could not be delivered, so the call is refused.

    #3641. A completed ``call_operation`` must always deliver its receipt
    (``status``, ``op_id``, ``audit_id``, ``delivery`` and the remediation
    text) inside ``RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES``. The receipt
    grows with the ``op_id``, so an unusually long one (or one with many
    non-ASCII characters, which the text block escapes twice) can push it
    over the ceiling. ``refuse_undeliverable_receipt`` in
    :mod:`meho_backplane.operations.delivery_budget` measures the widest
    receipt for the ``op_id`` before dispatch and returns this envelope
    instead of running the operation. Nothing ran, so the caller may call
    again once the ``op_id`` or the ceiling changes.

    The ``op_id`` is not repeated in the message: it already rides the
    envelope's ``op_id`` field, and repeating a very long id would only
    make the refusal larger.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"receipt_too_large: the receipt for this op_id ({len(op_id)} characters) "
            f"would take {receipt_bytes} bytes on the wire; the delivery limit is "
            f"{max_bytes} bytes. The operation did not run. Check the op_id with "
            "search_operations. If it is correct, an operator must raise "
            "RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES. See docs/codebase/mcp.md, "
            '"Response wire ceiling".'
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "receipt_too_large",
            "receipt_bytes": receipt_bytes,
            "delivery_max_bytes": max_bytes,
            "remediation": (
                "The operation did not run, so it is safe to call again. Check the "
                "op_id with search_operations; if it is correct, an operator must "
                "raise RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES."
            ),
        },
    )


def result_audit_commit_failed(
    op_id: str,
    duration_ms: float,
    *,
    approval_request_id: str | None = None,
    not_started: bool = False,
) -> OperationResult:
    """The handler finished, but its audit record could not be saved.

    An operation does not return success unless its audit row commits
    (CLAUDE.md postulate 7 / v0.1-spec §6). This applies to every completed
    handler: safe reads, writes, and approved runs, and to a multi-step
    operation that stopped because a step waits for approval or was denied
    (#4275). When the commit fails after the handler returned, MEHO cannot
    prove what happened, so:

    * ``status`` is ``error``, but the error is not a connector error -- the
      connector call itself worked.
    * ``extras.execution_outcome`` is ``uncertain``: the vendor may already
      hold the change.
    * ``extras.retry`` is ``False``: running it again could repeat a change.
    * ``audit_id`` stays ``None``: there is no committed record to point at.

    *approval_request_id* is set when the run stopped because a step waits
    for approval. That request was saved before the row and still waits, so
    the caller keeps its id under ``extras.approval_request_id``.

    *not_started* is set for a refusal that ran nothing, such as a refused
    ``reveal_secret`` call: the refusal leaves only after its audit row is
    saved. Then ``extras.execution_outcome`` is ``not_started`` and
    ``extras.retry`` is ``True``, and the answer says the operation did not
    run. It has no refusal text.
    """
    if not_started:
        text = (
            "MEHO could not save the audit record of this call. "
            "The operation did not run. It is safe to send the call once more."
        )
        return OperationResult(
            status="error",
            op_id=op_id,
            error=f"audit_commit_failed: {text}",
            duration_ms=duration_ms,
            extras={
                "error_code": "audit_commit_failed",
                "execution_outcome": "not_started",
                "retry": True,
                "remediation": text,
            },
        )
    remediation = (
        "The operation may have changed the target. Do not run it again. "
        "Check the target's current state, and ask an operator to check "
        "the audit database."
    )
    extras: dict[str, Any] = {
        "error_code": "audit_commit_failed",
        "execution_outcome": "uncertain",
        "retry": False,
    }
    if approval_request_id is not None:
        extras["approval_request_id"] = approval_request_id
        remediation += (
            f" A step of this run waits for approval (request {approval_request_id}); "
            "that request is saved. Check the approval queue before you do anything else."
        )
    extras["remediation"] = remediation
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            "audit_commit_failed: the operation ran, but MEHO could not save its "
            "audit record. Do not run it again."
        ),
        duration_ms=duration_ms,
        extras=extras,
    )


def result_audit_row_invalid(
    op_id: str,
    field: str,
    reason: str,
    duration_ms: float,
) -> OperationResult:
    """The audit row of this call could not be stored, so the call was not sent.

    MEHO checks the values of the audit row before it sends a call to the
    target (:func:`~meho_backplane.operations.audit_row_precheck.audit_row_problem`).
    When one value can never be stored, the call is refused here: nothing
    went to the target and no approval request was made. *field* names the
    value, never its content. Compare ``audit_commit_failed``: there the call
    ran and the outcome is unknown.
    """
    remediation = f"Nothing was sent to the target. Fix the value of {field} and call again."
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"audit_row_invalid: the audit record of this call could not be saved "
            f"because {field} {reason}. The operation did not run."
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "audit_row_invalid",
            "field": field,
            "reason": reason,
            "execution_outcome": "not_started",
            "remediation": remediation,
        },
    )
