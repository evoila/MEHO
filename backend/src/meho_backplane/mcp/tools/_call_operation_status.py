# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An MCP caller reads the state of its own approval request (``MCP_OWN_REQUEST_STATUS``).

A call that waits for approval answers ``awaiting_approval`` with an
``extras.approval_request_id``. On the working surface there was no way to
follow that request. This module adds one:

``call_operation(connector_id, op_id, approval_request_id)``

* Only with the switch ``MCP_OWN_REQUEST_STATUS`` on (off by default). With
  it off, :func:`status_for_settings` leaves the input and its text out of
  ``call_operation``, so the input check refuses it.
* Only ``connector_id``, ``op_id`` and ``approval_request_id`` may be sent.
  Any other input is refused as bad input (``-32602``). This is the first
  check of this module, so the request is not read for the answer and no
  audit row is written.
* The call runs nothing and makes no new request. It only reads.
* The checks run in this order. Each refusal writes one audit row (path
  ``approval.status``, with an ``outcome``) and no ``approval.result`` row:

  1. the request is the caller's own, in its tenant, and was asked under
     the same MCP tool profile with a connector list as this session
     (:func:`request_visible_to_profile`). Another person, another tenant,
     another profile and an unknown id all get the same answer,
     ``approval_request_not_found``. The audit row of that refusal is the
     caller's own and is not linked to any request;
  2. under an agent's connector list, the request's connector and target are
     inside the list, else ``connector_not_allowed``;
  3. ``connector_id`` and ``op_id`` are the ones of the request, else
     ``request_wrong_operation``. For a request made by a step of a
     multi-step operation, they are the step's, not the operation's;
  4. the request is not stored with ``reveal_secret``. Such a request runs
     only on its value page in the web console
     (:mod:`meho_backplane.operations.approved_reveal`), so the call is
     refused with the reason code and the text of
     :func:`~meho_backplane.operations.reveal_console_only.reveal_refusal`:
     ``reveal_console_only`` with the fixed sentence and the console
     address, or the agent refusal for an agent. This holds in every state
     of the request: it still waits, it is approved, the approval is used,
     it is rejected, expired or withdrawn. The answer holds no value, no
     result and no state of the request. Nothing runs and nothing is used
     up.

* A read that passes the checks writes one ``approval.result`` audit row, as
  ``GET /api/v1/approvals/{id}/result`` does.

The answer by state, for a request that is not stored with ``reveal_secret``:

* waiting: the same ``awaiting_approval`` answer the first call got, with its
  ``audit_id`` and its note about a change of rights;
* approved, not run yet or running: ``status="pending"`` with
  ``extras.result_state`` of ``not_started`` or ``started``;
* approved and run: the stored result of the run (the same envelope the REST
  read gives), with ``extras.result_state`` and
  ``extras.approval_request_id`` added. ``result_state`` is ``executed``,
  ``failed`` or ``uncertain``: with ``uncertain`` MEHO does not know whether
  the change happened, and it never runs it again. A stored result that is
  not an operation result gives ``status="error"`` with
  ``extras.error_code="approval_result_unreadable"``,
  ``extras.result_state="uncertain"`` and ``extras.retry=False``: the
  operation may have run, so the call must not be sent again. The read
  writes one more audit row.
  An ``ok`` answer over the response
  size limit is trimmed by ``bound_complete_response``: the status and the
  ``audit_id`` stay, and ``delivery`` says what was left out;
* rejected, expired or withdrawn: ``status="denied"`` with an
  ``extras.error_code`` that names the state.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

from pydantic import ValidationError

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus, AuditEventClass
from meho_backplane.mcp.audit import write_mcp_audit_row
from meho_backplane.mcp.profiles import TOOL_PROFILES
from meho_backplane.mcp.registry import ToolDefinition
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp_profile_config import is_profile_name
from meho_backplane.operations._errors import result_awaiting_approval
from meho_backplane.operations._target_connector_limit import stored_request_outside_limit
from meho_backplane.operations.approval_queue import (
    EXPIRED_REASON_MESSAGES,
    ApprovalExpiredReason,
    ApprovalNotFoundError,
    ApprovalResultState,
    ResultAccessForbiddenError,
    _write_audit_row,
    approval_expired_reason,
    approval_result_state,
    get_request,
    read_approval_result,
    requester_of,
    rights_change_note,
)
from meho_backplane.operations.approved_reveal import (
    is_secret_reveal,
    runs_when_called_again,
    waits_for_requester,
)
from meho_backplane.operations.delivery_budget import bound_complete_response
from meho_backplane.operations.deny_reasons import CONNECTOR_NOT_ALLOWED
from meho_backplane.operations.requester_run_text import mcp_step
from meho_backplane.operations.reveal_console_only import reveal_refusal
from meho_backplane.operations.secondary_target_policy import MCP_PROFILE_KEY
from meho_backplane.settings import get_settings
from meho_backplane.untrusted_text import with_data_notice

__all__ = [
    "APPROVAL_REQUEST_ID",
    "read_own_request_over_mcp",
    "request_visible_to_profile",
    "status_for_settings",
]

#: The ``call_operation`` input that names the caller's own approval request.
APPROVAL_REQUEST_ID: Final[str] = "approval_request_id"

#: The path of the audit row of a refused read.
_REFUSAL_PATH: Final[str] = "approval.status"
_NOT_FOUND_STATUS_CODE: Final[int] = 404
_REFUSED_STATUS_CODE: Final[int] = 409
_UNREADABLE_STATUS_CODE: Final[int] = 422

_NOT_FOUND: Final[str] = "approval_request_not_found"
_WRONG_OPERATION: Final[str] = "request_wrong_operation"
_RESULT_UNREADABLE: Final[str] = "approval_result_unreadable"

_UNREADABLE_MESSAGE: Final[str] = (
    "The request was approved and the operation may have run. MEHO cannot read "
    "its stored result. Do not send this call again. Ask a person to look at the "
    "request in the console."
)

#: The only inputs a status read may send.
_STATUS_INPUTS: Final[frozenset[str]] = frozenset({"connector_id", "op_id", APPROVAL_REQUEST_ID})

#: The one answer for a request that is not the caller's, not in the tenant, or unknown.
_NOT_FOUND_MESSAGE: Final[str] = "You have no approval request with this id."

_ASK_AGAIN: Final[str] = "Ask again if the change is still needed."

_DENIED_MESSAGES: Final[dict[str, str]] = {
    ApprovalRequestStatus.REJECTED.value: (
        f"A person rejected the request. Nothing ran. {_ASK_AGAIN}"
    ),
    ApprovalRequestStatus.WITHDRAWN.value: (
        f"The request was taken back. Nothing ran. {_ASK_AGAIN}"
    ),
}

_PROPERTY_TEXT: Final[str] = (
    "To follow your own approval request: its `extras.approval_request_id`. "
    "Send only `connector_id`, `op_id` and this. MEHO runs nothing and makes "
    "no new request. It answers with the state of the request."
)

_TOOL_TEXT: Final[str] = (
    "\n\nA call that waits for approval gives `extras.approval_request_id`. To "
    "see the state of that request, call again with the same `connector_id` and "
    "`op_id` and `approval_request_id`. Nothing runs. This works only for your "
    "own requests."
)


def status_for_settings(definition: ToolDefinition) -> ToolDefinition:
    """Return ``call_operation`` with the status input and its text while the switch is on.

    With ``MCP_OWN_REQUEST_STATUS`` off, *definition* comes back unchanged.
    """
    if not get_settings().mcp_own_request_status:
        return definition
    schema = definition.inputSchema
    properties = {
        **schema.get("properties", {}),
        APPROVAL_REQUEST_ID: {"type": "string", "format": "uuid", "description": _PROPERTY_TEXT},
    }
    return definition.model_copy(
        update={
            "description": definition.description + _TOOL_TEXT,
            "inputSchema": {**schema, "properties": properties},
        }
    )


class _UnreadableResultError(Exception):
    """The stored result of an approved request is not an operation result."""


def _denied(op_id: str, request_id: uuid.UUID, error_code: str, message: str) -> dict[str, Any]:
    """An answer with no state of a request: nothing ran, nothing was read."""
    return with_data_notice(
        OperationResult(
            status="denied",
            op_id=op_id,
            error=f"{error_code}: {message}",
            duration_ms=0.0,
            extras={"error_code": error_code, "approval_request_id": str(request_id)},
        ).model_dump(mode="json")
    )


def _unreadable(op_id: str, request_id: uuid.UUID) -> dict[str, Any]:
    """The answer for an approved request whose stored result cannot be read.

    The operation may have run, so this is ``error`` with an ``uncertain``
    result, not ``denied``: ``denied`` means that nothing ran.
    """
    return with_data_notice(
        OperationResult(
            status="error",
            op_id=op_id,
            error=f"{_RESULT_UNREADABLE}: {_UNREADABLE_MESSAGE}",
            duration_ms=0.0,
            extras={
                "error_code": _RESULT_UNREADABLE,
                "approval_request_id": str(request_id),
                "approval_status": ApprovalRequestStatus.APPROVED.value,
                "result_state": ApprovalResultState.UNCERTAIN.value,
                "retry": False,
            },
        ).model_dump(mode="json")
    )


def _parse_request_id(raw: Any) -> uuid.UUID:
    try:
        return uuid.UUID(str(raw))
    except ValueError as exc:
        raise McpInvalidParamsError(
            "`approval_request_id` must be a UUID",
            data={"reason": "approval_request_id_not_uuid"},
        ) from exc


def request_visible_to_profile(operator: Operator, request: ApprovalRequest) -> bool:
    """Whether a session of *operator*'s MCP tool profile may read *request*.

    The same rule as an async run and a stored result (#6099): a request
    asked under a profile with a connector list is known only to a session
    of that profile. A request asked under another profile, under no
    profile, or with no recorded profile (made before the profile was
    recorded) is unknown to such a session. A session without such a
    profile reads every request that is not kept for one.

    With ``MCP_PROFILE_CONNECTOR_LISTS`` on, the check fails closed:

    * a request keeps the profile it was asked under, also when the install
      no longer has that profile, so removing a profile never opens its
      requests to other sessions;
    * a recorded value that cannot be a profile name (a number, an empty
      text) is readable by no session;
    * a session of a profile the install does not know reads nothing.
    """
    settings = get_settings()
    if not settings.mcp_profile_connector_lists:
        return True
    caller = operator.mcp_tool_profile
    known = caller is None or caller in TOOL_PROFILES or caller in settings.mcp_connector_profiles
    if not known:
        return False
    record = requester_of(request).subject
    recorded = record.get(MCP_PROFILE_KEY) if record is not None else None
    if recorded is not None and not is_profile_name(recorded):
        return False
    return _scope(recorded) == _scope(caller)


def _scope(profile: str | None) -> str | None:
    """The profile a request is kept for: ``None`` for no profile and a built-in one."""
    return None if profile is None or profile in TOOL_PROFILES else profile


async def _owned_request(operator: Operator, request_id: uuid.UUID) -> ApprovalRequest | None:
    """The request when the caller owns it in its tenant and profile, else ``None``.

    Writes no audit row.
    """
    try:
        async with get_sessionmaker()() as session:
            row = await get_request(session, tenant_id=operator.tenant_id, request_id=request_id)
    except ApprovalNotFoundError:
        return None
    if row.principal_sub != operator.sub or not request_visible_to_profile(operator, row):
        return None
    return row


async def _audit_refusal(
    operator: Operator, request: ApprovalRequest, outcome: str, status_code: int
) -> None:
    """Write the audit row of a refused read of *request*, linked to it.

    The row names the session of this read, not the session that made the
    request. Its parent is still the request's ``approval.request`` row.
    """
    async with get_sessionmaker()() as session:
        await _write_audit_row(
            session,
            audit_id=uuid.uuid4(),
            event_class=AuditEventClass.POLICY_DECISION,
            operator=operator,
            request=request,
            path=_REFUSAL_PATH,
            status_code=status_code,
            duration_ms=0.0,
            extra_payload={"outcome": outcome},
            caller_session=True,
        )
        await session.commit()


async def _not_found(operator: Operator, op_id: str, request_id: uuid.UUID) -> dict[str, Any]:
    """The one "not found" answer, with one audit row of the caller's own.

    No request row exists for the caller, so the row is linked to none: it
    is in the caller's tenant, names the caller, and holds only the outcome
    and the id the caller asked for. A request of another person or tenant
    gets nothing in its own history.
    """
    await write_mcp_audit_row(
        event_class=AuditEventClass.POLICY_DECISION,
        operator=operator,
        method="APPROVAL",
        path=_REFUSAL_PATH,
        status_code=_NOT_FOUND_STATUS_CODE,
        duration_ms=0.0,
        payload={"outcome": _NOT_FOUND, "asked_request_id": str(request_id)},
        audit_query=False,
    )
    return _denied(op_id, request_id, _NOT_FOUND, _NOT_FOUND_MESSAGE)


async def _answer_for(row: ApprovalRequest) -> dict[str, Any]:
    """The answer for the state of *row*."""
    request_id = row.id
    if row.status == ApprovalRequestStatus.PENDING.value:
        # The same answer as the first call: its audit row and its note.
        return with_data_notice(
            result_awaiting_approval(
                row.op_id,
                request_id,
                0.0,
                audit_id=row.request_audit_id,
                note=await rights_change_note(row),
            ).model_dump(mode="json")
        )
    if row.status == ApprovalRequestStatus.APPROVED.value:
        return _approved_answer(row)
    if row.status == ApprovalRequestStatus.EXPIRED.value:
        reason = approval_expired_reason(row) or ApprovalExpiredReason.DEADLINE_PASSED
        message = EXPIRED_REASON_MESSAGES[reason]
    else:
        message = _DENIED_MESSAGES[row.status]
    return _denied(row.op_id, request_id, f"approval_request_{row.status}", message)


def _stored_result_answer(envelope: dict[str, Any], extras: dict[str, Any]) -> dict[str, Any]:
    """The stored result with the approval fields added, inside the response size limit.

    The added fields make the stored result larger, so the limit is checked
    on the answer that is sent. The limiter also counts ``data_notice``.
    The stored result is checked as it is stored, before the fields are
    added, so a wrong field in it is never hidden by the added ones.
    """
    try:
        stored = OperationResult.model_validate(envelope)
    except ValidationError as exc:
        raise _UnreadableResultError from exc
    stored = OperationResult.model_validate({**envelope, "extras": {**stored.extras, **extras}})
    bounded = bound_complete_response(
        stored, get_settings().result_complete_response_wire_max_bytes
    )
    return with_data_notice(bounded.model_dump(mode="json"))


def _approved_answer(row: ApprovalRequest) -> dict[str, Any]:
    if row.resume_result is not None and not isinstance(row.resume_result, dict):
        raise _UnreadableResultError
    state = approval_result_state(row)
    assert state is not None  # the row is approved
    extras: dict[str, Any] = {
        "approval_request_id": str(row.id),
        "approval_status": ApprovalRequestStatus.APPROVED.value,
        "result_state": state.value,
    }
    envelope = row.resume_result
    if envelope is not None:
        return _stored_result_answer(envelope, extras)
    if waits_for_requester(row) and row.resumed_at is not None:
        # The one who asked used the approval, and the run has stored no
        # result yet. A run that ended with no outcome stores one
        # (``run_ended_without_outcome``), so this is a run that goes on.
        next_step = (
            "Approved. The one who asked used the approval, and the operation "
            "is running. Only they get the answer."
        )
    elif runs_when_called_again(row):
        next_step = f"Approved. The operation did not run. {mcp_step(row.id)}"
    else:
        next_step = "Approved. The operation is running. Call again later to read the result."
    return with_data_notice(
        OperationResult(
            status="pending",
            op_id=row.op_id,
            error=None,
            duration_ms=0.0,
            extras={**extras, "next_step": next_step},
        ).model_dump(mode="json")
    )


async def read_own_request_over_mcp(
    operator: Operator, arguments: dict[str, Any]
) -> dict[str, Any]:
    """Answer with the state of the caller's own approval request. Nothing runs.

    The caller's own request stored with ``reveal_secret`` gets no state:
    the call is refused, in every state of the request.
    """
    if not get_settings().mcp_own_request_status:
        raise McpInvalidParamsError(
            "`approval_request_id` is not an input of call_operation here",
            data={"reason": "own_request_status_off"},
        )
    extra = sorted(set(arguments) - _STATUS_INPUTS)
    if extra:
        raise McpInvalidParamsError(
            "with `approval_request_id` send only `connector_id` and `op_id`; "
            f"remove: {', '.join(extra)}",
            data={"reason": "own_request_status_extra_inputs", "inputs": extra},
        )
    request_id = _parse_request_id(arguments[APPROVAL_REQUEST_ID])
    connector_id = str(arguments.get("connector_id", ""))
    op_id = str(arguments.get("op_id", ""))
    owned = await _owned_request(operator, request_id)
    if owned is None:
        return await _not_found(operator, op_id, request_id)
    # Before the wrong-operation check: that answer names the request's
    # connector, and a refusal under a list names no connector outside it.
    if await stored_request_outside_limit(operator, owned):
        await _audit_refusal(operator, owned, CONNECTOR_NOT_ALLOWED, _REFUSED_STATUS_CODE)
        return _denied(
            op_id,
            request_id,
            CONNECTOR_NOT_ALLOWED,
            "The request is not for a target of this agent's allowed connectors.",
        )
    if owned.connector_id != connector_id or owned.op_id != op_id:
        await _audit_refusal(operator, owned, _WRONG_OPERATION, _REFUSED_STATUS_CODE)
        return _denied(
            op_id,
            request_id,
            _WRONG_OPERATION,
            f"The request is for `{owned.op_id}` on `{owned.connector_id}`. Send those.",
        )
    if is_secret_reveal(owned):
        # It runs once, on its value page in the web console. The answer is
        # the same in every state of the request and tells none of it.
        error_code, message = reveal_refusal(operator)
        await _audit_refusal(operator, owned, error_code, _REFUSED_STATUS_CODE)
        return _denied(op_id, request_id, error_code, message)
    try:
        async with get_sessionmaker()() as session:
            row = await read_approval_result(session, operator=operator, request_id=request_id)
            await session.commit()
    except (ApprovalNotFoundError, ResultAccessForbiddenError):
        return await _not_found(operator, op_id, request_id)
    try:
        return await _answer_for(row)
    except _UnreadableResultError:
        await _audit_refusal(operator, row, _RESULT_UNREADABLE, _UNREADABLE_STATUS_CODE)
        return _unreadable(row.op_id, request_id)
