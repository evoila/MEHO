# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The person who asked gets the value of an approved secret reveal.

A request with ``reveal_secret: true`` that waits for a second person's
approval follows one rule, for a read
(:mod:`meho_backplane.operations.credential_read`) and for an operation that
creates a credential (for example a token). The approval does not run the
operation. It is a one-time permission for the
person who asked:

* Approving runs nothing. Every approve surface goes through
  :func:`~meho_backplane.operations.approval_queue.resume_dispatch_after_approval`,
  which answers with :func:`result_waiting_for_requester` for such a request.
  So the answer to the approving person holds no secret value.
* The operation runs when the person who asked fetches the value
  (:func:`fetch_approved_reveal`) on the console's value page
  (``/ui/secret-values/{id}``), for every operation, and only after a
  fresh second sign-in (:mod:`meho_backplane.ui.routes.secret_values`).
  No other place fetches it: there is no REST route for it, and
  ``call_operation`` with ``approval_request_id`` on MCP is refused for
  such a request and uses up nothing. The
  texts of this module name only the value page. The value goes
  only to that person, in that one answer, and the answer says
  ``Cache-Control: no-store`` (:mod:`meho_backplane.no_store`).
* The fetch works once, and only within
  ``APPROVAL_REVEAL_FETCH_WINDOW_SECONDS`` (15 minutes by default) after the
  approval. The one-resumer claim makes the second fetch fail.
* The fetch is tied to the request: same person, same tenant, same
  operation and target, and the stored params must still match the stored
  hash.
* MEHO keeps no value. The run result stored on the request
  (``resume_result``) is the answer without its values
  (:func:`without_secret_values`). The audit row of the run stores
  fingerprints only, as for every reveal.

An operation whose answer has a field that only the caller gets
(:func:`~meho_backplane.operations._secret_values.register_caller_only_fields`,
for example the handoff of ``secret.handoff.export``), asked without
``reveal_secret``, uses the same core (:func:`run_once_for_requester`) with
one other entry (:func:`run_approved_call_for_requester`): approving runs
nothing, and the one who asked sends the same call once more with
``run_approved_request`` (``POST /api/v1/operations/call``,
``meho operation call --approval <id>``, or MCP ``call_operation`` with
``MCP_RUN_APPROVED_REQUEST`` on). A hosted agent run that still waits runs
it in its wait. It runs once, under the login of the one who asked, and the
whole answer goes only to them. Each try writes one
``approval.requester_run`` audit row that names the request. Every stored
copy of the answer holds the fixed mark in place of the caller-only field.
The stored request decides the way: a request stored with
``reveal_secret`` goes the reveal way above, also for such an operation.

The audit row of a try that passes the checks is written from the result
of the one-run claim, on both ways: the try that wins the claim writes its
outcome in the same transaction as the claim (``run``, or the error code of
a refusal that took the claim, for example a changed release), a try that
loses it writes ``already_used``. So two tries at the same time write one
``run`` row and one refusal, and a used approval always has the row of its
try. A try whose claim is committed and that ends with no result stores
``run_ended_without_outcome`` on the request, so a status read says that
the approval was used and no outcome was recorded.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, Literal

import structlog

from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.no_store import mark_answer_holds_secret
from meho_backplane.operations._secret_values import has_caller_only_fields
from meho_backplane.operations.deny_reasons import AGENT_REVEAL_REFUSED, REVEAL_CONSOLE_ONLY
from meho_backplane.operations.op_class_of import request_op_class, request_write_note_op_class
from meho_backplane.operations.requester_run_text import approved_step
from meho_backplane.operations.reveal_console_only import REVEAL_RULE_TEXT
from meho_backplane.operations.uncertain_outcome import result_ended_without_outcome
from meho_backplane.settings import get_settings

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.auth.operator import Operator
    from meho_backplane.db.models import ApprovalRequest

__all__ = [
    "SHOW_VALUE_STEP",
    "WAITING_FOR_REQUESTER",
    "RevealFetchRefusedError",
    "fetch_approved_reveal",
    "is_secret_reveal",
    "is_write_reveal",
    "refuse_reveal_outside_limit",
    "refused_approved_call",
    "result_waiting_for_requester",
    "reveal_fetch_window",
    "run_approved_call_for_requester",
    "run_once_for_requester",
    "runs_when_called_again",
    "show_value_step_for",
    "waits_for_requester",
    "without_secret_values",
]

_log = structlog.get_logger(__name__)

#: The two ways the one who asked runs an approved request once.
RequesterRun = Literal["reveal", "call"]

#: Status of the answer to an approve of a reveal: nothing ran, the person
#: who asked can now fetch the value.
WAITING_FOR_REQUESTER: Final[str] = "waiting_for_requester"

#: The op classes of an operation that only reads (:func:`is_write_reveal`).
#: Every other class counts as a change.
_READ_CLASSES: Final[frozenset[str]] = frozenset({"read", "credential_read"})

#: Status code of the ``approval.reveal`` audit row of a refused fetch.
_REFUSED_STATUS_CODE: Final[int] = 409
_FETCHED_STATUS_CODE: Final[int] = 200

#: The path of the audit row of each try, per way.
_AUDIT_PATHS: Final[dict[RequesterRun, str]] = {
    "reveal": "approval.reveal",
    "call": "approval.requester_run",
}

#: Per way, the code and the text of a refusal. ``{status}`` is the request's status.
_REFUSALS: Final[dict[RequesterRun, dict[str, tuple[str, str]]]] = {
    "reveal": {
        "wrong_kind": ("not_a_reveal", "This request does not ask to show a secret value."),
        "not_approved": (
            "not_approved",
            "The request is {status}. The value can be fetched only after the approval.",
        ),
        "already_used": (
            "already_used",
            "The value of this request was already fetched. Send the request again.",
        ),
        "window_passed": (
            "window_passed",
            "The time to fetch the value has passed. Send the request again.",
        ),
    },
    "call": {
        "wrong_kind": (
            "not_a_requester_run",
            "This approval is not for a call that the one who asked sends once more.",
        ),
        "not_approved": (
            "not_approved",
            "The request is {status}. The call runs only after the approval.",
        ),
        "already_used": (
            "already_used",
            "This approval was already used: the call ran once. Send a new call to ask again.",
        ),
        "window_passed": (
            "window_passed",
            "The time to use this approval has passed. Send a new call to ask again.",
        ),
    },
}

_PARAMS_CHANGED: Final[str] = (
    "The stored request no longer matches the approved one. Send the request again."
)


class RevealFetchRefusedError(Exception):
    """The fetch of an approved reveal is refused; nothing ran.

    *code* is a short, stable reason (``not_a_reveal``, ``not_approved``,
    ``already_used``, ``window_passed``, ``params_changed``). *message* says
    in plain words what happened and what to do.
    """

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def is_secret_reveal(request: ApprovalRequest) -> bool:
    """True when the caller of *request* wants the hidden values of the answer.

    This holds for every request with ``reveal_secret``: a read, and an
    operation that creates a credential. Approving such a request runs
    nothing; it runs once, when the person who asked fetches the value.
    """
    return bool(request.reveal_secret)


def runs_when_called_again(request: ApprovalRequest) -> bool:
    """True when the answer of *request*'s operation has a field only the caller gets.

    Approving such a request runs nothing. The one who asked sends the same
    call once more with ``run_approved_request``
    (:func:`run_approved_call_for_requester`). A request stored with
    ``reveal_secret`` goes the reveal way.
    """
    return not is_secret_reveal(request) and has_caller_only_fields(request.op_id)


def waits_for_requester(request: ApprovalRequest) -> bool:
    """True when approving *request* runs nothing: the one who asked runs it once."""
    return is_secret_reveal(request) or runs_when_called_again(request)


def is_write_reveal(request: ApprovalRequest) -> bool:
    """True for a request that waits for the one who asked and changes something.

    For example a secret reveal that creates a token, or the export of a handoff.

    Such a request has not changed anything after the approve. An approve
    in order stops at it, so the steps after it do not run before it.

    Only an operation of class ``read`` or ``credential_read`` counts as a
    read. Every other class counts as a change, also ``other`` (for example
    an apply, a scale, or a reboot). When in doubt, the approve in order stops.
    A stored ``credential_read`` on an operation that also changes something
    (a ``POST``, ``PUT`` or ``DELETE``) counts as a change.

    A request counts as a read only when both its op id and its stored class
    say so. A hand-written ``safe`` operation stores ``read`` on its request,
    but its op id may say ``other``: it still counts as a change.
    """
    if not waits_for_requester(request):
        return False
    op_id_class = request_op_class(request.op_id, None)
    stored_class = request_write_note_op_class(request.op_id, request.proposed_effect)
    return op_id_class not in _READ_CLASSES or stored_class not in _READ_CLASSES


def reveal_fetch_window() -> timedelta:
    """How long after the approval the person who asked may fetch the value."""
    return timedelta(seconds=get_settings().approval_reveal_fetch_window_seconds)


def result_waiting_for_requester(request: ApprovalRequest) -> OperationResult:
    """The answer to an approve of a request that waits: approved, nothing ran, no value."""
    minutes = max(1, int(reveal_fetch_window().total_seconds()) // 60)
    if runs_when_called_again(request):
        next_step = approved_step(request.id)
    else:
        next_step = _reveal_next_step(request, minutes)
    return OperationResult(
        status=WAITING_FOR_REQUESTER,
        op_id=request.op_id,
        error=None,
        duration_ms=0.0,
        extras={
            "result_status": WAITING_FOR_REQUESTER,
            "approval_request_id": str(request.id),
            "next_step": next_step,
        },
    )


def _reveal_next_step(request: ApprovalRequest, minutes: int) -> str:
    return (
        f"Approved. The operation did not run. It runs once, when the person "
        f"who asked {show_value_step_for(request)}, within {minutes} minutes. "
        f"{REVEAL_RULE_TEXT}"
    )


def without_secret_values(result: Any) -> Any:
    """*result* without its answer, for the copy MEHO stores on the request.

    The status, the error, the audit id and the other fields stay, so every
    view still shows how the run ended. The answer and its handle go.
    """
    if not isinstance(result, OperationResult):
        return result
    return result.model_copy(
        update={
            "result": None,
            "handle": None,
            "extras": {**dict(result.extras), "secret_value_withheld": True},
        }
    )


def _refusal(way: RequesterRun, reason: str, status: str = "") -> RevealFetchRefusedError:
    code, message = _REFUSALS[way][reason]
    return RevealFetchRefusedError(code, message.format(status=status))


def _check_fetch(request: ApprovalRequest, *, now: datetime, way: RequesterRun) -> None:
    """Raise :class:`RevealFetchRefusedError` when *request* may not run for its requester now."""
    from meho_backplane.db.models import ApprovalRequestStatus
    from meho_backplane.operations._validate import params_hash_matches

    right_kind = is_secret_reveal(request) if way == "reveal" else runs_when_called_again(request)
    if not right_kind:
        raise _refusal(way, "wrong_kind")
    if request.status != ApprovalRequestStatus.APPROVED.value:
        raise _refusal(way, "not_approved", request.status)
    if request.resumed_at is not None:
        raise _refusal(way, "already_used")
    decided_at = request.decided_at
    if decided_at is not None and decided_at.tzinfo is None:
        decided_at = decided_at.replace(tzinfo=UTC)
    if decided_at is None or now > decided_at + reveal_fetch_window():
        raise _refusal(way, "window_passed")
    stored = request.params
    if request.execution_handle is None and (
        not isinstance(stored, dict) or not params_hash_matches(stored, request.params_hash)
    ):
        raise RevealFetchRefusedError("params_changed", _PARAMS_CHANGED)


async def refuse_reveal_outside_limit(
    operator: Operator, request_id: uuid.UUID, *, way: RequesterRun = "reveal"
) -> bool:
    """True when the bound connector limit refuses the fetch of *request_id*.

    The check is
    :func:`~meho_backplane.operations._target_connector_limit.stored_request_outside_limit`.
    A refused try writes one ``approval.reveal`` audit row with the outcome
    ``connector_not_allowed`` and runs nothing. A request that is not in the
    caller's tenant is not refused here: the fetch answers it as not found.
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import AuditEventClass
    from meho_backplane.operations._target_connector_limit import stored_request_outside_limit
    from meho_backplane.operations.approval_queue import (
        ApprovalNotFoundError,
        _write_audit_row,
        get_request,
    )
    from meho_backplane.operations.deny_reasons import CONNECTOR_NOT_ALLOWED

    async with get_sessionmaker()() as session:
        try:
            request = await get_request(
                session, tenant_id=operator.tenant_id, request_id=request_id
            )
        except ApprovalNotFoundError:
            return False
        if not await stored_request_outside_limit(operator, request):
            return False
        await _write_audit_row(
            session,
            audit_id=uuid.uuid4(),
            event_class=AuditEventClass.APPROVAL_DECISION,
            operator=operator,
            request=request,
            path=_AUDIT_PATHS[way],
            status_code=_REFUSED_STATUS_CODE,
            duration_ms=0.0,
            extra_payload={"outcome": CONNECTOR_NOT_ALLOWED},
        )
        await session.commit()
    return True


async def fetch_approved_reveal(
    operator: Operator,
    request_id: uuid.UUID,
    *,
    now: datetime | None = None,
    console_value_page: bool = False,
) -> OperationResult:
    """Run the approved reveal *request_id* once for the person who asked.

    The way ``reveal`` of :func:`run_once_for_requester`; its audit rows
    have the path ``approval.reveal``. Only the console's value page sets
    *console_value_page*; a fetch without it is refused
    (:func:`_outside_console`) and uses up nothing.
    """
    return await run_once_for_requester(
        operator, request_id, way="reveal", now=now, console_value_page=console_value_page
    )


async def run_approved_call_for_requester(
    operator: Operator,
    request_id: uuid.UUID,
    *,
    connector_id: str,
    op_id: str,
    now: datetime | None = None,
    reveal_secret: bool = False,
) -> OperationResult:
    """Run the approved call *request_id* once for the one who asked (``run_approved_request``).

    The way ``call`` of :func:`run_once_for_requester`. *connector_id* and
    *op_id* are those of the call sent again; they must be the request's.
    The stored request decides the way: a request stored with
    ``reveal_secret`` is refused here (``is_a_reveal``) with the value
    page in its text, and nothing is used up. With a hosted agent's
    connector list bound, a request outside it is refused first
    (``connector_not_allowed``). What runs is the stored request, never
    new params. A call sent again with ``reveal_secret: true``
    (*reveal_secret*) is refused (:func:`_outside_console`) and uses up
    nothing.
    """
    from meho_backplane.operations._target_connector_limit import allowed_connectors_var
    from meho_backplane.operations.deny_reasons import CONNECTOR_NOT_ALLOWED

    if allowed_connectors_var.get() is not None and await refuse_reveal_outside_limit(
        operator, request_id, way="call"
    ):
        raise RevealFetchRefusedError(
            CONNECTOR_NOT_ALLOWED,
            "The request is not for a target of this agent's allowed connectors. Nothing ran.",
        )
    return await run_once_for_requester(
        operator,
        request_id,
        way="call",
        now=now,
        call=(connector_id, op_id),
        reveal_secret=reveal_secret,
    )


#: The texts of a refusal that has no text of its own.
_LOOKUP_REFUSALS: Final[dict[str, str]] = {
    "approval_request_not_found": "No such approval request in your tenant.",
    "not_request_owner": "Only the one who asked can send the call with this approval.",
}


def refused_approved_call(
    op_id: str, request_id: uuid.UUID, error_code: str, message: str | None = None
) -> dict[str, Any]:
    """The answer of a refused call sent again with an approval: nothing ran."""
    text = message if message is not None else _LOOKUP_REFUSALS[error_code]
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"{error_code}: {text}",
        duration_ms=0.0,
        extras={"error_code": error_code, "approval_request_id": str(request_id)},
    ).model_dump(mode="json")


async def run_once_for_requester(
    operator: Operator,
    request_id: uuid.UUID,
    *,
    way: RequesterRun,
    now: datetime | None = None,
    call: tuple[str, str] | None = None,
    reveal_secret: bool = False,
    console_value_page: bool = False,
) -> OperationResult:
    """Run the approved request *request_id* once for the one who asked.

    *call* is the ``(connector_id, op_id)`` of the call sent again; when
    given, it must be the request's (``wrong_operation``).

    A try that would show secret values (the way ``reveal``, or a call sent
    again with *reveal_secret*) runs only when
    :func:`~meho_backplane.operations.reveal_console_only.may_return_secret_values`
    says yes for *console_value_page*. Else it is refused before the checks
    of the request (:func:`_outside_console`), writes its row, and uses up
    nothing. The refusal leaves only after its row is saved: when the row
    cannot be saved, the answer is the audit failure error with
    ``execution_outcome: "not_started"``, and the try uses up nothing.

    Raises:
        ApprovalNotFoundError: No request with this id in the caller's tenant.
        ResultAccessForbiddenError: The caller did not send the request.
        RevealFetchRefusedError: The run is not allowed (see
            :func:`_check_fetch`), or another try won the run. Nothing ran.

    Every try by the one who asked writes one audit row (class
    ``approval_decision``: it uses up the approval, path per *way*) that
    names the request and the outcome. A refused check writes its row
    before anything runs. A try that passes the checks writes its row from
    the result of the one-run claim. The try that won it writes its outcome
    (``run``, or the code of a refusal that took the claim) in the same
    transaction as the claim, so a used approval always has its row, also
    when the task is cancelled during the run. A try that lost it
    writes ``already_used``; ``run_failed`` is written when the run raised
    before the claim. On the way ``call``, an answer over the response size
    limit is not sent (:func:`_refuse_answer_over_limit`) and the try writes
    one more row, ``answer_too_large``, with the two sizes. On the way
    ``call``, a try by
    another login of the same tenant writes a row with the outcome
    ``not_request_owner``. The run itself writes its own audit row, with
    no secret value.
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations._errors import result_audit_commit_failed
    from meho_backplane.operations.approval_queue import (
        ResultAccessForbiddenError,
        get_request,
    )
    from meho_backplane.operations.reveal_console_only import may_return_secret_values

    async with get_sessionmaker()() as session:
        request = await get_request(session, tenant_id=operator.tenant_id, request_id=request_id)
    if operator.sub != request.principal_sub:
        if way == "call":
            await _write_try_row(operator, request, way, "not_request_owner")
        raise ResultAccessForbiddenError(request_id=request_id, principal_sub=operator.sub)
    try:
        if call is not None and call != (request.connector_id, request.op_id):
            raise RevealFetchRefusedError(
                "wrong_operation",
                f"The request is for `{request.op_id}` on `{request.connector_id}`. Send those.",
            )
        if (way == "reveal" or reveal_secret) and not may_return_secret_values(
            operator, console_value_page=console_value_page
        ):
            raise _outside_console(operator, way)
        if way == "call" and is_secret_reveal(request):
            raise RevealFetchRefusedError("is_a_reveal", _is_a_reveal_text(request))
        _check_fetch(request, now=now or datetime.now(UTC), way=way)
    except RevealFetchRefusedError as refusal:
        try:
            await _write_try_row(operator, request, way, refusal.code)
        except Exception:
            if refusal.code not in _OUTSIDE_CONSOLE_CODES:
                raise
            _log.exception("reveal_refusal_audit_failed", approval_request_id=str(request.id))
            return result_audit_commit_failed(request.op_id, 0.0, not_started=True)
        raise

    result = await _run_and_write_try_row(
        operator, request, way, console_value_page=console_value_page
    )
    if way == "call":
        too_large = await _refuse_answer_over_limit(operator, request, result)
        if too_large is not None:
            return too_large
    if result.status == "ok":
        # The answer holds the value, or a field only the caller gets. The
        # dispatcher marks a revealed read; the rest is marked here.
        mark_answer_holds_secret()
    return result


#: The text of an agent's refused fetch, as the MCP fetch of release v0.49.0 says it.
_AGENT_FETCH_TEXT: Final[str] = "Only a person can get a secret value."

#: The codes of :func:`_outside_console`: the short ones of the way
#: ``reveal``, and the reason codes of the way ``call``.
_OUTSIDE_CONSOLE_CODES: Final[frozenset[str]] = frozenset(
    {"console_only", "agent_refused", REVEAL_CONSOLE_ONLY, AGENT_REVEAL_REFUSED}
)


def _outside_console(operator: Operator, way: RequesterRun) -> RevealFetchRefusedError:
    """The refusal of a try that would show secret values outside a console value page.

    An agent, and a hosted agent run, get the agent refusal of release
    v0.49.0. Every other caller gets ``reveal_console_only`` and the fixed
    sentence with the console address.
    """
    from meho_backplane.operations.reveal_console_only import reveal_refusal

    code, text = reveal_refusal(operator)
    if way == "call":
        return RevealFetchRefusedError(code, text)
    if code == AGENT_REVEAL_REFUSED:
        return RevealFetchRefusedError("agent_refused", _AGENT_FETCH_TEXT)
    return RevealFetchRefusedError("console_only", text)


async def _run_and_write_try_row(
    operator: Operator,
    request: ApprovalRequest,
    way: RequesterRun,
    *,
    console_value_page: bool = False,
) -> OperationResult:
    """Run *request* once; the try that wins the claim writes its row with it.

    The row says ``run``, or the error code of a refusal that took the
    claim (for example the release changed after the approval). Raises
    :class:`RevealFetchRefusedError` (``already_used``) when another try
    won the claim. Every path writes one row for this try.

    A try whose claim is committed and then ends with no result (the task is
    cancelled, or the run raised) stores :func:`result_ended_without_outcome`
    on the request, so a later status read says that the approval was used
    and no outcome was recorded.
    """
    from meho_backplane.operations.approval_queue import resume_dispatch_after_approval

    claimed: tuple[str, uuid.UUID] | None = None

    async def write_claim_row(session: AsyncSession, outcome: str) -> None:
        nonlocal claimed
        claimed = (outcome, await _add_try_row(session, operator, request, way, outcome))

    try:
        result = await resume_dispatch_after_approval(
            operator=operator,
            request=request,
            params=None,
            requester_fetch=True,
            on_claim=write_claim_row,
            console_value_page=console_value_page,
        )
    except BaseException as exc:
        if claimed is not None:
            outcome, row_id = claimed
            await asyncio.shield(
                _store_ended_without_outcome(request, ran=outcome == "run", claim_row=row_id)
            )
        elif isinstance(exc, Exception):
            await _write_try_row(operator, request, way, "run_failed")
        raise
    if not isinstance(result, OperationResult):
        raise TypeError(f"unexpected resume result {type(result).__name__}")
    if result.status == "already_resumed":
        lost = _refusal(way, "already_used")
        await _write_try_row(operator, request, way, lost.code)
        raise lost
    if claimed is None:
        await _write_try_row(operator, request, way, _claim_outcome(result))
    return result


#: The next step of a run whose answer was over the size limit. The
#: receipt holds it once, so the receipt itself fits the limit.
_TOO_LARGE_STEP: Final[str] = (
    "The operation ran, but its answer was over the size limit, so MEHO sent "
    "and kept no part of it. This approval is used. To ask again, send a new "
    "call without `run_approved_request`."
)


async def _refuse_answer_over_limit(
    operator: Operator, request: ApprovalRequest, result: OperationResult
) -> OperationResult | None:
    """The fixed receipt when the answer of a ``call`` run is over the response size limit.

    The limit is the one of every ``call_operation`` answer, on MCP and on
    REST (``RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES``). Over it, no part of
    the answer goes out: the receipt keeps ``status``, ``op_id``,
    ``audit_id`` and ``delivery="unavailable"``, with no handle, the two
    sizes and one ``next_step``. The try
    writes one more audit row with the outcome ``answer_too_large`` and the
    two sizes. ``None`` when the answer fits.
    """
    from meho_backplane.operations.delivery_budget import measure_call_operation_bytes

    limit = get_settings().result_complete_response_wire_max_bytes
    if result.status != "ok":
        return None
    size = measure_call_operation_bytes(result)
    if size <= limit:
        return None
    await _write_try_row(
        operator,
        request,
        "call",
        "answer_too_large",
        sizes={"delivered_bytes": size, "delivery_max_bytes": limit},
    )
    return OperationResult(
        status=result.status,
        op_id=result.op_id,
        duration_ms=result.duration_ms,
        audit_id=result.audit_id,
        delivery="unavailable",
        extras={
            "next_step": _TOO_LARGE_STEP,
            "delivered_bytes": size,
            "delivery_max_bytes": limit,
            "retry": False,
            "approval_request_id": str(request.id),
        },
    )


def _claim_outcome(result: OperationResult) -> str:
    """The outcome of a try that passed the checks: ``run``, or why nothing was used up."""
    from meho_backplane.operations.shutdown_drain import SHUTTING_DOWN_ERROR_CODE

    if dict(result.extras).get("error_code") == SHUTTING_DOWN_ERROR_CODE:
        return SHUTTING_DOWN_ERROR_CODE
    return "run"


#: What the person who asked does to run an approved request stored with
#: ``reveal_secret``. Opening the value page runs nothing: the button on it
#: sends the ``POST`` that runs the operation.
SHOW_VALUE_STEP: Final[str] = 'presses "Show value" on its value page in the web console'


def show_value_step_for(request: ApprovalRequest) -> str:
    """:data:`SHOW_VALUE_STEP` with the address of the value page of *request*.

    The page is the one place that gives the answer of a request stored with
    ``reveal_secret``. The answer of an approve names it, and no other way.
    The texts of the web console about such a request use it too.
    """
    return f"{SHOW_VALUE_STEP} (`/ui/secret-values/{request.id}`)"


def _is_a_reveal_text(request: ApprovalRequest) -> str:
    """The refusal of ``run_approved_request`` on a request stored with ``reveal_secret``.

    The refusal comes before the check of the status and of the approval. So
    the request may wait or be denied, and its page then has no "Show value".
    Or the approval may be used up or too old: an approved request shows the
    button also after the time limit, and only a press gives the answer. So
    the text promises no value and no button. It says that the page shows
    the state of the request, and that the page tells, after a press of
    "Show value", whether the value can still be seen.
    """
    return (
        "This approval is for a secret value; it is not run with "
        "`run_approved_request`. Nothing ran, and this call used up nothing. "
        f"{REVEAL_RULE_TEXT} The value page of the request in the web console "
        f"(`/ui/secret-values/{request.id}`) shows the state of the request. "
        'If it shows "Show value", the person who asked presses "Show value" '
        "in the web console, and the page then says whether the value can "
        "still be seen."
    )


async def _store_ended_without_outcome(
    request: ApprovalRequest, *, ran: bool, claim_row: uuid.UUID
) -> None:
    """Store :func:`result_ended_without_outcome` on *request* when it has no result yet.

    Only when this try's row *claim_row*, written in the claim's transaction,
    exists: a claim whose commit failed stores nothing.

    *ran* is false when a refusal took the claim: nothing ran, so the
    result is not ``uncertain``.

    A failed write is logged: the restart recovery closes such a request
    later (:mod:`meho_backplane.operations.approval_restart_recovery`).
    """
    from sqlalchemy import select, update

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest as ApprovalRequestRow
    from meho_backplane.db.models import AuditLog

    envelope = result_ended_without_outcome(
        request.op_id, changes_something=ran and is_write_reveal(request)
    ).model_dump(mode="json")
    try:
        async with get_sessionmaker()() as session:
            await session.execute(
                update(ApprovalRequestRow)
                .where(ApprovalRequestRow.id == request.id)
                .where(ApprovalRequestRow.resume_result.is_(None))
                .where(select(AuditLog.id).where(AuditLog.id == claim_row).exists())
                .values(resume_result=envelope)
                .execution_options(synchronize_session=False)
            )
            await session.commit()
    except Exception:
        structlog.get_logger(__name__).warning(
            "requester_run_no_outcome_store_failed",
            approval_request_id=str(request.id),
            exc_info=True,
        )


async def _add_try_row(
    session: AsyncSession,
    operator: Operator,
    request: ApprovalRequest,
    way: RequesterRun,
    outcome: str,
    *,
    sizes: dict[str, int] | None = None,
) -> uuid.UUID:
    """Add the audit row of a try by the one who asked to *session*; return its id."""
    from meho_backplane.db.models import AuditEventClass
    from meho_backplane.operations.approval_queue import _write_audit_row

    audit_id = uuid.uuid4()
    await _write_audit_row(
        session,
        audit_id=audit_id,
        event_class=AuditEventClass.APPROVAL_DECISION,
        operator=operator,
        request=request,
        path=_AUDIT_PATHS[way],
        status_code=_FETCHED_STATUS_CODE if outcome == "run" else _REFUSED_STATUS_CODE,
        duration_ms=0.0,
        extra_payload={"outcome": outcome, **(sizes or {})},
    )
    return audit_id


async def _write_try_row(
    operator: Operator,
    request: ApprovalRequest,
    way: RequesterRun,
    outcome: str,
    *,
    sizes: dict[str, int] | None = None,
) -> None:
    """Write and commit the audit row of a try by the one who asked."""
    from meho_backplane.db.engine import get_sessionmaker

    async with get_sessionmaker()() as session:
        await _add_try_row(session, operator, request, way, outcome, sizes=sizes)
        await session.commit()
