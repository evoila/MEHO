# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The audit row of each try to show a secret value in the web console.

Each value that the console releases writes one row. A refused try writes
one row too, with no value. The row has the path ``secret_value.web_console``
and says ``shown_in: "web_console"`` in its payload, with or without the
``AUDIT_CLIENT_IDENTITY`` switch. It names the operation, the target and
the approval request (``None`` for a direct run). ``principal_name`` is the
name of the person who tried, the same key the approval rows use, so an
audit search by the name finds the row. It says what MEHO did, never what
was in the answer: no value and no field name.

``outcome`` is ``released``, ``refused`` or ``failed``. ``released`` means
that MEHO built the answer with the secret values put back (the mark of
:mod:`meho_backplane.no_store`) and let it go to the browser. The row is
committed before the answer leaves, so it cannot say that the browser got
it. ``reason`` says why no value was released; :data:`REASONS` is the list
of reasons, each with its outcome.

The run of the operation and the fetch of an approved value write their
own rows as before (:mod:`meho_backplane.operations.approved_reveal`).
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from functools import partial
from typing import Any, Final

from starlette.responses import Response
from starlette.types import Message

from meho_backplane.answer_deadline import AnswerDeadline, set_answer_deadline
from meho_backplane.auth.client_identity import apply_client_block
from meho_backplane.auth.display_name import principal_display_name
from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog
from meho_backplane.operations._secret_values import (
    CALLER_ONLY_VALUE_MARK,
    fingerprint_hidden_values,
    fingerprinted_paths,
    hide_secret_values,
    without_caller_only_fields,
)
from meho_backplane.ui.auth.approval_token_store import approval_operator
from meho_backplane.ui.routes.secret_values.sign_in import is_fresh_secret_sign_in

__all__ = [
    "FAILED",
    "NO_CONNECTOR",
    "REASONS",
    "RELEASED",
    "REQUEST_REFUSED",
    "SECRET_VALUE_AUDIT_PATH",
    "SHOWN_IN_WEB_CONSOLE",
    "SIGN_IN_TOO_OLD",
    "SIGN_IN_TOO_OLD_AFTER_WRITE",
    "SIGN_IN_TOO_OLD_DURING_READ",
    "DirectTry",
    "run_reason",
    "shown_field_names",
    "unmarked_run_reason",
    "write_secret_value_row",
]

#: The path of the row.
SECRET_VALUE_AUDIT_PATH: Final[str] = "secret_value.web_console"

#: The ``shown_in`` value of every row.
SHOWN_IN_WEB_CONSOLE: Final[str] = "web_console"

#: The Vault read: only its fields under ``data`` hold a value.
_VAULT_READ: Final[str] = "vault.kv.read"

#: The outcomes of a try.
RELEASED: Final[str] = "released"
REFUSED: Final[str] = "refused"
FAILED: Final[str] = "failed"

SIGN_IN_TOO_OLD: Final[str] = "sign_in_too_old"
SIGN_IN_TOO_OLD_DURING_READ: Final[str] = "sign_in_too_old_during_read"
SIGN_IN_TOO_OLD_AFTER_WRITE: Final[str] = "sign_in_too_old_after_write"
RUN_OK_NOTHING_RELEASED: Final[str] = "run_ok_nothing_released"
NO_CONNECTOR: Final[str] = "no_connector"
REQUEST_REFUSED: Final[str] = "request_refused"

#: Every reason of a try that showed no value: its outcome and the status
#: code of its row. ``docs/codebase/ui.md`` has the same list.
REASONS: Final[dict[str, tuple[str, int]]] = {
    # The second sign-in is too old when the try starts.
    SIGN_IN_TOO_OLD: (REFUSED, 401),
    # The sign-in got too old while MEHO read the value; the value is used up.
    SIGN_IN_TOO_OLD_DURING_READ: (REFUSED, 401),
    # The second row of a try: the sign-in got too old after its ``released``
    # row was stored, so the value was not sent.
    SIGN_IN_TOO_OLD_AFTER_WRITE: (REFUSED, 401),
    # No such request in the tenant of the person, or one of another tenant.
    "not_found": (REFUSED, 404),
    "not_request_owner": (REFUSED, 403),
    # The one-time fetch refused (:mod:`meho_backplane.operations.approved_reveal`).
    "not_a_reveal": (REFUSED, 409),
    "not_approved": (REFUSED, 409),
    "already_used": (REFUSED, 409),
    "window_passed": (REFUSED, 409),
    "params_changed": (REFUSED, 409),
    "connector_not_allowed": (REFUSED, 409),
    # The fetch refused the kind of caller: a service login, or an agent.
    "console_only": (REFUSED, 403),
    "agent_refused": (REFUSED, 403),
    # The run ended with this status and no value.
    "run_denied": (REFUSED, 409),
    "run_awaiting_approval": (REFUSED, 409),
    "run_error": (FAILED, 502),
    # The run ended ``ok`` with no hidden field; the page shows no field.
    "no_value": (FAILED, 502),
    # The run ended ``ok``, and MEHO put no secret value back into its answer.
    RUN_OK_NOTHING_RELEASED: (FAILED, 502),
    # The Vault page found no Vault connector, so no read ran.
    NO_CONNECTOR: (FAILED, 404),
    # The route refused the request before the run, for example a ticket id
    # that is too long on the Operations page.
    REQUEST_REFUSED: (REFUSED, 422),
    # The try stopped on an error, for example a store error.
    "error": (FAILED, 500),
}


@dataclass
class DirectTry:
    """What one direct run with ``reveal_secret`` did, for its one audit row.

    The Vault and Operations pages use it. The try starts at ``error``: a
    try that stops on an exception keeps it. It never holds a value.
    """

    reason: str | None = "error"
    outcome: str | None = None
    connector_id: str | None = None

    def ends[R: Response](self, answer: R, reason: str | None, outcome: str | None = None) -> R:
        """Record why the try ends, after its *answer* is built, and return the answer.

        *reason* ``None`` asks for a ``released`` row. *outcome* replaces
        the listed outcome of *reason* (:func:`write_secret_value_row`).
        """
        self.reason, self.outcome = reason, outcome
        return answer


def run_reason(status: str, fields: list[str]) -> str | None:
    """Why a run that asked for a secret value releases none, or ``None`` when it releases one.

    A value is released only when the run ended ``ok`` and the answer has at
    least one hidden field with a value (*fields*, from :func:`shown_field_names`).
    """
    if status != "ok":
        return f"run_{status}"
    return None if fields else "no_value"


#: The reason of a run whose answer has no mark, by the status of the run.
_UNMARKED_RUN_REASONS: Final[dict[str, str]] = {
    "ok": RUN_OK_NOTHING_RELEASED,
    "error": "run_error",
    "denied": "run_denied",
    "awaiting_approval": "run_awaiting_approval",
}


def unmarked_run_reason(status: object) -> str:
    """Why a run released no value, when its answer has no mark.

    The Vault and Operations pages use it. It reads only the run *status*,
    never the result. An unknown status gives ``run_error``.
    """
    return _UNMARKED_RUN_REASONS.get(str(status), "run_error")


def shown_field_names(op_id: str, answer: Any) -> list[str]:
    """The dotted names of the fields of *answer* that hold a secret value.

    These are the fields the default answer of *op_id* hides
    (:func:`~meho_backplane.operations._secret_values.hide_secret_values`),
    in the spelling of the redaction manifest (``data.password``,
    ``items.0.token``), and the top-level fields with a value that only the
    caller gets (``register_caller_only_fields``, for example the one-time
    ``handoff_token``). The values are not kept. For ``vault.kv.read``,
    ``version`` never counts: it holds no secret value of the read.
    """
    if answer is None:
        return []
    hidden = fingerprint_hidden_values(answer, hide_secret_values(op_id, answer, raw=answer))
    marked = without_caller_only_fields(op_id, answer)
    caller_only = (
        [k for k, v in answer.items() if v is not None and marked[k] is CALLER_ONLY_VALUE_MARK]
        if isinstance(answer, dict)
        else []
    )
    names = {*fingerprinted_paths(hidden), *caller_only}
    if op_id == _VAULT_READ:
        names.discard("version")
    return sorted(names)


async def write_secret_value_row(
    operator: Operator,
    *,
    reason: str | None,
    session_id: uuid.UUID,
    op_id: str | None = None,
    connector_id: str | None = None,
    target: str | None = None,
    target_id: uuid.UUID | None = None,
    approval_request_id: uuid.UUID | None = None,
    try_id: uuid.UUID | None = None,
    late_answer: Callable[[], Response] | None = None,
    outcome: str | None = None,
) -> str | None:
    """Write and commit the ``secret_value.web_console`` row of a try.

    *reason* ``None`` asks for a ``released`` row. MEHO loads the second
    sign-in of the console session *session_id* first; each check after
    that is a clock compare with no database. MEHO writes the ``released``
    row, checks the sign-in, and commits. When the sign-in is too old by
    then, the ``released`` row rolls back and the one row says
    ``sign_in_too_old_during_read``. After the commit MEHO reads the row
    back: no value goes out without a stored ``released`` row. Then MEHO sets
    the deadline of the answer (:mod:`meho_backplane.answer_deadline`):
    the audit middleware checks the sign-in once more as its very last
    step before it sends the answer. When the sign-in is too old by then,
    the middleware sends *late_answer* instead, and the stand-in first
    appends a second row for the same try (same ``try_id``):
    ``sign_in_too_old_after_write``, the value was not sent.

    Returns the reason of the last row, ``None`` for ``released``: the
    caller puts the value into its answer only then. A reason missing from
    :data:`REASONS` is a refusal with status code ``409``. *outcome*, when
    given, replaces the outcome of a row with a *reason*; the Vault and
    Operations pages pass ``failed`` for a direct run that released nothing.
    """
    try_id = try_id or uuid.uuid4()
    again = partial(
        write_secret_value_row,
        operator,
        session_id=session_id,
        op_id=op_id,
        connector_id=connector_id,
        target=target,
        target_id=target_id,
        approval_request_id=approval_request_id,
        try_id=try_id,
    )
    listed_outcome, status_code = (
        (RELEASED, 200) if reason is None else REASONS.get(reason, (REFUSED, 409))
    )
    if reason is None or outcome is None:
        outcome = listed_outcome
    payload: dict[str, Any] = {
        "shown_in": SHOWN_IN_WEB_CONSOLE,
        "outcome": outcome,
        "reason": reason,
        "op_id": op_id,
        "connector_id": connector_id,
        "target": target,
        "target_id": str(target_id) if target_id is not None else None,
        "approval_request_id": (
            str(approval_request_id) if approval_request_id is not None else None
        ),
        "try_id": str(try_id),
    }
    apply_client_block(payload, operator)
    audit_id = uuid.uuid4()
    proof = None
    if reason is None:
        if late_answer is None:
            raise ValueError("a released row needs the stand-in answer of its page")
        proof = await approval_operator(session_id)
    async with get_sessionmaker()() as session:
        name = await principal_display_name(session, operator)
        if name:
            payload["principal_name"] = name
        session.add(_row(operator, payload, audit_id, target_id, status_code))
        if reason is None:
            await session.flush()
            if not is_fresh_secret_sign_in(operator, proof):
                await session.rollback()
                return await again(reason=SIGN_IN_TOO_OLD_DURING_READ)
        await session.commit()
    if late_answer is not None and reason is None:
        await _hold_until_sent(
            audit_id,
            again,
            late_answer,
            passed=lambda: not is_fresh_secret_sign_in(operator, proof),
        )
    return reason


def _row(
    operator: Operator,
    payload: dict[str, Any],
    audit_id: uuid.UUID,
    target_id: uuid.UUID | None,
    status_code: int,
) -> AuditLog:
    """The ``secret_value.web_console`` row of *operator* with *payload*, not stored yet."""
    return AuditLog(
        id=audit_id,
        occurred_at=datetime.now(UTC),
        operator_sub=operator.sub,
        tenant_id=operator.tenant_id,
        target_id=target_id,
        event_class=AuditEventClass.SECURITY_EVENT,
        audit_query=False,
        method="UI",
        path=SECRET_VALUE_AUDIT_PATH,
        status_code=status_code,
        duration_ms=Decimal("0"),
        payload=payload,
    )


async def _hold_until_sent(
    audit_id: uuid.UUID,
    again: Callable[..., Awaitable[str | None]],
    late_answer: Callable[[], Response],
    *,
    passed: Callable[[], bool],
) -> None:
    """Read the ``released`` row back, then set the deadline of the answer.

    When the sign-in is too old at send time (*passed*), the middleware
    sends *late_answer* instead, after the correction row of the same try.
    """
    async with get_sessionmaker()() as session:
        stored = await session.get(AuditLog, audit_id)
    if stored is None or stored.payload.get("outcome") != RELEASED:
        raise RuntimeError("the released row of a secret value is not stored")

    async def _instead() -> list[Message]:
        # The middleware holds the value back: the correction row, then the stand-in.
        await again(reason=SIGN_IN_TOO_OLD_AFTER_WRITE)
        stand_in = late_answer()
        return [
            {
                "type": "http.response.start",
                "status": stand_in.status_code,
                "headers": stand_in.raw_headers,
            },
            {"type": "http.response.body", "body": stand_in.body},
        ]

    set_answer_deadline(AnswerDeadline(passed=passed, instead=_instead))
