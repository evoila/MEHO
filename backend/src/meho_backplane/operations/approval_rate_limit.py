# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Limits on approval steps per person (#6218).

MEHO counts two kinds of approval steps for each person in each tenant:

* **Started passkey touches** (:func:`count_touch_start`): at most
  ``APPROVAL_TOUCH_START_LIMIT`` (default 10) in
  ``APPROVAL_TOUCH_WINDOW_SECONDS`` (default 60). A started touch sends a
  prompt to the person's phone or laptop, so a person gets only a few
  prompts at a time.
* **Decision calls** (:func:`count_decision`): approve, reject and decide,
  over REST and in the web console. At most ``APPROVAL_DECIDE_LIMIT``
  (default 60) in :data:`DECIDE_WINDOW_SECONDS` (60 seconds).

Over a limit the caller answers HTTP 429 with
:data:`TOO_MANY_APPROVAL_STEPS`. Every refused call writes one
``approval.rate_limited`` audit row (:data:`RATE_LIMITED_PATH`), is
counted in :data:`APPROVAL_RATE_LIMITED_TOTAL` and is logged. The row
carries the session id of the request, as the other audit rows do.

When that row cannot be written, the step stays refused and the error
is :class:`ApprovalRateLimitAuditError`. The caller answers HTTP 500 with
:data:`AUDIT_WRITE_FAILED`, the answer of every failed audit write. MEHO
never answers 429 for a refusal that has no audit row.

Both limits count on every install. No other setting turns them on or
off: the decision limit counts whatever ``APPROVAL_PRESENCE_TOUCH`` says,
and the touch limit counts wherever a touch starts. A limit of ``0`` turns
that one limit off.

The counter
-----------

One counter key for each kind, tenant, person and window, on the shared
Valkey (:func:`~meho_backplane.broadcast.client.get_broadcast_client`), so
every replica sees the same numbers. ``INCR`` and ``EXPIRE`` run in one
transaction, as in :mod:`meho_backplane.broadcast.rate_limit`. The window
number (``now // window``) is part of the key: a new window starts at
zero, and the old key ends by itself. The key holds a hash of the person's
id, never the id itself. Two people never share a key, and two tenants
never share a key.

When Valkey cannot be reached
-----------------------------

* A touch start **does not start**: :func:`count_touch_start` raises
  :class:`ApprovalRateLimitUnavailableError`. No prompt goes out that MEHO
  could not count.
* A decision call **goes on**, without a count. An approval must stay
  possible while Valkey is away: the limit only slows a person down, and
  the approve keeps every check of its own (the right to approve, the
  sign-in, the request state). The call waits for the short timeout of
  the Valkey client first.

Both cases are logged as ``approval_rate_limit_unavailable``.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Final, Literal

import structlog
from prometheus_client import Counter
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from meho_backplane.auth.caller_record import caller_columns
from meho_backplane.auth.display_name import principal_display_name
from meho_backplane.auth.operator import Operator
from meho_backplane.broadcast.client import get_broadcast_client
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog
from meho_backplane.operations._audit import resolve_audit_session_id
from meho_backplane.settings import get_settings

__all__ = [
    "APPROVAL_RATE_LIMITED_TOTAL",
    "AUDIT_WRITE_FAILED",
    "DECIDE_WINDOW_SECONDS",
    "RATE_LIMITED_PATH",
    "TOO_MANY_APPROVAL_STEPS",
    "TOUCH_LIMIT_UNAVAILABLE",
    "ApprovalRateLimitAuditError",
    "ApprovalRateLimitError",
    "ApprovalRateLimitUnavailableError",
    "ApprovalStepKind",
    "count_decision",
    "count_touch_start",
]

_log = structlog.get_logger(__name__)

#: What is counted: a started passkey touch, or a decision call.
ApprovalStepKind = Literal["touch_start", "decision"]

#: The one sentence a person reads when they are over a limit.
TOO_MANY_APPROVAL_STEPS: Final[str] = "Too many approval steps in a short time. Wait a minute."

#: The one sentence a person reads when a touch start could not be counted.
TOUCH_LIMIT_UNAVAILABLE: Final[str] = (
    "MEHO could not count this passkey touch, so it did not start. Try again in a moment."
)

#: The ``detail`` of the HTTP 500 answer when the audit row of a refused
#: call cannot be written. The audit middleware answers a failed audit
#: write the same way.
AUDIT_WRITE_FAILED: Final[str] = "audit_write_failed"

#: The ``path`` of the audit row of a refused call (``method='APPROVAL'``).
RATE_LIMITED_PATH: Final[str] = "approval.rate_limited"

#: The fixed window of the decision limit, in seconds.
DECIDE_WINDOW_SECONDS: Final[int] = 60

#: Refused approval steps, by kind. The audit row and the log line name the
#: person; this counter has no label for a person or a tenant.
APPROVAL_RATE_LIMITED_TOTAL: Counter = Counter(
    "approval_rate_limited_total",
    "Approval steps refused by the per-person limit, by kind.",
    ["kind"],
)


class ApprovalRateLimitError(Exception):
    """The person is over the limit of *kind* in this window."""

    def __init__(
        self,
        *,
        kind: ApprovalStepKind,
        limit: int,
        window_seconds: int,
        retry_after_seconds: int,
    ) -> None:
        super().__init__(TOO_MANY_APPROVAL_STEPS)
        self.kind: ApprovalStepKind = kind
        self.limit = limit
        self.window_seconds = window_seconds
        self.retry_after_seconds = retry_after_seconds


class ApprovalRateLimitUnavailableError(Exception):
    """A touch start could not be counted, so it must not start."""

    def __init__(self) -> None:
        super().__init__(TOUCH_LIMIT_UNAVAILABLE)


class ApprovalRateLimitAuditError(Exception):
    """The person is over a limit, and the audit row of the refusal was not written.

    The step is refused: nothing runs. The caller answers with
    :data:`AUDIT_WRITE_FAILED`, not with the 429 of a recorded refusal.
    """

    def __init__(self, *, kind: ApprovalStepKind) -> None:
        super().__init__(AUDIT_WRITE_FAILED)
        self.kind: ApprovalStepKind = kind


def _now() -> int:
    """The clock of the windows, in whole seconds. A test sets its own."""
    return int(time.time())


def _counter_key(kind: ApprovalStepKind, tenant_id: uuid.UUID, sub: str, bucket: int) -> str:
    """The counter key of one kind, tenant, person and window.

    The person's id goes in as a hash, so the key has a fixed length and
    holds no sign-in id.
    """
    person = hashlib.sha256(sub.encode("utf-8")).hexdigest()[:32]
    return f"meho:ratelimit:approval:{kind}:{tenant_id}:{person}:{bucket}"


async def _count(key: str, window_seconds: int) -> int:
    """``INCR`` and ``EXPIRE`` the counter *key* in one transaction."""
    client = get_broadcast_client()
    async with client.pipeline(transaction=True) as pipe:
        pipe.incr(key)
        pipe.expire(key, window_seconds)
        count, _ = await pipe.execute()
    return int(count)


async def _write_audit_row(operator: Operator, error: ApprovalRateLimitError) -> None:
    """Write the ``approval.rate_limited`` audit row in its own transaction.

    A failed write is logged and raises
    :class:`ApprovalRateLimitAuditError`: the call stays refused, and the
    caller does not answer as if the row existed.
    """
    payload: dict[str, Any] = {
        "kind": error.kind,
        "limit": error.limit,
        "window_seconds": error.window_seconds,
        "retry_after_seconds": error.retry_after_seconds,
        "result_status": "rate_limited",
    }
    try:
        async with get_sessionmaker()() as session:
            name = await principal_display_name(session, operator)
            if name:
                payload["principal_name"] = name
            session.add(
                AuditLog(
                    id=uuid.uuid4(),
                    occurred_at=datetime.now(UTC),
                    operator_sub=operator.sub,
                    tenant_id=operator.tenant_id,
                    # The session of the request, so the row is in the replay
                    # of a command line session (``Meho-Session-Id``).
                    agent_session_id=resolve_audit_session_id(),
                    event_class=AuditEventClass.POLICY_DECISION,
                    audit_query=False,
                    method="APPROVAL",
                    path=RATE_LIMITED_PATH,
                    status_code=429,
                    duration_ms=Decimal("0"),
                    payload=payload,
                    **caller_columns(operator),
                )
            )
            await session.commit()
    except (SQLAlchemyError, OSError) as exc:
        _log.exception("approval_rate_limited_audit_failed", kind=error.kind)
        raise ApprovalRateLimitAuditError(kind=error.kind) from exc


async def _enforce(
    operator: Operator,
    *,
    kind: ApprovalStepKind,
    limit: int,
    window_seconds: int,
    fail_closed: bool,
) -> None:
    """Count one step of *kind* for *operator*; raise when it is over *limit*."""
    if limit <= 0:
        return
    now = _now()
    key = _counter_key(kind, operator.tenant_id, operator.sub, now // window_seconds)
    try:
        count = await _count(key, window_seconds)
    except (RedisError, OSError) as exc:
        _log.warning(
            "approval_rate_limit_unavailable",
            kind=kind,
            error_class=type(exc).__name__,
            step_refused=fail_closed,
        )
        if fail_closed:
            raise ApprovalRateLimitUnavailableError from exc
        return
    if count <= limit:
        return
    error = ApprovalRateLimitError(
        kind=kind,
        limit=limit,
        window_seconds=window_seconds,
        retry_after_seconds=window_seconds - (now % window_seconds),
    )
    APPROVAL_RATE_LIMITED_TOTAL.labels(kind=kind).inc()
    _log.warning(
        "approval_rate_limited",
        kind=kind,
        limit=limit,
        window_seconds=window_seconds,
        count=count,
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
    )
    await _write_audit_row(operator, error)
    raise error


async def count_touch_start(operator: Operator) -> None:
    """Count one started passkey touch of *operator*.

    Raises
    ------
    ApprovalRateLimitError
        The person started more touches than ``APPROVAL_TOUCH_START_LIMIT``
        in this window.
    ApprovalRateLimitUnavailableError
        Valkey could not be reached. The touch must not start.
    ApprovalRateLimitAuditError
        The person is over the limit and the audit row of the refusal
        could not be written. The touch must not start.
    """
    settings = get_settings()
    await _enforce(
        operator,
        kind="touch_start",
        limit=settings.approval_touch_start_limit,
        window_seconds=settings.approval_touch_window_seconds,
        fail_closed=True,
    )


async def count_decision(operator: Operator) -> None:
    """Count one approve, reject or decide call of *operator*.

    Raises
    ------
    ApprovalRateLimitError
        The person sent more decision calls than ``APPROVAL_DECIDE_LIMIT``
        in this window. When Valkey cannot be reached the call goes on.
    ApprovalRateLimitAuditError
        The person is over the limit and the audit row of the refusal
        could not be written. The call must not go on.
    """
    await _enforce(
        operator,
        kind="decision",
        limit=get_settings().approval_decide_limit,
        window_seconds=DECIDE_WINDOW_SECONDS,
        fail_closed=False,
    )
