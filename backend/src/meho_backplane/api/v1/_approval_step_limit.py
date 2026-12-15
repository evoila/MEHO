# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The per-person limit on the REST decision routes (#6218).

``POST /api/v1/approvals/{id}/approve``, ``.../reject`` and ``.../decide``
count each call of a person
(:func:`~meho_backplane.operations.approval_rate_limit.count_decision`).
Over the limit the route answers 429 with one plain sentence and a
``Retry-After`` header, before the body is read and before anything is
decided. The request stays as it is.
"""

from __future__ import annotations

import structlog
from fastapi import Depends, HTTPException
from fastapi import status as http_status

from meho_backplane.auth.operator import Operator
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.operations.approval_rate_limit import (
    RATE_LIMITED_PATH,
    TOO_MANY_APPROVAL_STEPS,
    ApprovalRateLimitError,
    count_decision,
)

__all__ = ["limit_decision_calls"]


async def limit_decision_calls(operator: Operator = Depends(verify_jwt_and_bind)) -> None:
    """Count this decision call; answer 429 when the person is over the limit.

    An ``async def``, so the audit keys reach the audit row of the request.
    """
    try:
        await count_decision(operator)
    except ApprovalRateLimitError as exc:
        structlog.contextvars.bind_contextvars(
            audit_op_id=RATE_LIMITED_PATH,
            audit_op_class="write",
            audit_outcome="refused",
            audit_error={"exception_class": type(exc).__name__},
        )
        raise HTTPException(
            status_code=http_status.HTTP_429_TOO_MANY_REQUESTS,
            detail=TOO_MANY_APPROVAL_STEPS,
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc
