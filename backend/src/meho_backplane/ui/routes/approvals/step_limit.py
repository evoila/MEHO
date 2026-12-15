# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The per-person limit on approval steps in the web console (#6218).

The console counts the same steps as REST, with the same counters
(:mod:`meho_backplane.operations.approval_rate_limit`):

* a click on Approve or Deny, and a start of "Approve group in order"
  (:func:`refuse_decision`);
* a start of the passkey touch (:func:`refuse_touch_start`).

A refused step changes nothing. The approval window comes back with one
plain sentence. An htmx request gets it with HTTP 200, because htmx does
not put a 4xx answer into the page. Any other request gets the status
of the refusal (429, or 503 when the touch could not be counted) and,
for 429, a ``Retry-After`` header (:func:`mark_refused`).
"""

from __future__ import annotations

from dataclasses import dataclass

import structlog
from fastapi import Response, status

from meho_backplane.auth.operator import Operator
from meho_backplane.operations.approval_rate_limit import (
    ApprovalRateLimitError,
    ApprovalRateLimitUnavailableError,
    count_decision,
    count_touch_start,
)

__all__ = ["StepRefusal", "mark_refused", "refuse_decision", "refuse_touch_start"]


@dataclass(frozen=True)
class StepRefusal:
    """Why an approval step was refused, as the console shows it."""

    status_code: int
    text: str
    #: Seconds until the window ends; ``None`` when the step could not be counted.
    retry_after_seconds: int | None = None


def _refused(error: ApprovalRateLimitError | ApprovalRateLimitUnavailableError) -> StepRefusal:
    """Name the refusal on the audit row of the click and build its answer."""
    structlog.contextvars.bind_contextvars(
        audit_outcome="refused",
        audit_error={"exception_class": type(error).__name__},
    )
    if isinstance(error, ApprovalRateLimitError):
        return StepRefusal(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            text=str(error),
            retry_after_seconds=error.retry_after_seconds,
        )
    return StepRefusal(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, text=str(error))


async def refuse_decision(operator: Operator) -> StepRefusal | None:
    """Count one decision click of *operator*; the refusal when it is over the limit."""
    try:
        await count_decision(operator)
    except ApprovalRateLimitError as exc:
        return _refused(exc)
    return None


async def refuse_touch_start(operator: Operator) -> StepRefusal | None:
    """Count one touch start of *operator*; the refusal when it must not start."""
    try:
        await count_touch_start(operator)
    except (ApprovalRateLimitError, ApprovalRateLimitUnavailableError) as exc:
        return _refused(exc)
    return None


def mark_refused(response: Response, refusal: StepRefusal, *, htmx: bool) -> Response:
    """Give *response* the status of *refusal*, unless htmx must swap it in."""
    if htmx:
        return response
    response.status_code = refusal.status_code
    if refusal.retry_after_seconds is not None:
        response.headers["Retry-After"] = str(refusal.retry_after_seconds)
    return response
