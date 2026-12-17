# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The per-person limits on the REST approval routes (#6218).

``POST /api/v1/approvals/{id}/approve``, ``.../reject`` and ``.../decide``
count each call of a person
(:func:`~meho_backplane.operations.approval_rate_limit.count_decision`).
Over the limit the route answers 429 with one plain sentence and a
``Retry-After`` header, before the body is read and before anything is
decided. The request stays as it is.

``POST /api/v1/approvals/{id}/touch-link`` makes a touch challenge row,
so it counts as a started passkey touch
(:func:`~meho_backplane.operations.approval_rate_limit.count_touch_start`,
:func:`limit_touch_link`). Over the limit it answers 429 the same way and
makes no row. When MEHO cannot count, it answers 503 and makes no row.

FastAPI reads the body of a request before it runs the checks of the
route. A body that is not JSON would so get its 422 before the call is
counted. :class:`CountedFirstRoute` turns the order around: it runs the
checks that say who the caller is, counts the call, and only then lets
FastAPI read the body.
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine, Sequence
from typing import Any, ClassVar

import structlog
from fastapi import Depends, HTTPException, Request, Response, params
from fastapi import status as http_status
from fastapi.routing import APIRoute

from meho_backplane.auth.operator import Operator
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.operations.approval_rate_limit import (
    AUDIT_WRITE_FAILED,
    RATE_LIMITED_PATH,
    TOO_MANY_APPROVAL_STEPS,
    ApprovalRateLimitAuditError,
    ApprovalRateLimitError,
    ApprovalRateLimitUnavailableError,
    count_decision,
    count_touch_start,
)

__all__ = ["CountedFirstRoute", "limit_decision_calls", "limit_touch_link"]

_Handler = Callable[[Request], Coroutine[Any, Any, Response]]


async def limit_decision_calls(operator: Operator = Depends(verify_jwt_and_bind)) -> None:
    """Count this decision call; answer 429 when the person is over the limit.

    When the audit row of the refusal cannot be written, the call is
    refused with 500 ``audit_write_failed``, not with 429.

    An ``async def``, so the audit keys reach the audit row of the request.
    """
    try:
        await count_decision(operator)
    except (ApprovalRateLimitError, ApprovalRateLimitAuditError) as exc:
        raise _refusal(exc) from exc


async def limit_touch_link(operator: Operator) -> None:
    """Count a new touch link as a started touch; refuse it over the limit.

    429 over the limit, 500 ``audit_write_failed`` when the audit row of
    the refusal cannot be written, 503 when MEHO cannot count (Valkey is
    away). The caller makes no challenge row then.
    """
    try:
        await count_touch_start(operator)
    except ApprovalRateLimitUnavailableError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    except (ApprovalRateLimitError, ApprovalRateLimitAuditError) as exc:
        raise _refusal(exc) from exc


def _refusal(exc: ApprovalRateLimitError | ApprovalRateLimitAuditError) -> HTTPException:
    """The answer of a refused step, with the audit keys of the refusal bound."""
    structlog.contextvars.bind_contextvars(
        audit_op_id=RATE_LIMITED_PATH,
        audit_op_class="write",
        row_is_audit_query=False,
        audit_outcome="refused",
        audit_error={"exception_class": type(exc).__name__},
    )
    if isinstance(exc, ApprovalRateLimitAuditError):
        return HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=AUDIT_WRITE_FAILED,
        )
    return HTTPException(
        status_code=http_status.HTTP_429_TOO_MANY_REQUESTS,
        detail=TOO_MANY_APPROVAL_STEPS,
        headers={"Retry-After": str(exc.retry_after_seconds)},
    )


async def _no_answer() -> None:
    """The endpoint of the checks that run first. It does nothing itself."""


class CountedFirstRoute(APIRoute):
    """A decision route: the call is counted before its body is read.

    The handler first runs :attr:`checks_before_count` and
    :func:`limit_decision_calls`. A call without a login gets its 401, a
    call of an agent or a service its 403, and a person over the limit the
    429, whatever the body holds. Then the route runs as every other route.
    """

    #: The checks of the route that run before the count: who the caller is.
    checks_before_count: ClassVar[Sequence[params.Depends]] = ()

    def get_route_handler(self) -> _Handler:
        handler = super().get_route_handler()
        first: _Handler | None = None

        async def counted(request: Request) -> Response:
            nonlocal first
            if first is None:
                # Built on the first call: the app of the request holds the
                # replaced checks of a test (``dependency_overrides``).
                first = APIRoute(
                    self.path,
                    _no_answer,
                    dependencies=[*self.checks_before_count, Depends(limit_decision_calls)],
                    dependency_overrides_provider=request.app,
                ).get_route_handler()
            await first(request)
            return await handler(request)

        return counted
