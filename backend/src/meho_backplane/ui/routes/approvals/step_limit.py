# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The per-person limit on approval steps in the web console (#6218).

The console counts the same steps as REST, with the same counters
(:mod:`meho_backplane.operations.approval_rate_limit`):

* a click on Approve or Deny, and a start of "Approve group in order"
  (:class:`CountedClickRoute`, :func:`refuse_decision`);
* a start of the passkey touch (:func:`refuse_touch_start`).

Every decision click of a signed-in person counts.
:class:`CountedClickRoute` counts the click after the session and CSRF
checks and before the form of the click is read. So a click with a
reason that is too long, or with a ticket id that MEHO refuses, counts
like every other click.

A refused step changes nothing. The window of the step comes back with
one plain sentence and the status of the refusal: 429 with a
``Retry-After`` header, or 503 when the touch could not be counted
(:func:`mark_refused`). The window shows again what the person typed
(:func:`posted_form`), so a second try sends the same fields. The answer
carries the header :data:`STEP_REFUSED_HEADER`, so the console script
``approval-step-refused.js`` puts it into the page like a good answer:
htmx does not swap a 4xx or 5xx answer by itself. A plain form post
(without htmx) gets a full page with the sentence
(:func:`refused_step_page`): no script opens a window there.

When the audit row of a refusal cannot be written, the step stays
refused and the answer is 500 ``audit_write_failed``, as for every failed
audit write.
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Any, Final

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse
from fastapi.routing import APIRoute
from starlette.datastructures import FormData
from starlette.exceptions import HTTPException as StarletteHTTPException

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.rbac import require_approvals_access
from meho_backplane.operations.approval_queue import reader_refusal_rule
from meho_backplane.operations.approval_rate_limit import (
    AUDIT_WRITE_FAILED,
    ApprovalRateLimitAuditError,
    ApprovalRateLimitError,
    ApprovalRateLimitUnavailableError,
    count_decision,
    count_touch_start,
)
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.templating import get_templates

__all__ = [
    "STEP_REFUSED_HEADER",
    "CountedClickRoute",
    "StepRefusal",
    "counted_click",
    "mark_refused",
    "posted_form",
    "refuse_decision",
    "refuse_touch_start",
    "refused_step_page",
    "refused_step_window",
    "typed",
]

_Handler = Callable[[Request], Coroutine[Any, Any, Response]]

#: The header of the HTML answer of a refused approval step. The console
#: script ``approval-step-refused.js`` swaps such an answer into the page.
STEP_REFUSED_HEADER: Final[str] = "Meho-Approval-Step-Refused"


@dataclass(frozen=True)
class StepRefusal:
    """Why an approval step was refused, as the console shows it."""

    status_code: int
    text: str
    #: Seconds until the window ends; ``None`` when the step could not be counted.
    retry_after_seconds: int | None = None

    @property
    def not_counted(self) -> bool:
        """The step was refused because MEHO could not count it."""
        return self.retry_after_seconds is None


def _refused(
    error: ApprovalRateLimitError | ApprovalRateLimitUnavailableError | ApprovalRateLimitAuditError,
) -> StepRefusal:
    """Name the refusal on the audit row of the click and build its answer.

    A refusal whose own audit row could not be written is not answered as
    a refusal: it raises 500 ``audit_write_failed``. The step stays
    refused.
    """
    structlog.contextvars.bind_contextvars(
        audit_outcome="refused",
        audit_error={"exception_class": type(error).__name__},
    )
    if isinstance(error, ApprovalRateLimitAuditError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=AUDIT_WRITE_FAILED
        ) from error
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
    except (ApprovalRateLimitError, ApprovalRateLimitAuditError) as exc:
        return _refused(exc)
    return None


async def refuse_touch_start(operator: Operator) -> StepRefusal | None:
    """Count one touch start of *operator*; the refusal when it must not start."""
    try:
        await count_touch_start(operator)
    except (
        ApprovalRateLimitError,
        ApprovalRateLimitUnavailableError,
        ApprovalRateLimitAuditError,
    ) as exc:
        return _refused(exc)
    return None


def mark_refused[R: Response](response: R, refusal: StepRefusal) -> R:
    """Give *response* the status of *refusal*, its header and ``Retry-After``."""
    response.status_code = refusal.status_code
    response.headers[STEP_REFUSED_HEADER] = "1"
    if refusal.retry_after_seconds is not None:
        response.headers["Retry-After"] = str(refusal.retry_after_seconds)
    return response


async def posted_form(request: Request) -> FormData:
    """The form of a refused step, read only to show it again.

    A body that cannot be read as a form counts as an empty form: the
    step is refused either way.
    """
    try:
        return await request.form()
    except StarletteHTTPException:
        return FormData()


def typed(form: FormData, name: str) -> str:
    """The text the person sent in the field *name* of *form*; ``""`` without one."""
    value = form.get(name)
    return value if isinstance(value, str) else ""


def refused_step_page(request: Request, refusal: StepRefusal, *, reason: str = "") -> HTMLResponse:
    """The full page of a refused step, for a plain form post.

    A plain post replaces the whole page, and no script opens a window on
    the new page. So the sentence of the refusal is in the page itself,
    with the reason the person typed.
    """
    context: dict[str, object] = {
        "refusal": refusal,
        "reason": reason,
        "active_surface": "approvals",
        "page_title": "Approval step refused",
    }
    page = get_templates().TemplateResponse(request, "approvals/step_refused.html", context)
    return mark_refused(page, refusal)


def refused_step_window(
    request: Request, refusal: StepRefusal, *, reason: str = ""
) -> HTMLResponse:
    """The small window of a refused step, when there is no request or list to show."""
    window = get_templates().TemplateResponse(
        request, "approvals/_step_refused.html", {"refusal": refusal, "reason": reason}
    )
    return mark_refused(window, refusal)


async def _keep_session(
    request: Request, session: UISessionContext = Depends(require_ui_session)
) -> None:
    """The endpoint of the session check that runs first. It keeps the session for the count."""
    request.state.approval_step_session = session


class CountedClickRoute(APIRoute):
    """A console decision route: the click is counted before its form is read.

    The handler first runs the session check (the CSRF check ran before
    the route) and the role check of the approval pages, then counts the
    click for the person. Over the limit the
    answer is :meth:`refused_answer`, whatever the form holds. Else the
    route runs as every other route, and FastAPI checks the form fields.

    A subclass says who the person is (:meth:`operator_of`) and builds the
    answer of a refused click (:meth:`refused_answer`).
    """

    async def operator_of(self, session: UISessionContext) -> Operator:
        """The person of *session*, with the role of the stored sign-in."""
        raise NotImplementedError

    async def refused_answer(
        self,
        request: Request,
        session: UISessionContext,
        operator: Operator,
        refusal: StepRefusal,
        form: FormData,
    ) -> Response:
        """The answer of a click of *operator* over the limit; *form* is what the person sent."""
        raise NotImplementedError

    def get_route_handler(self) -> _Handler:
        handler = super().get_route_handler()
        session_check: _Handler | None = None

        async def counted(request: Request) -> Response:
            nonlocal session_check
            if session_check is None:
                # Built on the first call: the app of the request holds the
                # replaced checks of a test (``dependency_overrides``).
                session_check = APIRoute(
                    self.path, _keep_session, dependency_overrides_provider=request.app
                ).get_route_handler()
            await session_check(request)
            session: UISessionContext = request.state.approval_step_session
            operator = await self.operator_of(session)
            # The role check comes before the count: a Reader gets 403
            # ``insufficient_role`` and never the refused answer, which
            # shows the request. The audit row of the attempt still names
            # the rule that refuses a Reader, as REST does.
            rule = reader_refusal_rule(operator)
            if rule is not None:
                structlog.contextvars.bind_contextvars(audit_approval_rule=rule)
            require_approvals_access(operator)
            refusal = await refuse_decision(operator)
            if refusal is not None:
                form = await posted_form(request)
                return await self.refused_answer(request, session, operator, refusal, form)
            return await handler(request)

        return counted


def counted_click[E: Callable[..., Any]](
    router: APIRouter, path: str, route_class: type[CountedClickRoute]
) -> Callable[[E], E]:
    """``@router.post(path, response_class=HTMLResponse)`` for a counted decision route."""

    def add(endpoint: E) -> E:
        router.add_api_route(
            path,
            endpoint,
            methods=["POST"],
            response_class=HTMLResponse,
            route_class_override=route_class,
        )
        return endpoint

    return add
