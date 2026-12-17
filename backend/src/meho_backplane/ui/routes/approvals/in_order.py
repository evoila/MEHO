# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approve the requests of one change ticket in order, from the console (#3597).

The console face of ``meho approvals approve --work-ref REF --in-order``.
The Pending tab, filtered to a change ticket (``work_ref``) with two or
more pending requests, shows an "Approve group in order" button. It opens
a modal that lists the ticket's requests oldest first.

Routes
------

* ``GET /ui/approvals/in-order?work_ref=REF`` -- the modal with the list
  of steps and a Start button. Mints a CSRF token and re-sets the cookie,
  like the detail modal.
* ``POST /ui/approvals/in-order`` (form: ``work_ref``, ``reason``,
  ``confirm_id``, one ``step_id`` per step shown) -- runs the steps on the
  server, oldest first, and renders the modal again with what happened to
  each step.

The run covers only the steps the operator saw
---------------------------------------------

Every form of the modal carries one hidden ``step_id`` for each step it
lists. Before anything is approved, the POST reads the change ticket
again and compares: when a pending request of the ticket is not among the
posted ids (it joined the ticket after the modal was rendered), the run
approves nothing. It shows the list again with the new steps marked, and
the operator starts again from there. The answer of a click over the limit
of decision clicks makes the same comparison: it marks such a step as new
and keeps no yes of the operator (:class:`_InOrderRunRoute`).

How a run goes
--------------

For each request, oldest first:

* approved earlier and ran OK -- skipped;
* approved earlier with a run that failed or never started, or rejected,
  expired or withdrawn -- the run stops (the steps after it may need it);
* approved earlier with a run that has not ended yet -- the run stops,
  and the operator can run it again when that step has ended;
* pending at risk level ``dangerous`` or ``destructive`` -- the run waits.
  The modal shows that step and a button "Approve step k and go on".
  That button posts ``confirm_id`` = the id of that one request, so the
  yes covers only the step the operator saw;
* any other pending request -- approved through the same
  ``_commit_decision`` + ``resume_dispatch_after_approval`` calls the
  single Approve button uses. The run goes on only when the run status is
  ``ok``. ``already_resumed`` means the waiting requester claimed the run,
  not that it ended: the run then polls the row for the stored result
  (:func:`persist_resume_result` writes it when that run ends) and goes
  on only when that result is ``ok``. A failed result, no result within
  ``_RESULT_WAIT_SECONDS``, any other status, or a refusal
  (self-approval, role, already decided, expired) stops it;
* a step whose approval needs a fresh sign-in -- the approve of the
  operator's own change of rights, and of a policy edit that turns approval
  off or lowers a risk level (the same rule as a single approve). The run
  stops there and the modal links to the console login that asks for the
  password again and comes back to this change ticket.
  After the new sign-in the operator starts the run again; the steps that
  ran OK are skipped. Every other step is approved on the session's own
  sign-in, with no new sign-in between steps.

"May I approve this?" sign and self-approval confirmation (#3329)
-----------------------------------------------------------------

The modal shows, for each pending step, whether this person may approve
it and why not: the service checks of ``approve_request``
(:func:`~meho_backplane.operations.approval_rights.approve_right_on_list`),
with no approve for a step that cannot run any more. When a step the run has not
reached yet says no, the modal says where the run will stop. This is not
a new gate: each step's approval checks again. A step the run approved as
a self-approval says so on its row, and the done banner counts them.

Why a server-side sequencer (v0.1-spec §7)
------------------------------------------

Approval stays one decision per request. Each step is an ordinary single
approval with its own checks and its own ``approval.decision`` audit row,
run by the same service calls as the single Approve button. The server
does not add a way to approve without a human: the operator starts the
run, and every dangerous or destructive step needs its own click. A
server-side loop was picked over re-fetching the detail modal once per
step because the server can read each step's run result before it goes
on, without a round trip per step. Each form the run renders (Start, and
the per-step yes) carries a fresh CSRF token, and the response re-sets
the cookie, so every POST has a matching pair.

When the run stops, the modal names the step it stopped at, why, and the
steps it did not run. Those stay pending. The run is not one transaction:
the steps it already approved stay approved.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import quote

import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse
from starlette.datastructures import FormData

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations.approval_context import resolve_reviewer_context
from meho_backplane.operations.approval_outcome import AWAITING_APPROVAL, _uuid_or_none
from meho_backplane.operations.approval_queue import (
    MAX_REASON_LENGTH,
    ApprovalResultState,
    ApprovePolicy,
    approval_result_state,
    get_request,
    list_pending,
    load_approve_policy,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approval_rights import (
    WEB_APPROVAL_HINT,
    ApproveRight,
    approve_right_on_list,
    self_approval_confirmation,
)
from meho_backplane.operations.approved_reveal import (
    WAITING_FOR_REQUESTER,
    is_write_reveal,
    result_waiting_for_requester,
    runs_when_called_again,
    show_value_step_for,
    waits_for_requester,
)
from meho_backplane.operations.uncertain_outcome import UNCERTAIN_ADVICE, UNCERTAIN_OUTCOME
from meho_backplane.ui.auth.middleware import UISessionContext
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.references import OperationRef
from meho_backplane.ui.routes.approvals import routes as _routes
from meho_backplane.ui.routes.approvals.access import require_ui_approvals_access
from meho_backplane.ui.routes.approvals.render import (
    RESULT_STATE_PILL,
    STATUS_PILL_CLASS,
    operation_of,
    operations_for,
    project_request_to_view,
    set_csrf_cookie,
)
from meho_backplane.ui.routes.approvals.sign_in import fresh_sign_in_url
from meho_backplane.ui.routes.approvals.step_limit import (
    StepRefusal,
    counted_click,
    mark_refused,
    refused_step_page,
    refused_step_window,
    typed,
)
from meho_backplane.ui.routes.approvals.touch_attempts import failed_start_note
from meho_backplane.ui.routes.work_ref_form import (
    filter_work_ref,
    mark_work_ref_refused,
    refused_filter_text,
)
from meho_backplane.ui.templating import get_templates
from meho_backplane.work_ref import WorkRefError

__all__ = ["build_in_order_router", "group_warnings"]

log = structlog.get_logger(__name__)

#: Risk levels at which the run waits for the operator's yes on that step.
_CONFIRM_LEVELS: Final[frozenset[str]] = frozenset({"dangerous", "destructive"})

#: Rows per page when the run reads the change ticket (the REST list cap).
#: The run reads every page, so a group larger than this is complete.
_PAGE: Final[int] = 500

#: How long the run waits for the stored result of a step another caller
#: claimed (``already_resumed``), and how often it looks.
_RESULT_WAIT_SECONDS: Final[float] = 30.0
_RESULT_POLL_SECONDS: Final[float] = 0.5

_ONE_USE: Final[str] = (
    "An approval is used once, so this step cannot run again from here. "
    "Ask the requester to send it again."
)

_NOT_ENDED: Final[str] = (
    "Its run has not ended yet, or no result was stored. "
    "Check the step and run this again when it has ended."
)

_SIGN_IN_AGAIN: Final[str] = (
    "This step needs a new sign-in: approving your own change of rights, or an "
    "edit that turns approval off or lowers a risk level, needs a fresh sign-in. "
    "Sign in again, then start this run again. The steps that ran OK are skipped."
)

_TOUCH_NEEDED: Final[str] = (
    "This step needs your passkey touch. Open the request, approve it there "
    "with your passkey, then start this run again. The steps that ran OK are skipped."
)

#: The machine-readable prefix of a refusal that a new sign-in fixes.
_SIGN_IN_PREFIX: Final[str] = "fresh_sign_in_required"

_require_session = Depends(require_ui_approvals_access)


@dataclass
class _Step:
    """One request of the change ticket and what the run did with it."""

    step: int
    row: ApprovalRequest
    #: ``planned`` (not started), ``skipped``, ``approved``, ``waiting``,
    #: ``stopped``, or ``not_run``.
    outcome: str = "planned"
    detail: str | None = None
    #: The approval was refused because it needs a new sign-in.
    sign_in_needed: bool = False
    #: Whether this person may approve the step; ``None`` when not pending.
    right: ApproveRight | None = None
    #: The confirmation line when this run approved the step as a self-approval.
    self_approval: str | None = None
    #: The id of the request a step of this step's run made, when MEHO knows it.
    step_request_id: uuid.UUID | None = None

    @property
    def safety_level(self) -> str | None:
        level = (self.row.proposed_effect or {}).get("safety_level")
        return level if isinstance(level, str) else None


@dataclass
class _Run:
    steps: list[_Step]
    approved_now: int = 0
    #: How many of the steps approved now were this person's own changes.
    self_approved_now: int = 0
    #: The step the run waits at for a yes, or the step it stopped at.
    waiting: _Step | None = None
    stopped: _Step | None = None
    #: The run stopped because the step's approval needs a new sign-in.
    sign_in_needed: bool = False
    #: Pending steps the operator was not shown; the run approved nothing.
    unseen: list[_Step] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def build_in_order_router() -> APIRouter:
    """Build the ``/ui/approvals/in-order`` routes.

    Included ahead of the ``/ui/approvals/{request_id}`` slug route so the
    literal ``in-order`` segment is never read as a request id.
    """
    router = APIRouter(tags=["ui-approvals"])

    @router.get("/ui/approvals/in-order", response_class=HTMLResponse)
    async def approvals_in_order_plan(
        request: Request,
        session: UISessionContext = _require_session,
        work_ref: str = Query(),
    ) -> HTMLResponse:
        """Render the in-order modal with the steps and a Start button."""
        ref, refused = _ticket(work_ref)
        if refused is not None:
            return _render_refused(request, refused)
        operator = await _routes._resolve_operator(session)
        run = _Run(steps=await _load_steps(operator, ref))
        run.warnings = group_warnings([s.row for s in run.steps])
        return await _render(request, session, ref, run, reason="", started=False)

    @counted_click(router, "/ui/approvals/in-order", _InOrderRunRoute)
    async def approvals_in_order_run(
        request: Request,
        session: UISessionContext = _require_session,
        work_ref: str = Form(),
        reason: str = Form(default="", max_length=MAX_REASON_LENGTH),
        confirm_id: str = Form(default=""),
        step_id: list[str] = Form(default_factory=list),
    ) -> HTMLResponse:
        """Run the steps in order; render what happened to each."""
        ref, refused = _ticket(work_ref)
        if refused is not None:
            return _render_refused(request, refused)
        operator = await _routes._resolve_operator(session)
        confirmed = _parse_confirm_id(confirm_id)
        shown = {_parse_request_id(raw, "step_id") for raw in step_id}
        run = _Run(steps=await _load_steps(operator, ref))
        run.warnings = group_warnings([s.row for s in run.steps])
        run.unseen = _unseen_pending(run.steps, shown)
        if run.unseen:
            log.info(
                "ui_approval_in_order_unseen_steps",
                work_ref=ref,
                unseen=[str(s.row.id) for s in run.unseen],
                operator_sub=operator.sub,
            )
            return await _render(request, session, ref, run, reason=reason, started=False)
        await _run_steps(
            operator, run, reason=reason, confirmed=confirmed, session_id=session.session_id
        )
        response = await _render(request, session, ref, run, reason=reason, started=True)
        if run.approved_now:
            # Refresh the bell and the history list, but keep this modal
            # open: ``meho:approval-decided`` would close it.
            response.headers["HX-Trigger"] = "meho:approval-bump"
        return response

    return router


class _InOrderRunRoute(_routes.DecisionClickRoute):
    """The start of "Approve group in order": the click is counted first.

    A person over the limit of decision clicks gets the list back with one
    sentence. The run approves nothing. The form of the list holds again
    what the person sent: the ticket, the reason, and the step they said
    yes to. A ticket id that MEHO refuses has no list to show, so its
    answer is the small window with the same sentence.

    The list is read again for this answer, so it can hold a pending step
    that the person has not seen: one that joined the change ticket after
    the form they sent was shown. Then the answer marks that step as new,
    drops the yes the person sent, and offers a fresh Start, as the run
    does for a new step. A second try can so never approve a step the
    person was not shown.
    """

    async def refused_answer(
        self,
        request: Request,
        session: UISessionContext,
        operator: Operator,
        refusal: StepRefusal,
        form: FormData,
    ) -> Response:
        reason = typed(form, "reason")
        if not _routes._is_htmx(request):
            return refused_step_page(request, refusal, reason=reason)
        ref, ticket_refused = _ticket(typed(form, "work_ref"))
        if ticket_refused is not None:
            return refused_step_window(request, refusal, reason=reason)
        run = _Run(steps=await _load_steps(operator, ref), warnings=[refusal.text])
        run.unseen = _unseen_pending(run.steps, _posted_step_ids(form))
        if not run.unseen:
            run.waiting = _asked_about(run.steps, typed(form, "confirm_id"))
        answer = await _render(request, session, ref, run, reason=reason, started=False)
        return mark_refused(answer, refusal)


def _posted_step_ids(form: FormData) -> set[uuid.UUID]:
    """The ids of the steps the form of a refused click listed.

    A value that is no request id names no step. So a pending step is in
    this set only when the form the person sent really listed it.
    """
    shown: set[uuid.UUID] = set()
    for raw in form.getlist("step_id"):
        if not isinstance(raw, str):
            continue
        try:
            shown.add(uuid.UUID(raw))
        except ValueError:
            continue
    return shown


def _asked_about(steps: list[_Step], raw_confirm_id: str) -> _Step | None:
    """The pending step the person said yes to in a click that was refused.

    The window asks about that step again, so a second try sends the same
    yes. ``None`` when the form named no such step.
    """
    try:
        confirmed = uuid.UUID(raw_confirm_id)
    except ValueError:
        return None
    pending = ApprovalRequestStatus.PENDING.value
    for step in steps:
        if (
            step.row.id == confirmed
            and step.row.status == pending
            and step.safety_level in _CONFIRM_LEVELS
        ):
            step.outcome = "waiting"
            return step
    return None


def _ticket(raw: str) -> tuple[str, str | None]:
    """The change ticket of the page, checked like the approvals search box.

    Returns the ticket, or the refusal text when the value breaks the rule.
    The page needs a ticket, so a blank value is refused too. The ticket is
    kept as typed, so the window lists the same requests as the Pending tab
    filtered by the same text.
    """
    try:
        ref = filter_work_ref(raw)
    except WorkRefError as exc:
        return raw, refused_filter_text(exc)
    if ref is None:
        blank = WorkRefError("work_ref must name a change ticket", rule="empty")
        return raw, refused_filter_text(blank)
    return ref, None


def _render_refused(request: Request, text: str) -> HTMLResponse:
    """The modal for a refused ticket id: the rule text, no steps, a 422."""
    response = get_templates().TemplateResponse(
        request, "approvals/_in_order_refused.html", {"work_ref_error": text}
    )
    mark_work_ref_refused(response)
    return response


def _parse_confirm_id(raw: str) -> uuid.UUID | None:
    if not raw:
        return None
    return _parse_request_id(raw, "confirm_id")


def _parse_request_id(raw: str, name: str) -> uuid.UUID:
    try:
        return uuid.UUID(raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{name} is not a request id") from exc


def _unseen_pending(steps: list[_Step], shown: set[uuid.UUID]) -> list[_Step]:
    """The pending steps whose id the form did not post.

    The form posts the id of every step it listed. A pending step that is
    not among them joined the change ticket after the modal was rendered,
    so the operator has not seen it.
    """
    pending = ApprovalRequestStatus.PENDING.value
    return [s for s in steps if s.row.status == pending and s.row.id not in shown]


async def _load_steps(operator: Operator, work_ref: str) -> list[_Step]:
    """Read every request of *work_ref* in the operator's tenant, oldest first.

    Reads page after page until a short page, so a change ticket with more
    requests than one page holds is still complete. Each pending step gets
    the answer whether *operator* may approve it (#3329).
    """
    rows: list[ApprovalRequest] = []
    async with get_sessionmaker()() as db_session:
        policy = await load_approve_policy(operator.tenant_id, db_session)
        while True:
            page = await list_pending(
                db_session,
                tenant_id=operator.tenant_id,
                status=None,
                work_ref=work_ref,
                limit=_PAGE,
                offset=len(rows),
                order="oldest",
            )
            rows.extend(page)
            if len(page) < _PAGE:
                break
    return [
        _Step(step=n, row=row, right=_right_if_pending(operator, row, policy))
        for n, row in enumerate(rows, start=1)
    ]


def _right_if_pending(
    operator: Operator, row: ApprovalRequest, policy: ApprovePolicy
) -> ApproveRight | None:
    if row.status != ApprovalRequestStatus.PENDING.value:
        return None
    return approve_right_on_list(operator, row, policy=policy)


def _next_refused(run: _Run) -> _Step | None:
    """The first step the run has not approved and the person may not approve.

    Shown before the Start and the per-step yes: the run will stop there.
    A step the run already stopped at is in the stopped banner instead.
    """
    for step in run.steps:
        if step.outcome == "stopped" or step.right is None or step.right.may_approve:
            continue
        return step
    return None


def group_warnings(rows: list[ApprovalRequest]) -> list[str]:
    """Say when oldest first may not be the order the steps depend on.

    Two cases: the requests come from more than one requester, or two
    requests have the same creation time (the list then breaks the tie on
    the id, which says nothing about the order).
    """
    warnings: list[str] = []
    subs = sorted({row.principal_sub for row in rows})
    if len(subs) > 1:
        warnings.append(
            f"This change ticket has requests from {len(subs)} requesters "
            f"({', '.join(subs)}). Oldest first is the right order only for "
            "one chain sent by one requester."
        )
    for n in range(1, len(rows)):
        if rows[n - 1].created_at >= rows[n].created_at:
            warnings.append(
                f"Steps {n} and {n + 1} were created at the same time, so MEHO "
                "cannot tell which comes first."
            )
    return warnings


async def _run_steps(
    operator: Operator,
    run: _Run,
    *,
    reason: str,
    confirmed: uuid.UUID | None,
    session_id: uuid.UUID,
) -> None:
    """Go through the steps oldest first until the end, a wait, or a stop."""
    for step in run.steps:
        if run.waiting is not None or run.stopped is not None:
            step.outcome = "not_run"
            continue
        await _run_step(operator, step, reason=reason, confirmed=confirmed, session_id=session_id)
        if step.outcome == "approved":
            run.approved_now += 1
            if step.self_approval:
                run.self_approved_now += 1
        elif step.outcome == "waiting":
            run.waiting = step
        elif step.outcome == "stopped":
            run.stopped = step
            run.sign_in_needed = step.sign_in_needed


def _requester_runs(row: ApprovalRequest) -> str:
    """Who runs a request that waits for the person who asked, and how: full sentences.

    The words are those of the approve answer
    (:func:`~meho_backplane.operations.requester_run_text.approved_step`).
    """
    if runs_when_called_again(row):
        return (
            "When a hosted agent run asked and still waits, it runs in that wait. "
            "Else it runs once, when the person who asked sends the call once more."
        )
    return f"It runs once, when the person who asked {show_value_step_for(row)}."


def _settle_approved_step(step: _Step) -> None:
    """Say what an earlier approval of *step* means for this run."""
    state = approval_result_state(step.row)
    if state == ApprovalResultState.EXECUTED:
        step.outcome, step.detail = "skipped", "Approved earlier and ran OK."
    elif state == ApprovalResultState.STARTED:
        step.outcome, step.detail = "stopped", f"Approved earlier. {_NOT_ENDED}"
    elif state == ApprovalResultState.UNCERTAIN:
        step.outcome, step.detail = "stopped", f"Approved earlier. {UNCERTAIN_ADVICE}"
    elif state == ApprovalResultState.NOT_STARTED and waits_for_requester(step.row):
        # Not a failed run: it runs only for the person who asked, and that
        # has not happened yet.
        step.outcome, step.detail = (
            "stopped",
            f"Approved earlier. It did not run yet. {_requester_runs(step.row)} "
            "The steps after it wait until then.",
        )
    elif (step.row.resume_result or {}).get("status") == AWAITING_APPROVAL:
        stored = step.row.resume_result or {}
        step.step_request_id = _step_request_id(stored.get("extras"))
        step.outcome = "stopped"
        step.detail = f"Approved earlier. {_waits_for_step_detail(step.step_request_id)}"
    else:
        step.outcome = "stopped"
        step.detail = f"Approved earlier, but its run did not end OK. {_ONE_USE}"


async def _run_step(
    operator: Operator,
    step: _Step,
    *,
    reason: str,
    confirmed: uuid.UUID | None,
    session_id: uuid.UUID,
) -> None:
    row = step.row
    if row.status == ApprovalRequestStatus.APPROVED.value:
        _settle_approved_step(step)
        return
    if row.status != ApprovalRequestStatus.PENDING.value:
        step.outcome = "stopped"
        step.detail = f"This step is {row.status}. The steps after it may need it."
        return
    if step.safety_level in _CONFIRM_LEVELS and row.id != confirmed:
        step.outcome = "waiting"
        return

    approved = await _approve_step(operator, step, reason=reason, session_id=session_id)
    if approved is None:
        return
    # The step is approved now: say so when it was the person's own change
    # (#3329), whatever its run does next. The sign is no longer needed.
    step.self_approval = self_approval_confirmation(getattr(approved, "_approval_rule", None))
    step.right = None
    result = await resume_dispatch_after_approval(operator=operator, request=approved, params=None)
    status = getattr(result, "status", None)
    log.info(
        "ui_approval_in_order_step",
        approval_request_id=str(row.id),
        work_ref=row.work_ref,
        step=step.step,
        op_id=row.op_id,
        dispatch_status=status,
        operator_sub=operator.sub,
    )
    step.row = approved
    if status == "ok":
        step.outcome, step.detail = "approved", "Ran OK."
    elif status == WAITING_FOR_REQUESTER and is_write_reveal(approved):
        # The change happens only when the person who asked gets the
        # value, so the steps after it must not run before it.
        step.outcome, step.detail = (
            "stopped",
            f"Approved. It did not run yet. {_requester_runs(approved)} "
            "The steps after it wait until then.",
        )
    elif status == WAITING_FOR_REQUESTER:
        # The next step of the approve answer: it names where the person
        # who asked runs the request.
        step.outcome, step.detail = (
            "approved",
            result_waiting_for_requester(approved).extras["next_step"],
        )
    elif status == "already_resumed":
        await _wait_for_stored_result(step)
    elif (getattr(result, "extras", None) or {}).get("execution_outcome") == UNCERTAIN_OUTCOME:
        step.outcome, step.detail = (
            "stopped",
            f"Approved, but the outcome is unknown. {UNCERTAIN_ADVICE}",
        )
    else:
        _stop_on_run_status(
            step, status, getattr(result, "error", None), getattr(result, "extras", None)
        )


async def _approve_step(
    operator: Operator, step: _Step, *, reason: str, session_id: uuid.UUID
) -> ApprovalRequest | None:
    """Approve *step*; on a refusal say why on the step and return ``None``."""
    try:
        return await _routes._commit_decision(
            operator=operator,
            request_id=step.row.id,
            decision="approved",
            reason=reason,
            # A passkey touch of this step that could not start in the
            # approval window goes on the audit row of this approve too.
            amend_auth=failed_start_note(session_id, step.row.id, tenant_id=operator.tenant_id),
        )
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        if detail.startswith(_SIGN_IN_PREFIX):
            step.outcome, step.detail, step.sign_in_needed = "stopped", _SIGN_IN_AGAIN, True
        elif _routes._refusal_code(detail) == _routes.TOUCH_REQUIRED_CODE:
            # APPROVAL_PRESENCE_TOUCH=required (#6216): the list approves no
            # dangerous or destructive step without the passkey touch.
            step.outcome, step.detail = "stopped", _TOUCH_NEEDED
        else:
            step.outcome = "stopped"
            step.detail = f"The approval was refused: {detail} {WEB_APPROVAL_HINT}"
        return None


def _step_request_id(extras: object) -> uuid.UUID | None:
    """The id of the request a step of the run made, from the run's *extras*.

    ``None`` when ``approval_request_id`` is missing or is not a UUID.
    """
    raw = extras.get("approval_request_id") if isinstance(extras, dict) else None
    return _uuid_or_none(raw)


def _waits_for_step_detail(request_id: uuid.UUID | None) -> str:
    """What a step says when a step of its run asked for its own approval.

    Nothing failed, so the sentence does not say so. It says what happened,
    so it stays true after that request is decided. *request_id* names the
    new request, when MEHO knows it (:func:`_step_request_id`).
    """
    where = (
        f"Its request is {request_id}."
        if request_id is not None
        else "Find that request in the list of all requests."
    )
    return f"A step of this operation asked for its own approval. {where}"


def _stop_on_run_status(step: _Step, status: object, error: object, extras: object = None) -> None:
    if status == AWAITING_APPROVAL:
        step.step_request_id = _step_request_id(extras)
        step.outcome = "stopped"
        step.detail = f"Approved. {_waits_for_step_detail(step.step_request_id)}"
        return
    ended = f"Approved, but the run ended with '{status}'"
    if error:
        ended += f": {error}"
    step.outcome, step.detail = "stopped", f"{ended}. {_ONE_USE}"


async def _wait_for_stored_result(step: _Step) -> None:
    """Wait for the result of a step the waiting requester is running.

    ``already_resumed`` only says another caller claimed the run. The run
    may still be going, and it may fail. So the step counts as done only
    when the stored result on the row says ``ok``. A failed result stops
    the run. No result within ``_RESULT_WAIT_SECONDS`` also stops it: the
    outcome is unknown, and the steps after it may depend on it.
    """
    row = step.row
    deadline = asyncio.get_running_loop().time() + _RESULT_WAIT_SECONDS
    while True:
        async with get_sessionmaker()() as db_session:
            fresh = await get_request(db_session, tenant_id=row.tenant_id, request_id=row.id)
        step.row = fresh
        state = approval_result_state(fresh)
        if state == ApprovalResultState.EXECUTED:
            step.outcome, step.detail = "approved", "The waiting requester ran it. Ran OK."
            return
        if state == ApprovalResultState.UNCERTAIN:
            step.outcome = "stopped"
            step.detail = f"The waiting requester ran it. {UNCERTAIN_ADVICE}"
            return
        if state == ApprovalResultState.FAILED:
            stored = fresh.resume_result or {}
            _stop_on_run_status(
                step, stored.get("status"), stored.get("error"), stored.get("extras")
            )
            step.detail = f"The waiting requester ran it. {step.detail}"
            return
        if asyncio.get_running_loop().time() >= deadline:
            step.outcome = "stopped"
            step.detail = f"Approved; the waiting requester is running it. {_NOT_ENDED}"
            return
        await asyncio.sleep(_RESULT_POLL_SECONDS)


async def _render(
    request: Request,
    session: UISessionContext,
    work_ref: str,
    run: _Run,
    *,
    reason: str,
    started: bool,
) -> HTMLResponse:
    waiting_context: Any = None
    if run.waiting is not None:
        async with get_sessionmaker()() as db_session:
            waiting_context = await resolve_reviewer_context(db_session, run.waiting.row)
    csrf_token = mint_csrf_token(str(session.session_id))
    # Every step of the group shows its operation, the same as a list row.
    operations = await operations_for(
        get_sessionmaker(), tenant_id=session.tenant_id, rows=[s.row for s in run.steps]
    )
    pending = sum(1 for s in run.steps if s.row.status == ApprovalRequestStatus.PENDING.value)
    context: dict[str, object] = {
        "work_ref": work_ref,
        "steps": [_project_step(s, operations) for s in run.steps],
        "total": len(run.steps),
        "pending": pending,
        "started": started,
        "warnings": run.warnings,
        "waiting": _project_step(run.waiting, operations) if run.waiting else None,
        "waiting_context": waiting_context,
        "stopped": _project_step(run.stopped, operations) if run.stopped else None,
        "unseen": [_project_step(s, operations) for s in run.unseen],
        "sign_in_url": (fresh_sign_in_url(_ticket_page(work_ref)) if run.sign_in_needed else None),
        "approved_now": run.approved_now,
        "self_approved_now": run.self_approved_now,
        "next_refused": _project_step(refused, operations)
        if (refused := _next_refused(run))
        else None,
        "reason": reason,
        "csrf_token": csrf_token,
        "status_pill_class": STATUS_PILL_CLASS,
        "result_state_pill": RESULT_STATE_PILL,
    }
    response = get_templates().TemplateResponse(request, "approvals/_in_order.html", context)
    set_csrf_cookie(response, csrf_token)
    return response


def _ticket_page(work_ref: str) -> str:
    """The Pending tab filtered to *work_ref*: where the new sign-in comes back to."""
    return f"/ui/approvals?tab=pending&work_ref={quote(work_ref, safe='')}"


def _project_step(step: _Step, operations: dict[tuple[str, str], OperationRef]) -> dict[str, Any]:
    return {
        "step": step.step,
        "request": project_request_to_view(step.row, operation=operation_of(operations, step.row)),
        "safety_level": step.safety_level,
        "outcome": step.outcome,
        "detail": step.detail,
        "right": step.right,
        "self_approval": step.self_approval,
        "step_request_id": str(step.step_request_id) if step.step_request_id else None,
        # Set when approving the step runs nothing: who runs it, and how.
        "requester_runs": _requester_runs(step.row) if waits_for_requester(step.row) else None,
    }
