# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size — pre-existing >600-line approvals console
# BFF; #274 adds one exception import + one handler branch, not a split.

"""Approvals UI routes: a notifications bell + approve/deny modal over a session BFF.

Initiative #1775 (G10.7 Operator-console hardening), Task #1778.

The approval queue and its decision endpoints already exist (Goal #800).
This surface is the operator-console face of them: a bell/badge in the
app-shell, refreshed every few seconds while the page is visible
(``approvals-bell.js``, #3758), opening a modal that approves or denies a
pending request.

Why a session BFF and not the Bearer ``/api/v1/approvals/*`` routes
-------------------------------------------------------------------

The REST approval routes (``api/v1/approvals.py``) are Bearer-gated
(``_require_operator`` -> ``require_role(TenantRole.OPERATOR)`` over a
verified JWT). A browser carrying only the BFF session cookie + the CSRF
double-submit token cannot authenticate them. So this module adds
``/ui/approvals`` sub-routes that are ``require_ui_session`` + CSRF-gated
and call the :mod:`~meho_backplane.operations.approval_queue` **service**
in-process (``list_pending`` / ``get_request`` / ``approve_request`` /
``reject_request``) -- the same console-surface pattern the corpus / kb /
memory surfaces use. The in-process call keeps the synchronous-audit
binding and avoids a self-HTTP hop that the cookie could not auth anyway.

Access model -- operator-or-approver, parity with REST (#3243 / #3282)
----------------------------------------------------------------------

Every ``/ui/approvals*`` route asks the check of the REST approvals plane
(:mod:`.access` + CSRF, which runs
:func:`~meho_backplane.auth.rbac.require_approvals_access`): a Reader with
no ``approver`` capability gets ``403 insufficient_role`` on the pages and
on the decision POSTs alike, as on REST. The bell badge is the one
exception: every console page loads it, so it shows no count to such a
login instead of refusing. The **decision** POSTs also
carry the same access model the Bearer REST plane adopted in #3243/#3270:
``approve_request`` / ``reject_request`` run the shared service gate
``_check_reviewer_role``, which admits a principal that is
``operator``-or-higher **or** carries the orthogonal ``approver``
capability (``Operator.approver``). MEHO does not set this flag from a
token claim, and no role gives it today, so no ``read_only`` approver can
be set up yet. A ``read_only`` principal without the flag is refused
(403), in the console and over REST/CLI alike. The capability is scoped
to the approvals decision: it grants no dispatch or other
``require_role``-gated console surface (those never read
``operator.approver``), and the ``sub``-keyed self-approval refusal
(#1401) is unchanged -- an approver cannot decide a request it parked.

Route inventory
---------------

* ``GET /ui/approvals/badge`` -- the live pending count, rendered as the
  bell badge fragment. The app-shell bell loads it on ``hx-trigger="load"``
  to seed the count authoritatively; the SSE stream keeps it live after.
  Always pending-only -- it counts *actionable* work, never decided rows.
* ``GET /ui/approvals`` -- content-negotiated (#1827). A normal navigation
  (sidebar link, bookmark, hard-refresh -- no ``HX-Request`` header)
  renders the **full-page console** (``extends base.html``): status tabs
  (Pending / Approved / Rejected / Expired / All), a work_ref filter, and
  the decision-history list. The bell's ``hx-get`` carries ``HX-Request:
  true`` and keeps getting the existing **pending panel** modal fragment,
  so the bell-click flow is unchanged. The panel lists oldest first, with
  "Step k of N" per row, when a change ticket (``work_ref``) has two or
  more pending requests (#3596); otherwise newest first.
* ``GET /ui/approvals/list`` -- the decision-history partial (#1827): the
  HTMX swap target for the status tabs / work_ref filter / "load more"
  offset pager on the full page. Reuses ``list_pending`` with an explicit
  ``status`` (``None`` for the All tab), an optional ``work_ref``, and a
  real ``offset`` pager (not the badge's 50-row glance cap). ``order``
  (#3596) is the oldest/newest toggle; empty means oldest first on the
  Pending tab when a change ticket has two or more pending requests, else
  newest first.
* ``GET /ui/approvals/{id}`` -- the request-detail modal fragment
  (op_id / connector_id / proposed_effect / requester principal_sub /
  created_at) with Approve + Deny buttons. A **decided** row (#1827)
  renders read-only: a decision banner ("Approved by X" / "Rejected by X")
  and no Approve/Deny actions. Mints + re-sets the ``meho_csrf`` cookie so
  the modal's own ``hx-headers`` echo lines up with the cookie (the modal
  render rotates it -- #1693 / #1754).
* ``POST /ui/approvals/{id}/approve`` -- approve in-process, start the
  parked op in the background and answer at once (#5110), record the
  add-on step event. ``GET /ui/approvals/{id}/run`` and ``.../row``
  (:mod:`.run_watch`) show the run as it is now.
* ``POST /ui/approvals/{id}/reject`` -- reject in-process, publish.

The ``params`` / ``params_hash`` columns are internal (swap-defence +
re-dispatch input) and are **never** projected onto any of these views or
the badge -- the projection in :mod:`.render` omits them by construction.

"May I approve this?" sign and the Approve and Deny buttons (#1401, #3328, #3329)
------------------------------------------------------------------------------

The modal shows, for a pending request, whether this person may approve
it and why not. The answer comes from
:func:`~meho_backplane.operations.approval_rights.approve_right`. It asks
the function that ``approve_request`` and ``reject_request`` ask: the
role rules of a change of rights, then the one approve rule with the
person's role, the level in force and the stricter entries of the stored
policy files (read once per page), then the role the operation needs.

The server asks the same checks for a reject as for an approve. So a
person who may not approve a request may not deny it either. When the
answer is no, the **Approve** button is disabled and the window shows no
**Deny** button. The person who asked takes their own request back with
``meho approvals withdraw``.

This adds no new gate. The button state is UX only: the approve POST
runs ``approve_request`` and the deny POST runs ``reject_request``. Each
checks again and answers 403
(:class:`SelfApprovalForbiddenError`, :class:`ApprovalGroupForbiddenError`,
:class:`ApprovalRoleFloorError`)
with the plain refusal text in the re-rendered modal. After a refused
approve the hint follows that the web interface is the normal place to
approve (the same sentence the command line prints). After a
self-approval the outcome card says so, with the rule that allowed it.

Tenant isolation
----------------

Every read + decision derives ``tenant_id`` from the validated
:class:`UISessionContext` only -- never a query / form field. The service
layer (``list_pending`` WHERE clause, ``_load_for_tenant``) makes a
cross-tenant id indistinguishable from a missing one (404), so the bell +
modal only ever surface this session's tenant's requests.

CSRF
----

The approve/deny POSTs carry the OWASP signed double-submit token on the
button's own ``hx-headers`` (HTMX does not inherit ``hx-headers`` to
children -- the form/button that issues the request must carry it). The
detail-modal GET mints a fresh token and re-sets the ``meho_csrf`` cookie
on the same response so the pair always lines up after the modal swap. The
decision POSTs do **not** re-render that form (they swap the modal body to
a terminal "decided" fragment), so they leave the cookie untouched.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Final

import structlog
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value
from starlette.datastructures import FormData

from meho_backplane.auth.approval_sign_in import (
    WEB_FRESH_SIGN_IN_REMEDIATION,
    ApprovalAuth,
    test_mode_robot_auth,
)
from meho_backplane.auth.fresh_sign_in import fresh_sign_in_challenge
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.rbac import may_read_approvals
from meho_backplane.connectors.linux.script_preview import ScriptPageOutOfRangeError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.operations.approval_chain_blocks import (
    ChainBlock,
    pending_chain_blocks,
)
from meho_backplane.operations.approval_context import (
    ReviewerContext,
    resolve_reviewer_context,
    resolve_target_names,
)
from meho_backplane.operations.approval_deciders import (
    CANNOT_TELL,
    Deciders,
    deciders_of,
    who_may_decide,
)
from meho_backplane.operations.approval_outcome_check import list_outcome_unknown
from meho_backplane.operations.approval_presence import touch_applies
from meho_backplane.operations.approval_queue import (
    MAX_REASON_LENGTH,
    ApprovalAskerBlockedError,
    ApprovalGroupForbiddenError,
    ApprovalListOrder,
    ApprovalNotFoundError,
    ApprovalRequestAlreadyDecidedError,
    ApprovalRequestExpiredError,
    ApprovalRoleFloorError,
    ApprovalSignInTooOldError,
    ApprovalTouchRequiredError,
    ChainPosition,
    DelegatedDecisionForbiddenError,
    DelegatedReasonInvalidError,
    Delegation,
    PreviewBindingMissingError,
    SelfApprovalForbiddenError,
    UnauthorizedApprovalError,
    approve_request,
    count_pending,
    get_decision_delegation,
    get_request,
    list_pending,
    load_approve_policy,
    parse_delegation,
    pending_chain_positions,
    record_approval_step_event,
    reject_request,
)
from meho_backplane.operations.approval_rights import (
    WEB_APPROVAL_HINT,
    ApproveRight,
    ApproveRightReason,
    approve_right,
    cannot_run_on_list,
    refusal_when_change_cannot_run,
    right_when_card_cannot_be_read,
    self_approval_confirmation,
)
from meho_backplane.operations.approval_script import (
    ApprovalScriptGoneError,
    ApprovalScriptMissingError,
    ApprovalScriptUnreadableError,
    read_script_page,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.middleware import UISessionContext, require_ui_session
from meho_backplane.ui.auth.refresh import (
    load_fresh_session,
    verify_access_token_with_refresh,
)
from meho_backplane.ui.csrf import mint_csrf_token
from meho_backplane.ui.routes.approvals.access import require_ui_approvals_access
from meho_backplane.ui.routes.approvals.render import (
    RESULT_STATE_PILL,
    STATUS_PILL_CLASS,
    operation_of,
    operations_for,
    project_request_to_view,
    set_csrf_cookie,
)
from meho_backplane.ui.routes.approvals.run_watch import (
    POLL_SECONDS,
    build_run_watch_router,
    live_runs_for,
    start_approved_run,
)
from meho_backplane.ui.routes.approvals.sign_in import approve_sign_in_state, web_approval_auth
from meho_backplane.ui.routes.approvals.step_limit import (
    CountedClickRoute,
    StepRefusal,
    counted_click,
    mark_refused,
    refused_step_page,
    refused_step_window,
    typed,
)
from meho_backplane.ui.routes.approvals.touch_attempts import failed_start_note
from meho_backplane.ui.routes.approvals.waiting import WaitingFirstPager
from meho_backplane.ui.routes.work_ref_form import (
    filter_work_ref,
    mark_work_ref_refused,
    refused_filter_text,
)
from meho_backplane.ui.templating import get_templates
from meho_backplane.work_ref import WorkRefError
from meho_backplane.yolo_mode import is_test_mode_robot

__all__ = ["AmendApprovalAuth", "build_approvals_router"]

#: A step that runs inside the transaction of an approve and gives back
#: the proof of presence to record (:func:`_commit_decision`).
AmendApprovalAuth = Callable[[AsyncSession, ApprovalAuth], Awaitable[ApprovalAuth]]

log = structlog.get_logger(__name__)

#: Hard cap on the pending requests the panel + badge consider. The bell
#: is a glance surface; an operator with hundreds of unactioned requests
#: has a queue-management problem the bell isn't the answer to. 50 matches
#: the ``list_pending`` default and the dashboard feed-tray DOM cap.
_PENDING_LIMIT: Final[int] = 50

#: Page size for the full-page decision-history list (#1827). The history
#: view is a *browse* surface, not a glance: it pages through every status
#: with a real offset pager, so it must not inherit the badge's 50-row
#: glance cap (which would silently truncate the history). One page is kept
#: small so the first paint is fast; "Load more" advances the offset.
_HISTORY_PAGE_SIZE: Final[int] = 25

#: How many pending requests the Pending tab reads per query when it sorts
#: "waiting for you" first (#6000). The check runs in Python, so the tab
#: reads every pending request of the view, one batch at a time.
_WAITING_SCAN_BATCH: Final[int] = 500

#: The status-tab vocabulary the full-page console exposes. Each entry maps
#: a tab key the template renders to the ``list_pending`` ``status``
#: argument: the five closed ``ApprovalRequestStatus`` values plus an "all"
#: tab that passes ``status=None`` (every state). A query value outside this
#: set is rejected as an unknown tab (422) rather than silently coerced, so
#: a typo'd URL fails loud instead of returning a misleading filtered view.
_HISTORY_TABS: Final[dict[str, str | None]] = {
    "pending": "pending",
    "approved": "approved",
    "rejected": "rejected",
    "expired": "expired",
    "withdrawn": "withdrawn",
    "all": None,
    # Approved requests whose outcome MEHO does not know (#5026). Not a
    # status: the list has its own rule (``list_outcome_unknown``).
    "outcome_unknown": "approved",
}

#: The tab of approved runs whose outcome MEHO does not know (#5026).
_OUTCOME_UNKNOWN_TAB: Final[str] = "outcome_unknown"

#: Default tab when none is supplied. Pending is the actionable queue, so a
#: bare ``/ui/approvals`` lands the operator on the work that needs them.
_DEFAULT_HISTORY_TAB: Final[str] = "pending"

#: The ``partial`` discriminator on ``GET /ui/approvals/list``. The empty
#: default returns the full ``_history.html`` console block (the tab / filter
#: swap target); ``rows`` returns ONLY the page's ``<li>`` rows plus an
#: out-of-band pager re-render -- the "Load more" append response that must
#: NOT carry a second nested console (the #1827 B1 defect). A foreign value is
#: rejected (422) rather than silently coerced.
_HISTORY_PARTIAL_ROWS: Final[str] = "rows"
_HISTORY_PARTIALS: Final[frozenset[str]] = frozenset({"", _HISTORY_PARTIAL_ROWS})

#: The ``order`` choices on the history view (#3596). The empty default
#: means "pick for me": oldest first on the Pending tab when a change ticket
#: has two or more pending requests (so a chain reads in the order it was
#: sent), newest first otherwise. ``oldest`` / ``newest`` are the explicit
#: toggle. A foreign value is rejected (422).
_HISTORY_ORDERS: Final[frozenset[str]] = frozenset({"", "oldest", "newest"})

#: Optional human reason length accepted on the deny form. The audit row
#: stores it verbatim; bounding the wire shape protects the form-body
#: parse against a paste-from-clipboard accident. Shared with the REST
#: bodies so both surfaces accept the same reasons (#3692).
_MAX_REASON_LENGTH: Final[int] = MAX_REASON_LENGTH

#: The known codes a refusal text can start with (``code: text``). Only
#: these go to the ``error_code`` on the audit row of a refused click.
#: The text the console shows for that refusal.
TOUCH_REQUIRED_TEXT: Final[str] = (
    "This approval needs your passkey. Click Approve and touch your passkey when asked."
)
#: The code of an approve refused for want of a passkey touch (#6216).
TOUCH_REQUIRED_CODE: Final[str] = "touch_required"
REFUSAL_CODES: Final[frozenset[str]] = frozenset({"fresh_sign_in_required", TOUCH_REQUIRED_CODE})
#: The ``error_code`` on the audit row of a refused click whose text does
#: not start with a known code and a colon.
REFUSED_CLICK_CODE: Final[str] = "approval_refused"

#: Where a fresh sign-in for an approval brings the person back to.
_APPROVALS_PATH: Final[str] = "/ui/approvals"

#: Module-level ``Depends`` closure for the operator-session gate. Built
#: once (rather than inline) to satisfy ruff B008, matching the convention
#: the corpus / kb / topology / dashboard routes established.
_require_session = Depends(require_ui_approvals_access)
#: The bell badge only: every console page loads it, so it never refuses.
_require_any_session = Depends(require_ui_session)


async def _resolve_operator(session: UISessionContext) -> Operator:
    """Reconstruct the full :class:`Operator` from the BFF session.

    The approval-queue service needs a real :class:`Operator` (it reads
    ``operator.tenant_role`` for the role gate and ``operator.sub`` for the
    self-approval guard + the audit + broadcast principal). The
    :class:`UISessionContext` the middleware hands route handlers carries
    only ``operator_sub`` / ``tenant_id``, so -- mirroring the corpus
    surface and :func:`~meho_backplane.ui.auth.middleware.require_ui_admin`
    -- this loads the decrypted session and presents its (silently
    refreshed) access token to the chassis JWT chain via
    :func:`~meho_backplane.ui.auth.refresh.verify_access_token_with_refresh`.

    Raises :class:`fastapi.HTTPException` 401 when the session was revoked /
    expired between the middleware check and here (the BFF error handler
    maps the ``ui_session_required`` detail to a login redirect for HTML
    requests).
    """
    decrypted = await load_fresh_session(session.session_id)
    if decrypted is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="ui_session_required",
        )
    settings = get_settings()
    _refreshed, operator = await verify_access_token_with_refresh(
        decrypted,
        expected_audience=settings.keycloak_audience,
        request_tenant=session.tenant_id,
    )
    return operator


async def _operator_or_none(session: UISessionContext) -> Operator | None:
    """Return the session's :class:`Operator`, or ``None`` when it cannot be checked.

    The Pending tab uses it to put the requests this person may approve
    first. The list pages are open with the session alone, and a list is
    still useful without that order. So any failed check (a session that
    ended, a tenant switched in another tab, the sign-in service not
    reachable) shows the plain order with no "waiting for you" mark,
    instead of an error. The decision routes keep the strict
    :func:`_resolve_operator`.
    """
    try:
        return await _resolve_operator(session)
    except Exception as exc:
        log.warning("ui_approvals_waiting_order_skipped", error=type(exc).__name__)
        return None


def _is_htmx(request: Request) -> bool:
    """Return whether *request* is an HTMX-driven fetch.

    HTMX 2 sets ``HX-Request: true`` on every directive-driven fetch
    (bell-click ``hx-get``, status-tab swap, pager). Case-insensitive read
    matching the topology / memory / runbooks surfaces' helper. The bell's
    modal-open ``hx-get /ui/approvals`` is the one HTMX caller of the index
    route; a normal navigation (sidebar link, bookmark, hard-refresh) omits
    the header and gets the full page instead.
    """
    return request.headers.get("hx-request", "").lower() == "true"


async def _list_panel_for_session(
    session: UISessionContext,
) -> tuple[
    list[ApprovalRequest],
    dict[uuid.UUID, ChainPosition],
    dict[uuid.UUID, tuple[ChainBlock, ...]],
]:
    """List the pending requests for the bell panel, with chain steps (#3596).

    The panel always lists newest first, so a new request shows at the top.
    A row of a change ticket (``work_ref``) with two or more pending
    requests still shows its "Step k of N" badge. Returns the rows, the step
    of each grouped row, and the earlier steps of each row's ticket that did
    not run OK.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        positions = await pending_chain_positions(db_session, tenant_id=session.tenant_id)
        blocks = await pending_chain_blocks(db_session, tenant_id=session.tenant_id)
        rows = await list_pending(
            db_session,
            tenant_id=session.tenant_id,
            status="pending",
            limit=_PENDING_LIMIT,
            order="newest",
        )
    return rows, positions, blocks


async def _list_history_for_session(
    session: UISessionContext,
    *,
    status_filter: str | None,
    work_ref: str | None,
    offset: int,
    order: ApprovalListOrder,
    outcome_unknown: bool = False,
) -> tuple[list[ApprovalRequest], bool]:
    """Page through this tenant's approval history in *order*.

    Reuses the same ``list_pending`` substrate the badge + panel call, but
    with an explicit ``status`` (``None`` for the All tab) + ``work_ref``
    filter + a real ``offset`` pager. Tenant-isolated by the service WHERE
    clause -- the tenant id comes from the validated session only.

    Over-fetches one row (``limit + 1``) to detect a further page without a
    second count query, then trims to the page size. Returns
    ``(rows, has_more)``; ``has_more`` drives the "Load more" affordance.

    ``outcome_unknown`` (#5026) lists the approved requests whose outcome
    MEHO does not know instead, the same list REST, MCP and the CLI show.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        if outcome_unknown:
            rows = await list_outcome_unknown(
                db_session,
                tenant_id=session.tenant_id,
                work_ref=work_ref,
                limit=_HISTORY_PAGE_SIZE + 1,
                offset=offset,
                order=order,
            )
            return rows[:_HISTORY_PAGE_SIZE], len(rows) > _HISTORY_PAGE_SIZE
        rows = await list_pending(
            db_session,
            tenant_id=session.tenant_id,
            status=status_filter,
            work_ref=work_ref,
            limit=_HISTORY_PAGE_SIZE + 1,
            offset=offset,
            order=order,
        )
    has_more = len(rows) > _HISTORY_PAGE_SIZE
    return rows[:_HISTORY_PAGE_SIZE], has_more


async def _list_pending_waiting_first(
    session: UISessionContext,
    operator: Operator,
    *,
    work_ref: str | None,
    offset: int,
    order: ApprovalListOrder,
) -> tuple[list[ApprovalRequest], bool, set[uuid.UUID]]:
    """Page the Pending tab with the requests *operator* may approve first.

    The split runs over every pending request of the view before the page
    is cut, so a request waiting for this person is on page one even when
    hundreds of newer requests are not. The queue is read in batches of
    :data:`_WAITING_SCAN_BATCH`; :class:`WaitingFirstPager` keeps only the
    rows the page can need. Each batch starts after the last row of the
    batch before (not at a counted offset), so a request decided during the
    scan does not make the scan skip a row. Returns ``(rows, has_more, waiting ids)``.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        pager = WaitingFirstPager(
            operator,
            offset=offset,
            size=_HISTORY_PAGE_SIZE,
            policy=await load_approve_policy(operator.tenant_id, db_session),
        )
        last: ApprovalRequest | None = None
        while True:
            batch = await list_pending(
                db_session,
                tenant_id=session.tenant_id,
                status="pending",
                work_ref=work_ref,
                limit=_WAITING_SCAN_BATCH,
                order=order,
                after=last,
            )
            pager.add(batch)
            if len(batch) < _WAITING_SCAN_BATCH:
                break
            last = batch[-1]
    return pager.page()


async def _cannot_run_on_page(
    tenant_id: uuid.UUID, rows: list[ApprovalRequest]
) -> dict[uuid.UUID, str]:
    """Why nobody can approve each pending row of the page, by request id (#8034).

    A policy import whose stored policy changed after it was asked for
    cannot run, so the row says so and offers no approve. The stored
    policy files are read once for the page, not once per row
    (:func:`~meho_backplane.operations.approval_rights.cannot_run_on_list`).
    The approve still runs the whole check at the click.
    """
    pending = [row for row in rows if row.status == ApprovalRequestStatus.PENDING.value]
    if not pending:
        return {}
    policy = await load_approve_policy(tenant_id)
    found = {row.id: cannot_run_on_list(row, tenant_id, policy) for row in pending}
    return {request_id: reason for request_id, reason in found.items() if reason is not None}


async def _get_request_or_404(session: UISessionContext, request_id: uuid.UUID) -> ApprovalRequest:
    """Fetch one approval request, tenant-isolated, mapping absence to 404."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        try:
            return await get_request(
                db_session,
                tenant_id=session.tenant_id,
                request_id=request_id,
            )
        except ApprovalNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="approval_request_not_found",
            ) from exc


async def _get_request_with_context_or_404(
    session: UISessionContext, request_id: uuid.UUID
) -> tuple[
    ApprovalRequest,
    ReviewerContext,
    Delegation | None,
    ChainPosition | None,
    tuple[ChainBlock, ...],
]:
    """Fetch one request + its resolved reviewer context in one session (#3353).

    The redacted, human-legible judging context (resolved target name,
    subject, parent composite, blast radius, "what will happen" sentence)
    is resolved inside the same session that loads the row, from the shared
    :func:`~meho_backplane.operations.approval_context.resolve_reviewer_context`
    the CLI's ``GET /api/v1/approvals/{id}`` uses -- so the modal and
    ``meho approvals show`` render the same contract and never drift.
    Fail-open: the resolver never raises, so a resolution miss just yields
    an empty context and the modal keeps the raw ids. The delegated-decision
    block (#3692) is read off the decision audit row in the same session so
    the decided banner shows who instructed the approver. The chain step
    (#3596) is read in the same session too: a pending request that shares
    its ``work_ref`` with other pending requests is "step k of N", so the
    modal can name it and ask for one more confirm before an out-of-order
    approve -- whichever link opened the modal. The earlier steps of the
    ticket that are finished and did not run OK are read in the same
    session: those leave the step numbers, so without them a request whose
    prerequisite was refused would read as step 1 with nothing said.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        try:
            row = await get_request(
                db_session,
                tenant_id=session.tenant_id,
                request_id=request_id,
            )
        except ApprovalNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="approval_request_not_found",
            ) from exc
        reviewer_context = await resolve_reviewer_context(db_session, row)
        delegation = await get_decision_delegation(db_session, row)
        chain: ChainPosition | None = None
        blocked: tuple[ChainBlock, ...] = ()
        if row.status == "pending" and row.work_ref is not None:
            positions = await pending_chain_positions(
                db_session, tenant_id=session.tenant_id, work_ref=row.work_ref
            )
            chain = positions.get(row.id)
            blocks = await pending_chain_blocks(
                db_session, tenant_id=session.tenant_id, work_ref=row.work_ref
            )
            blocked = blocks.get(row.id, ())
    return row, reviewer_context, delegation, chain, blocked


def build_approvals_router() -> APIRouter:
    """Construct the ``/ui/approvals*`` :class:`APIRouter`.

    Factory function (not a module-level constant) so a test app can
    construct parallel routers without shared route state -- the same
    convention every surface router (kb / corpus / memory / topology)
    follows. Registered ahead of the stubs aggregate in
    :func:`meho_backplane.ui.routes.build_router`; the literal
    ``badge`` / ``approve`` / ``reject`` segments are registered so they
    never bind as the ``{request_id}`` parameter.
    """
    router = APIRouter(tags=["ui-approvals"])

    # NOTE: the literal ``badge`` / ``list`` segments are registered BEFORE
    # the ``/ui/approvals/{request_id}`` slug route so first-match-wins
    # routing never binds them as the request-id parameter -- the ordering
    # discipline the kb / corpus routers document. ``approve`` / ``reject``
    # are POST, so they never collide with the GET slug route.

    @router.get("/ui/approvals/badge", response_class=HTMLResponse)
    async def approvals_badge(
        request: Request,
        session: UISessionContext = _require_any_session,
    ) -> HTMLResponse:
        """Render the live pending-count badge fragment (delegates below)."""
        return await _render_badge(request, session)

    @router.get("/ui/approvals/list", response_class=HTMLResponse)
    async def approvals_history(
        request: Request,
        session: UISessionContext = _require_session,
        tab: str = Query(default=_DEFAULT_HISTORY_TAB),
        work_ref: str = Query(default=""),
        offset: int = Query(default=0, ge=0),
        partial: str = Query(default=""),
        order: str = Query(default=""),
    ) -> HTMLResponse:
        """Render the decision-history list partial (delegates below).

        ``partial=rows`` returns ONLY the bare ``<li>`` rows for the page
        plus an out-of-band pager re-render -- the "Load more" append
        response. Any other value returns the full ``_history.html`` console
        block (the tab / filter / pager swap target). A query value outside
        the known set is rejected as a 422 rather than silently coerced.
        """
        return await _render_history(request, session, tab, work_ref, offset, order, partial)

    @router.get("/ui/approvals", response_class=HTMLResponse)
    async def approvals_index(
        request: Request,
        session: UISessionContext = _require_session,
        tab: str = Query(default=_DEFAULT_HISTORY_TAB),
        work_ref: str = Query(default=""),
        offset: int = Query(default=0, ge=0),
        order: str = Query(default=""),
    ) -> HTMLResponse:
        """Render the approvals surface, content-negotiated by ``HX-Request``.

        The bell's modal-open ``hx-get`` (``HX-Request: true``) gets the
        existing pending **panel** fragment unchanged; a normal navigation
        gets the full-page **console** with the status tabs + history.
        """
        if _is_htmx(request):
            return await _render_panel(request, session)
        return await _render_index(request, session, tab, work_ref, offset, order)

    @router.get("/ui/approvals/{request_id}", response_class=HTMLResponse)
    async def approval_detail(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_session,
    ) -> HTMLResponse:
        """Render the request-detail + approve/deny modal (delegates below)."""
        return await _render_detail_modal(request, session, request_id)

    @router.get("/ui/approvals/{request_id}/script", response_class=HTMLResponse)
    async def approval_script_page(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_session,
        page: int = Query(default=1, ge=1),
    ) -> HTMLResponse:
        """Render one page of the script block of a waiting script run."""
        return await _render_script_page(request, session, request_id, page)

    @counted_click(router, "/ui/approvals/{request_id}/approve", DecisionClickRoute)
    async def approval_approve(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_session,
        reason: str = Form(default="", max_length=_MAX_REASON_LENGTH),
    ) -> HTMLResponse:
        """Approve a pending request in-process (delegates below)."""
        return await _decide(request, session, request_id, decision="approved", reason=reason)

    @counted_click(router, "/ui/approvals/{request_id}/reject", DecisionClickRoute)
    async def approval_reject(
        request: Request,
        request_id: uuid.UUID,
        session: UISessionContext = _require_session,
        reason: str = Form(default="", max_length=_MAX_REASON_LENGTH),
    ) -> HTMLResponse:
        """Reject a pending request in-process (delegates below)."""
        return await _decide(request, session, request_id, decision="rejected", reason=reason)

    # The card and the list ask these again while a run is going (#5110).
    router.include_router(build_run_watch_router())
    return router


async def _render_badge(request: Request, session: UISessionContext) -> HTMLResponse:
    """Render the bell badge fragment with the live pending count.

    Loaded on ``hx-trigger="load"`` by the app-shell bell so the count is
    authoritative on first paint (the SSE stream only carries *deltas* +
    a recent backlog, not the full pending set). Tenant-scoped via the
    session. A login that may not read the approval requests (the check of
    :func:`~meho_backplane.ui.routes.approvals.access.require_ui_approvals_access`)
    gets no count. A session that cannot be checked (the sign-in service
    does not answer) is an error, never a count of 0: an empty queue and
    an unchecked login must not look the same.
    """
    operator = await _resolve_operator(session)
    readable = may_read_approvals(operator)
    context: dict[str, object] = {"pending_count": await _badge_count(session) if readable else 0}
    return get_templates().TemplateResponse(request, "approvals/_badge.html", context)


async def _badge_count(session: UISessionContext) -> int:
    """The bell's count: every pending request of the tenant.

    A count of its own, not the rows of the bell panel: the panel shows at
    most :data:`_PENDING_LIMIT` rows, and the count goes on past that. The
    bell badge and the Pending list both use it, so the list's starting
    count is the number the bell shows.
    """
    async with get_sessionmaker()() as db_session:
        return await count_pending(db_session, tenant_id=session.tenant_id)


async def _list_baseline(session: UISessionContext, tab: str) -> int | None:
    """The bell's count for a Pending list, taken before its rows are read.

    A request that arrives between the count and the rows is then in the
    list but not in the count, so the new-requests line shows once too
    often, never too seldom. Other tabs get ``None`` and no count query.
    """
    if tab != "pending":
        return None
    return await _badge_count(session)


async def _render_panel(request: Request, session: UISessionContext) -> HTMLResponse:
    """Render the pending-requests panel (the modal body listing the queue)."""
    pending, positions, blocks = await _list_panel_for_session(session)
    operations = await operations_for(get_sessionmaker(), tenant_id=session.tenant_id, rows=pending)
    context: dict[str, object] = {
        "requests": [
            project_request_to_view(
                row,
                chain=positions.get(row.id),
                operation=operation_of(operations, row),
                chain_blocks=blocks.get(row.id, ()),
            )
            for row in pending
        ],
    }
    return get_templates().TemplateResponse(request, "approvals/_panel.html", context)


def _resolve_history_tab(tab: str) -> str:
    """Validate a status-tab key, mapping an unknown one to a 422.

    The query value must be one of :data:`_HISTORY_TABS`. A foreign value
    (a typo'd bookmark, a hand-edited URL) fails loud rather than silently
    coercing to a default that would render a misleading filtered view.
    """
    if tab not in _HISTORY_TABS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown approvals tab '{tab}'.",
        )
    return tab


def _resolve_history_order(order: str) -> str:
    """Validate an ``order`` choice (#3596), mapping an unknown one to a 422."""
    if order not in _HISTORY_ORDERS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown approvals order '{order}'.",
        )
    return order


async def _build_history_context(
    session: UISessionContext,
    tab: str,
    work_ref: str,
    offset: int,
    order: str = "",
) -> dict[str, object]:
    """Assemble the shared context for the history page + its list partial.

    Both the full-page render and the HTMX list-swap render the same row
    projection + pager state, so they share this builder -- the markup is
    identical across a direct navigation and a tab/pager swap. The
    ``work_ref`` filter is applied only when non-blank (a blank box means
    "no work_ref filter", i.e. every request for the active tab). It is
    checked with the shared ticket id rule; a value that breaks it is a 422.

    ``order`` (#3596) is the operator's oldest/newest toggle. When it is
    empty, the Pending tab filtered to one change ticket with two or more
    pending requests lists oldest first, so the steps read in the order they
    were sent. Every other view, the unfiltered Pending tab included, lists
    newest first. The resolved order rides the pager links, so "Load more"
    keeps it.
    """
    tab = _resolve_history_tab(tab)
    order_choice = _resolve_history_order(order)
    try:
        work_ref_filter = filter_work_ref(work_ref)
    except WorkRefError as exc:
        return _history_view(
            tab=tab,
            order="newest",
            order_choice=order_choice,
            work_ref=work_ref,
            requests=[],
            offset=offset,
            has_more=False,
            in_order_work_ref=None,
            work_ref_error=refused_filter_text(exc),
        )
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session:
        positions = await pending_chain_positions(
            db_session, tenant_id=session.tenant_id, work_ref=work_ref_filter
        )
        blocks = await pending_chain_blocks(
            db_session, tenant_id=session.tenant_id, work_ref=work_ref_filter
        )
    pending_tab = tab == "pending"
    resolved_order: ApprovalListOrder
    if order_choice == "oldest" or (
        order_choice == "" and pending_tab and bool(work_ref_filter) and bool(positions)
    ):
        resolved_order = "oldest"
    else:
        resolved_order = "newest"
    operator = await _operator_or_none(session) if pending_tab else None
    waiting: set[uuid.UUID] = set()
    if operator is not None:
        rows, has_more, waiting = await _list_pending_waiting_first(
            session,
            operator,
            work_ref=work_ref_filter,
            offset=offset,
            order=resolved_order,
        )
    else:
        rows, has_more = await _list_history_for_session(
            session,
            status_filter=_HISTORY_TABS[tab],
            work_ref=work_ref_filter,
            offset=offset,
            order=resolved_order,
            outcome_unknown=tab == _OUTCOME_UNKNOWN_TAB,
        )
    # Every row names its target; an "outcome unknown" row names the
    # target to check.
    async with sessionmaker() as db_session:
        target_names = await resolve_target_names(
            db_session, tenant_id=session.tenant_id, requests=rows
        )
    # What each operation does, for the whole page in one statement. An op
    # with no descriptor row is simply absent: the row then says the name is
    # not known rather than showing the id as if it were one.
    operations = await operations_for(sessionmaker, tenant_id=session.tenant_id, rows=rows)
    # Where each approved run is now; a running row asks again (#5110).
    live = await live_runs_for(session.tenant_id, rows)
    cannot_run = await _cannot_run_on_page(session.tenant_id, rows)
    return _history_view(
        tab=tab,
        order=resolved_order,
        order_choice=order_choice,
        work_ref=work_ref_filter or "",
        requests=[
            {
                **project_request_to_view(
                    row,
                    chain=positions.get(row.id),
                    target_name=target_names.get(row.target_id) if row.target_id else None,
                    operation=operation_of(operations, row),
                    chain_blocks=blocks.get(row.id, ()),
                ),
                "live": live.get(row.id),
                "waiting_for_me": row.id in waiting,
                "cannot_run": cannot_run.get(row.id),
            }
            for row in rows
        ],
        offset=offset,
        has_more=has_more,
        # "Approve group in order" (#3597): offered on the Pending tab when
        # the filter names a change ticket with two or more pending requests.
        in_order_work_ref=work_ref_filter if tab == "pending" and positions else None,
    )


def _history_view(
    *,
    tab: str,
    order: str,
    order_choice: str,
    work_ref: str,
    requests: list[dict[str, object]],
    offset: int,
    has_more: bool,
    in_order_work_ref: str | None,
    work_ref_error: str | None = None,
) -> dict[str, object]:
    """The template context of the history page and its list partial.

    ``work_ref_error`` is the text for a refused ticket id search value;
    the list is then empty and the caller answers 422.
    """
    return {
        "requests": requests,
        "poll_seconds": POLL_SECONDS,
        "order": order,
        "order_choice": order_choice,
        "status_pill_class": STATUS_PILL_CLASS,
        "result_state_pill": RESULT_STATE_PILL,
        "active_tab": tab,
        "tabs": list(_HISTORY_TABS),
        "work_ref": work_ref,
        "work_ref_error": work_ref_error,
        "offset": offset,
        "page_size": _HISTORY_PAGE_SIZE,
        "next_offset": offset + _HISTORY_PAGE_SIZE,
        "has_more": has_more,
        "in_order_work_ref": in_order_work_ref,
        "new_notice": work_ref_error is None and tab == "pending",
        "list_baseline": None,
    }


def _history_response(response: HTMLResponse, context: dict[str, object]) -> HTMLResponse:
    """Answer 422 when the context shows a refused ticket id search value."""
    if context["work_ref_error"] is not None:
        mark_work_ref_refused(response)
    return response


async def _render_index(
    request: Request,
    session: UISessionContext,
    tab: str,
    work_ref: str,
    offset: int,
    order: str = "",
) -> HTMLResponse:
    """Render the full-page approvals console for a normal navigation.

    Extends ``base.html`` (chrome + sidebar highlight) and seeds the status
    tabs + work_ref filter + first history page. The status-tab/pager swaps
    re-fetch ``GET /ui/approvals/list`` (the partial) into the list region.
    No CSRF cookie is set here: this surface is read-only (the decision
    POSTs live on the detail modal, which mints its own token).
    """
    baseline = await _list_baseline(session, tab)
    context = await _build_history_context(session, tab, work_ref, offset, order)
    context["list_baseline"] = baseline
    context["active_surface"] = "approvals"
    context["page_title"] = "Approvals"
    return _history_response(
        get_templates().TemplateResponse(request, "approvals/index.html", context), context
    )


async def _render_history(
    request: Request,
    session: UISessionContext,
    tab: str,
    work_ref: str,
    offset: int,
    order: str = "",
    partial: str = "",
) -> HTMLResponse:
    """Render the decision-history list partial for the HTMX tab/pager swap.

    ``partial=rows`` (the "Load more" append fetch) renders ONLY the page's
    ``<li>`` rows plus an out-of-band pager re-render -- never the full
    ``_history.html`` console, which would nest a second console + duplicate
    ids when appended into the rows ``<ul>`` (#1827 B1). The empty default
    renders the full console block (the tab / filter swap target).
    """
    if partial not in _HISTORY_PARTIALS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown approvals list partial '{partial}'.",
        )
    # The "Load more" rows have no new-requests line, so no count query.
    baseline = None if partial == _HISTORY_PARTIAL_ROWS else await _list_baseline(session, tab)
    context = await _build_history_context(session, tab, work_ref, offset, order)
    context["list_baseline"] = baseline
    refused = context["work_ref_error"] is not None
    if partial == _HISTORY_PARTIAL_ROWS and not refused:
        return get_templates().TemplateResponse(
            request, "approvals/_history_rows_oob.html", context
        )
    response = get_templates().TemplateResponse(request, "approvals/_history.html", context)
    if refused and partial == _HISTORY_PARTIAL_ROWS:
        # The "Load more" button appends into the rows list; the refused
        # answer is the whole console, so it replaces the console instead.
        mark_work_ref_refused(response, retarget="#approvals-history", reswap="outerHTML")
        return response
    return _history_response(response, context)


async def _render_script_page(
    request: Request, session: UISessionContext, request_id: uuid.UUID, page: int
) -> HTMLResponse:
    """Render the script block at page *page*, the fragment the page links swap in.

    The same access as ``GET /api/v1/approvals/{id}/script``: a person who may
    not read the request gets no page. When the request was decided since the
    modal opened, or the stored script cannot be read back, the block says so
    in plain words and has no page links.
    """
    fields: dict[str, object] = {}
    async with get_sessionmaker()() as db_session:
        try:
            row = await get_request(db_session, tenant_id=session.tenant_id, request_id=request_id)
            page_fields = await read_script_page(db_session, row, page)
        except ApprovalNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="approval_request_not_found"
            ) from exc
        except (ApprovalScriptGoneError, ApprovalScriptUnreadableError) as exc:
            return get_templates().TemplateResponse(
                request,
                "approvals/_script.html",
                {"fields": {"script_unavailable": str(exc)}, "script_request_id": None},
            )
        except (ApprovalScriptMissingError, ScriptPageOutOfRangeError) as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    preview = (row.proposed_effect or {}).get("preview")
    if isinstance(preview, dict):
        fields.update({k: v for k, v in preview.items() if k in ("script_ref", "script_check")})
    fields.update(page_fields)
    fields["script_page"] = page
    return get_templates().TemplateResponse(
        request,
        "approvals/_script.html",
        {"fields": fields, "script_request_id": row.id},
    )


async def _resolve_live_target_name(
    tenant_id: uuid.UUID,
    target_id: uuid.UUID,
) -> str | None:
    """Resolve an active target's name by ID, strictly scoped to *tenant_id*."""
    from sqlalchemy import select

    from meho_backplane.db.models import Target

    async with get_sessionmaker()() as db_session:
        row = (
            await db_session.execute(
                select(Target.name).where(
                    Target.id == target_id,
                    Target.tenant_id == tenant_id,
                    Target.deleted_at.is_(None),
                )
            )
        ).one_or_none()
    return str(row[0]) if row is not None else None


async def _who_decides(
    operator: Operator, approval: ApprovalRequest
) -> tuple[ApproveRight, Deciders, str | None]:
    """This person's right to decide *approval*, who may decide it, and why nobody can approve.

    The right is the answer of the function the approve and the reject ask
    (#3329): the sign and both buttons match what the POST decides. The
    POST checks again.

    Who may decide is the list ``meho policy explain`` shows. For a waiting
    request it asks first whether the deadline has passed and whether the
    change can still run, as the click does. When the list names no role
    (also when MEHO cannot work it out), the Approve button is off for
    every person: the sign shows the reason and names no approver. The
    third value is that reason for a person who may decide the request:
    they can still deny it. Else it is ``None``.

    A stored card that cannot be read is not a mapping. The approve and
    the reject cannot read it either, so this person can do neither.
    """
    policy = await load_approve_policy(operator.tenant_id)
    if isinstance(approval.proposed_effect, dict):
        right = approve_right(operator, approval, policy=policy)
    else:
        right = right_when_card_cannot_be_read(operator, CANNOT_TELL)
    if approval.status != ApprovalRequestStatus.PENDING.value:
        return right, deciders_of(approval, policy), None
    deciders = await who_may_decide(approval, policy)
    if deciders.roles:
        return right, deciders, None
    nobody = deciders.refusal or CANNOT_TELL
    if right.may_approve:
        return right, deciders, nobody
    return refusal_when_change_cannot_run(right, nobody), deciders, None


async def _render_detail_modal(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    *,
    error_status: int | None = None,
    error_message: str | None = None,
    self_approval_error: bool = False,
    fresh_sign_in_error: bool = False,
    error_hint: str | None = None,
    reason: str = "",
) -> HTMLResponse:
    """Render the request-detail modal with Approve / Deny.

    Asks whether the reconstructed operator may decide the request
    (``approve_right``): when not, the Approve button is disabled and the
    Deny button is left out. Mints a fresh CSRF token,
    and re-sets the ``meho_csrf`` cookie on the response so the modal's own
    ``hx-headers`` echo lines up with the cookie after the swap (the modal
    render rotates the token -- the #1693 / #1754 cookie-desync class). The
    ``error_*`` arguments let the decision handlers re-render this modal
    with a typed banner (e.g. a server-side self-approval 403) without a
    second round-trip; ``self_approval_error`` promotes that banner from a
    bare error to the own-change banner, and
    ``fresh_sign_in_error`` to the "sign in again" guidance with the link
    to a new sign-in. ``error_hint`` is a sentence the banner shows after
    the refusal text (#3329: an approve refusal says the web interface is
    the normal place to approve). ``reason`` is the reason the person
    typed before a click that was refused over the limit; the reason field
    shows it again.

    An approve takes the session's own sign-in
    (:mod:`meho_backplane.ui.routes.approvals.sign_in`). The approve of the
    person's own change of rights, and of a policy edit that turns approval
    off or lowers a risk level, needs a fresh sign-in: when the session's
    sign-in is too old for it, the modal offers the sign-in link
    in place of the Approve button (``approve_needs_sign_in``); the POST
    checks again either way.
    """
    operator = await _resolve_operator(session)
    approval, reviewer_context, delegation, chain, blocked = await _get_request_with_context_or_404(
        session, request_id
    )

    right, deciders, approve_cannot_run = await _who_decides(operator, approval)
    if not isinstance(approval.proposed_effect, dict):
        # A stored card that cannot be read: the list above names no role.
        # The window is drawn with an empty card, so it opens and says so.
        # The row is not in a database session: nothing is written.
        set_committed_value(approval, "proposed_effect", {})
    self_approval_blocked = not right.may_approve and right.reason == ApproveRightReason.OWN_CHANGE
    approve_needs_sign_in, sign_in_url = approve_sign_in_state(operator, approval, _APPROVALS_PATH)
    csrf_token = mint_csrf_token(str(session.session_id))
    operations = await operations_for(
        get_sessionmaker(), tenant_id=session.tenant_id, rows=[approval]
    )
    from meho_backplane.settings import get_settings
    from meho_backplane.topology.advisory import build_operation_topology_advisory

    topology_impact: dict[str, object] | None = None
    if get_settings().topology_estate_graph:
        raw_target_id = getattr(approval, "target_id", None)
        approval_target_id = raw_target_id if isinstance(raw_target_id, uuid.UUID) else None
        approval_target_name = getattr(approval, "target_name", None)
        if approval_target_id is not None:
            if not approval_target_name:
                approval_target_name = await _resolve_live_target_name(
                    session.tenant_id, approval_target_id
                )
        elif not approval_target_name and isinstance(
            getattr(approval, "proposed_effect", None), dict
        ):
            raw_t = approval.proposed_effect.get("target")
            if isinstance(raw_t, str):
                approval_target_name = raw_t
            elif isinstance(raw_t, dict) and isinstance(raw_t.get("name"), str):
                approval_target_name = raw_t["name"]
        # Strictly anchor on the approval's bound target (never agent-chosen params)
        # so an agent cannot steer what the approver sees in the affected-systems banner.
        if approval_target_id is not None or approval_target_name:
            topology_impact = await build_operation_topology_advisory(
                session.tenant_id,
                target_id=approval_target_id,
                target_name=approval_target_name,
                allow_param_anchor=False,
            )
    context: dict[str, object] = {
        "request": project_request_to_view(
            approval,
            delegation,
            chain,
            operation=operation_of(operations, approval),
            chain_blocks=blocked,
            reader=operator,
            deciders=deciders,
        ),
        "topology_impact": topology_impact,
        # Redacted reviewer context (#3353), resolved from the shared
        # resolver so the modal renders the same substance ``meho approvals
        # show`` does. Always present in this context (StrictUndefined-safe)
        # -- the template guards on ``.is_empty`` before drawing the block.
        "reviewer_context": reviewer_context,
        "approve_right": right,
        "approve_blocked": not right.may_approve,
        # Why nobody can approve the request, for a person who may decide
        # it: no Approve, and Deny stays.
        "approve_cannot_run": approve_cannot_run,
        # The person asked for this request themselves: they can withdraw it.
        "own_request": operator.sub == approval.principal_sub,
        "self_approval_blocked": self_approval_blocked,
        "self_approval_error": self_approval_error,
        "fresh_sign_in_error": fresh_sign_in_error,
        "approve_needs_sign_in": approve_needs_sign_in,
        "sign_in_url": sign_in_url,
        # #6215: the approve of this request goes through the passkey touch card.
        "approve_with_touch": touch_applies(approval),
        "operator_sub": operator.sub,
        "status_pill_class": STATUS_PILL_CLASS,
        "result_state_pill": RESULT_STATE_PILL,
        "csrf_token": csrf_token,
        "error_status": error_status,
        "error_message": error_message,
        "error_hint": error_hint,
        "reason": reason,
    }
    response = get_templates().TemplateResponse(request, "approvals/_modal.html", context)
    set_csrf_cookie(response, csrf_token)
    return response


async def _refused_step_window(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID | None,
    refusal: StepRefusal,
    *,
    reason: str = "",
) -> HTMLResponse:
    """The approval window with the one sentence of a step over its limit (#6218).

    The reason field shows *reason* again, the text the person typed. A
    plain form post gets a full page with the sentence.

    The limit is checked before the request is looked up. So an id that
    names no request of the tenant (*request_id* is ``None`` for an id
    that is no id at all) gets the same status and sentence, in a small
    window of its own, and not a 404.
    """
    if not _is_htmx(request):
        return refused_step_page(request, refusal, reason=reason)
    if request_id is None:
        return refused_step_window(request, refusal, reason=reason)
    try:
        modal = await _render_detail_modal(
            request,
            session,
            request_id,
            error_status=refusal.status_code,
            error_message=refusal.text,
            reason=reason,
        )
    except HTTPException as exc:
        if exc.status_code != status.HTTP_404_NOT_FOUND:
            raise
        return refused_step_window(request, refusal, reason=reason)
    return mark_refused(modal, refusal)


def _request_id_of(request: Request) -> uuid.UUID | None:
    """The request id in the path of *request*; ``None`` when it is no id."""
    try:
        return uuid.UUID(str(request.path_params.get("request_id", "")))
    except ValueError:
        return None


class DecisionClickRoute(CountedClickRoute):
    """Approve and Deny in the approval window: the click is counted first.

    A person over the limit of decision clicks gets the window back with
    one sentence and the reason they typed. Nothing is decided.
    """

    async def operator_of(self, session: UISessionContext) -> Operator:
        return await _resolve_operator(session)

    async def refused_answer(
        self,
        request: Request,
        session: UISessionContext,
        operator: Operator,
        refusal: StepRefusal,
        form: FormData,
    ) -> Response:
        return await _refused_step_window(
            request, session, _request_id_of(request), refusal, reason=typed(form, "reason")
        )


def _refusal_code(detail: object) -> str:
    """The known code that starts *detail* (``code: text``), else :data:`REFUSED_CLICK_CODE`."""
    code, colon, _text = str(detail).partition(":")
    return code if colon and code in REFUSAL_CODES else REFUSED_CLICK_CODE


async def _decide(
    request: Request,
    session: UISessionContext,
    request_id: uuid.UUID,
    *,
    decision: str,
    reason: str,
    amend_auth: AmendApprovalAuth | None = None,
) -> HTMLResponse:
    """Approve or reject a pending request in-process; render the outcome.

    On success the modal body swaps to the terminal ``_decided`` fragment
    and an ``HX-Trigger`` response header fires ``meho:approval-decided`` so
    the app-shell bell decrements its count and closes the dialog (the
    issue's "modal closes and the badge decrements"). An approve additionally
    starts the parked op in the background
    (:func:`~meho_backplane.ui.routes.approvals.run_watch.start_approved_run`,
    #5110) and answers within a second: a quick run shows its result, a
    long one shows "running" and the card asks again until it ends.

    A recoverable decision failure (a refused own request 403,
    already-decided 409, role 403, not-found 404, a sign-in too old to
    approve the person's own change of rights 401) re-renders the detail
    modal with a typed banner rather than tearing the operator out of the
    flow.

    *amend_auth* replaces the note of a failed touch start: the inline
    passkey touch passes the proof of its touch here.
    """
    operator = await _resolve_operator(session)
    try:
        approval = await _commit_decision(
            operator=operator,
            request_id=request_id,
            decision=decision,
            reason=reason,
            # A passkey touch that could not start goes on the audit row of
            # the approve. ``None`` with the switch off, and for most clicks.
            amend_auth=amend_auth
            or failed_start_note(session.session_id, request_id, tenant_id=session.tenant_id),
        )
    except HTTPException as exc:
        # The page of a refused click can have HTTP 200, so the audit row of
        # the click says that MEHO refused it, and the kind of reason: the
        # error class, or the code that starts the text of a sign-in refusal.
        cause = exc.__cause__
        structlog.contextvars.bind_contextvars(
            audit_outcome="refused",
            audit_error=(
                {"exception_class": type(cause).__name__}
                if cause is not None
                else {"error_code": _refusal_code(exc.detail)}
            ),
        )
        # Recoverable: re-render the modal with the typed error banner so
        # the operator sees *why* (e.g. the server-side self-approval
        # block they bypassed by forging the disabled button). 404 is the
        # one case where re-rendering the detail would 404 again, so it
        # surfaces as the panel's empty/refreshed state instead.
        if exc.status_code == status.HTTP_404_NOT_FOUND:
            raise
        detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        # A refused decision on the person's own request (the service 403
        # the operator reached by forging a button the window does not
        # offer) is the one error worth more than a bare banner: re-render
        # with the own-change banner, which says who may decide and where to
        # ask. Keyed on the service error, because the detail is the plain
        # refusal text (#3328).
        self_approval_error = isinstance(exc.__cause__, SelfApprovalForbiddenError)
        # The session's sign-in is too old to approve the person's own
        # change of rights: the banner carries the link to a new sign-in.
        # Keyed on the machine-readable prefix of the 401.
        fresh_sign_in_error = detail.startswith("fresh_sign_in_required")
        # A refused approve (403) keeps the refusal text as it is and adds
        # the hint that the web interface is the normal place to approve
        # (#3329), as the command line does. Not on a reject.
        approve_refused = decision == "approved" and exc.status_code == status.HTTP_403_FORBIDDEN
        return await _render_detail_modal(
            request,
            session,
            request_id,
            error_status=exc.status_code,
            error_message=detail,
            self_approval_error=self_approval_error,
            fresh_sign_in_error=fresh_sign_in_error,
            error_hint=WEB_APPROVAL_HINT if approve_refused else None,
        )

    return await _decided_answer(
        request, session, operator, approval, decision=decision, reason=reason
    )


async def _decided_answer(
    request: Request,
    session: UISessionContext,
    operator: Operator,
    approval: ApprovalRequest,
    *,
    decision: str,
    reason: str,
) -> HTMLResponse:
    """The outcome card of a saved decision; an approve starts the run."""
    # Approve starts the parked op in the background (the approval is not
    # asked for again) and answers within a second, however long the
    # op runs (#5110). Reject runs nothing. The card asks again until the
    # run ends.
    run: dict[str, object] | None = None
    if decision == "approved":
        run = await start_approved_run(operator, approval)

    operations = await operations_for(
        get_sessionmaker(), tenant_id=session.tenant_id, rows=[approval]
    )
    context: dict[str, object] = {
        # The reason already passed validation in the service, so this
        # re-parse cannot raise; it shows the delegation on the outcome card.
        "request": project_request_to_view(
            approval,
            parse_delegation(reason),
            operation=operation_of(operations, approval),
            reader=operator,
        ),
        "decision": decision,
        "run": run,
        # A self-approval says so on the outcome card (#3329), with the rule
        # ``approve_request`` used; None for every other decision.
        "self_approval_message": self_approval_confirmation(
            getattr(approval, "_approval_rule", None)
        ),
        "poll_seconds": POLL_SECONDS,
    }
    response = get_templates().TemplateResponse(request, "approvals/_decided.html", context)
    # Drive the app-shell bell: decrement the live count + close the modal.
    response.headers["HX-Trigger"] = "meho:approval-decided"
    return response


async def _commit_decision(
    *,
    operator: Operator,
    request_id: uuid.UUID,
    decision: str,
    reason: str,
    amend_auth: AmendApprovalAuth | None = None,
) -> ApprovalRequest:
    """Run approve/reject in one transaction + publish; map errors to HTTP.

    *amend_auth* runs inside the transaction of an approve, before the
    approve. It gets the proof of the sign-in and gives back the proof to
    record. The passkey touch uses it to mark its challenge used and to
    add the result of the touch (#6215).

    An approve takes the session's own sign-in as its proof
    (:func:`~meho_backplane.ui.routes.approvals.sign_in.web_approval_auth`).
    A reject by the robot login of test mode carries its proof, so the row
    records it. The self-approval guard, role gate, tenant-isolation 404,
    already-decided 409 and the fresh sign-in for the approve of the
    person's own change of rights, or of a policy edit that turns approval
    off or lowers a risk level, all live in the service
    (:func:`~meho_backplane.operations.approval_queue.approve_request` /
    :func:`reject_request`); this projects each onto the same HTTP status
    the REST surface uses so the modal can render a consistent banner. The
    fail-open add-on step event is recorded only AFTER the commit (a phantom
    event cannot outlive a failed transaction).
    """
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as db_session:
            if decision == "approved":
                approval_auth = web_approval_auth(operator)
                if amend_auth is not None:
                    approval_auth = await amend_auth(db_session, approval_auth)
                request = await approve_request(
                    db_session,
                    request_id,
                    operator=operator,
                    params=None,
                    reason=reason,
                    approval_auth=approval_auth,
                )
            else:
                request = await reject_request(
                    db_session,
                    request_id,
                    operator=operator,
                    reason=reason,
                    approval_auth=(
                        test_mode_robot_auth(operator) if is_test_mode_robot(operator) else None
                    ),
                )
            await db_session.commit()
        await record_approval_step_event(
            tenant_id=operator.tenant_id,
            request=request,
            decision=decision,
            audit_id=request._audit_id,  # type: ignore[attr-defined]
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="approval_request_not_found",
        ) from exc
    except ApprovalGroupForbiddenError as exc:
        # #3328: another person's dangerous or destructive change, and this
        # person is not in a group that may approve it. Name the groups.
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=exc.reason_text) from exc
    except ApprovalRoleFloorError as exc:
        # The operation needs a role from the person who runs it, and the
        # approved call runs with this approval. Name the role it needs.
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=exc.reason_text) from exc
    except UnauthorizedApprovalError as exc:
        # The console decide path admits the same principals the REST plane
        # does (#3243 / #3270): operator-or-higher, OR a principal carrying
        # the orthogonal ``approver`` capability. Only a ``read_only``
        # principal *without* ``approver`` lands here. The banner says only
        # that the role is too low: the one approve rule lets no Reader
        # decide, also with the ``approver`` flag.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your role is too low to decide approval requests.",
        ) from exc
    except SelfApprovalForbiddenError as exc:
        # The disabled Approve button is UX only; a forged self-approve
        # lands here. Show the plain text: who may approve instead (#3328).
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=exc.reason_text) from exc
    except ApprovalRequestAlreadyDecidedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"This request was already {exc.status}.",
        ) from exc
    except ApprovalAskerBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "MEHO cannot check the block list at this moment, so this request is not "
                "approved. It waits: try the approve in a moment."
                if exc.unavailable
                else "The login that asked is blocked, so this request is not approved. "
                "It waits: approve it when the block is lifted, or reject it."
            ),
        ) from exc
    except ApprovalSignInTooOldError as exc:
        # The approve of the person's own change of rights, or of a policy edit
        # that loosens: the same 401 challenge as REST; the modal shows the link.
        raise fresh_sign_in_challenge(
            f"fresh_sign_in_required: {WEB_FRESH_SIGN_IN_REMEDIATION}",
            max_age_seconds=exc.max_age_seconds,
        ) from exc
    except ApprovalTouchRequiredError as exc:
        # APPROVAL_PRESENCE_TOUCH=required (#6216): the approve of a dangerous
        # or destructive request needs the passkey touch of the touch card.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"{TOUCH_REQUIRED_CODE}: {TOUCH_REQUIRED_TEXT}",
        ) from exc
    except ApprovalRequestExpiredError as exc:
        # F12 / #274: the request's deadline lapsed — refuse the approval at
        # decision time rather than waiting for the background expiry sweep.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This request's approval deadline has passed and it can no longer be decided.",
        ) from exc
    except PreviewBindingMissingError as exc:
        # #3197: a destructive row missing its preview-hash binding cannot be
        # approved (fail-closed re-verification of the mandatory binding).
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "This destructive request is missing its preview-result-hash "
                "binding and cannot be approved. Re-file it via a fresh "
                "preview + call."
            ),
        ) from exc
    except DelegatedReasonInvalidError as exc:
        # #3692: the reason names who instructed the decision but the
        # trailer block is incomplete; the message says what is missing.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except DelegatedDecisionForbiddenError as exc:
        # #3693: delegated decisions are allowed only on lab-class deploys.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "This deployment does not allow decisions made on someone "
                "else's instruction. Decide on your own judgement, without "
                "the Instructed-by: lines."
            ),
        ) from exc
    return request
