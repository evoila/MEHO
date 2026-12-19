# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approval settings: approvals, grants, and their timers.

Part of :class:`meho_backplane.settings.Settings`.
"""

import os
from typing import Any, Final

from pydantic import BaseModel, Field, field_validator

from meho_backplane._settings._env import (
    AGENT_FACING,
    _whole_number_env,
    env_kwargs,
    parse_bool_env,
)

#: The values of ``APPROVAL_PRESENCE_TOUCH``.
APPROVAL_PRESENCE_TOUCH_MODES: Final[tuple[str, ...]] = ("off", "observe", "required")


class ApprovalSettings(BaseModel):
    """Approval settings.

    Attributes
    ----------
    approval_presence_touch_valid_seconds:
        How long a started passkey touch for an approval stays valid
        (#6214). When a person clicks Approve, MEHO makes a one-time touch
        challenge for that request. The person must finish the touch in
        this time; after it the challenge is void and the person clicks
        Approve again. Default ``120`` (two minutes), from 30 to 600. Set
        via ``APPROVAL_PRESENCE_TOUCH_VALID_SECONDS``.
    approval_presence_touch:
        Whether a console approve of a ``dangerous`` or ``destructive``
        request also runs a passkey touch (#6215). ``off`` (the default):
        MEHO approves as before and asks for no touch. ``observe``: the
        console shows the request with a match code, sends the person to
        Keycloak for the touch, and writes the result of the touch on the
        approval's audit row. The touch only records: a failed touch never
        blocks the approval. ``required`` (#6216): such an approve runs
        only with a good touch that names the request, in the console and
        over REST; REST answers 401 with the link of the touch. Any other
        value stops the start. Set via ``APPROVAL_PRESENCE_TOUCH``.
    approval_touch_start_limit:
        How many passkey touches one person may start in one tenant in
        ``approval_touch_window_seconds`` (#6218). Over the limit the
        touch does not start and the answer is HTTP 429. Counted wherever
        a touch starts. Default ``10``; ``0`` turns the limit off. Set
        via ``APPROVAL_TOUCH_START_LIMIT``.
    approval_touch_window_seconds:
        The length of the window of ``approval_touch_start_limit``, in
        seconds. Default ``60``, from 10 to 3600. Set via
        ``APPROVAL_TOUCH_WINDOW_SECONDS``.
    approval_decide_limit:
        How many approve, reject and decide calls one person may send in
        one tenant in 60 seconds, over REST and in the web console
        (#6218). Over the limit the answer is HTTP 429. Counted on every
        install, whatever ``APPROVAL_PRESENCE_TOUCH`` says. Default
        ``60``; ``0`` turns the limit off. Set via
        ``APPROVAL_DECIDE_LIMIT``.
    approval_one_time_code_acr_values:
        The ``acr`` values that mean "the person entered a one-time code
        from their authenticator app" (#3979). An approve on the command
        line or REST whose token carries one of them is recorded as a
        one-time code approval. Empty by default (off). The value only
        changes what the approval row records. Comma-separated, via
        ``APPROVAL_ONE_TIME_CODE_ACR_VALUES``.
    yolo_mode:
        Test mode for a whole test install (``YOLO_MODE``). Default
        ``False``. When on, the one robot login named by
        :attr:`yolo_mode_robot_sub` approves every waiting request in the
        web console with its session, and no fresh sign-in is asked from
        it. A delegated decision (an ``Instructed-by:`` block in the
        reason) is allowed. Every other login keeps every sign-in rule. The
        console shows a red banner, and the CLI and MCP show a warning. Read
        at boot only; see
        :mod:`meho_backplane.yolo_mode`.
    yolo_mode_robot_sub:
        The ``sub`` of the robot login of test mode
        (``YOLO_MODE_ROBOT_SUB``): a person-like Keycloak user that a robot
        uses in the web console. MEHO refuses to start when
        :attr:`yolo_mode` is on and this is empty.
    mcp_own_request_status:
        Off by default. When on, ``call_operation`` on MCP takes an
        ``approval_request_id`` of the caller's own approval request and
        answers with the state of that request (waiting, approved and
        running, the stored result, or why it did not run). It runs nothing
        and makes no new request
        (:mod:`meho_backplane.mcp.tools._call_operation_status`). When off,
        the tool has no text about this and refuses the input. The
        measurement that must come before it goes on is tracked in
        evoila/meho#6803. Env ``MCP_OWN_REQUEST_STATUS``.
    mcp_run_approved_request:
        Off by default. When on, ``call_operation`` on MCP takes
        ``run_approved_request``: the one who asked for an operation whose
        answer has a field only the caller gets runs the approved request
        once, and only they get the answer
        (:mod:`meho_backplane.mcp.tools._call_operation_run_approved`). When
        off, the tool has no text about this and refuses the input; the
        answer of such a call names the command line and REST ways. The
        issue "measure the MCP input that runs an approved call, then decide
        its default" tracks the measurement. Env ``MCP_RUN_APPROVED_REQUEST``.
    mcp_approval_exit_code:
        Off by default. When on, the ``resume_outcome`` of an approval on the
        MCP tools ``meho_approvals_list`` and ``meho_approvals_get`` also has
        ``exit_code``: the exit code of an approved script run. When off, the
        MCP answer is the same as before. REST, the command line and the
        console always show it. It stays off until model tests show it helps.
        Env ``MCP_APPROVAL_EXIT_CODE``.
    approval_same_call_reuse:
        On by default. When on, a call that must wait for approval gets the
        request that already waits when the same login in the same tenant
        already has one for the same call (same operation, connector, target,
        params, ``preview_hash``, ``work_ref`` and ``reveal_secret`` choice,
        the same kind of login, the same people behind the login, and the
        same MCP profile of the session).
        The answer has that request's id and ``approval_request_reused: true``.
        The call writes its own ``approval.reuse`` audit row with the caller's
        session, and the answer's ``audit_id`` is that row. It works with
        no ``idempotency_key`` and with a different key. Only a waiting
        request inside its deadline is reused. A call inside an agent run,
        a step of a multi-step operation (one sent through
        ``dispatch_child``, or one saved to restart after approval) and a
        re-run for an earlier requester always get their own request, and
        a direct call never gets the request of such a step.
        The acting agent must be the same too (none for a direct call).
        The check of a step of a multi-step operation never uses the reuse.
        When off, every such call makes a new request. A retry key that was
        linked to a request while the switch was on keeps finding that
        request after it is turned off. Env ``APPROVAL_SAME_CALL_REUSE``.
    approval_retry_own_audit_row:
        On by default. When on, a retry that gets the waiting (or approved)
        request through the same ``idempotency_key`` writes its own
        ``approval.reuse`` audit row, in the same transaction. The row names
        the reused request and the retry's own session. The answer's
        ``audit_id`` is that row, not the row of the first call. There is
        still no second ``approval.pending`` event. When off, the retry
        writes no audit row and the answer's ``audit_id`` is the first
        call's. Env ``APPROVAL_RETRY_OWN_AUDIT_ROW``.
    redirect_on_change_result:
        Off by default. It decides only the answer of a change (PUT, POST,
        PATCH, DELETE) that ends on a redirect MEHO does not follow, and the
        error of a named login that ends on such a redirect. When on, the
        ``error`` text says what the HTTP code means (307 / 308: the target
        asks for the call at another address; 303: the target directs MEHO
        to another resource; 301 / 302: MEHO could not find out); after a 301, 302 or
        303 an operation that may change the target also gets
        ``execution_outcome``, ``retry`` and ``remediation``; a login gives
        the ``SessionLoginRedirectError`` text. When off, the answer is the
        generic ``connector_error`` answer for that status, and a login gives
        its own error. Which requests follow which redirect is the same in
        both modes, and so is the uncertain mark in the audit row after a
        301, 302 or 303.
        Env ``REDIRECT_ON_CHANGE_RESULT``.
    """

    # G11.2-T6 #819 — grant-expiry sweeper knobs. ``GRANT_EXPIRY_ENABLED``
    # follows the same opt-out shape as ``MEMORY_EXPIRY_ENABLED``.
    # ``GRANT_EXPIRY_TICK_INTERVAL_SECONDS`` defaults to 300 (5 minutes)
    # so a change-window elevation expires within one tick of its nominal
    # end time — much tighter than the 24-hour memory-expiry cadence because
    # elevation windows are typically hours, not days.
    grant_expiry_tick_interval_seconds: int = Field(default=300, ge=60, le=86400)
    grant_expiry_enabled: bool = True
    # Test mode for a test install: the named robot login approves in the
    # console, and no fresh sign-in is asked from it. Both read at boot only.
    yolo_mode: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    yolo_mode_robot_sub: str = ""
    # #6214 -- how long a started passkey touch for an approval stays valid.
    approval_presence_touch_valid_seconds: int = Field(default=120, ge=30, le=600)
    # #6215 -- does a console approve of a dangerous or destructive
    # request also run a passkey touch? off | observe.
    approval_presence_touch: str = "off"
    # #6218 -- per-person limits on approval steps, on every install:
    # started touches per window, and decision calls (approve, reject,
    # decide) per 60 seconds. 0 turns a limit off.
    approval_touch_start_limit: int = Field(default=10, ge=0)
    approval_touch_window_seconds: int = Field(default=60, ge=10, le=3600)
    approval_decide_limit: int = Field(default=60, ge=0)
    # #3979 -- the acr values that mean a one-time code step. Empty = off.
    approval_one_time_code_acr_values: tuple[str, ...] = ()
    # #2322 (G0.31 #2364) -- approval-TTL lifecycle. Every parked approval
    # is stamped ``expires_at = created_at + APPROVAL_DEFAULT_TTL_SECONDS``
    # (default 14 days); an explicit caller override is honoured but capped
    # at that same ceiling so no surface can park an unbounded-lived
    # approval. The default TTL is the single knob -- there is deliberately
    # no per-op TTL policy (substrate minimalism, #1177). The periodic
    # sweeper (``operations.approval_expiry``) drives
    # ``expire_stale_requests`` per tenant on its own cadence; gated on
    # APPROVAL_EXPIRY_ENABLED so an operator running an external sweep does
    # not double-expire, and the 300s (5 min) default cadence matches the
    # sibling GRANT_EXPIRY sweeper so a just-past-deadline row leaves the
    # pending view within one tick.
    approval_default_ttl_seconds: int = Field(default=14 * 24 * 3600, ge=60)
    approval_expiry_enabled: bool = True
    approval_expiry_tick_interval_seconds: int = Field(default=300, ge=60, le=86400)
    # #5026 -- an approved run that started and stored no result after this
    # many minutes is listed for operators to check ("outcome unknown").
    approval_outcome_unknown_after_minutes: int = Field(default=15, ge=1, le=1440)
    # An approved secret reveal runs only when the person who asked fetches
    # the value, once, and only within this many seconds after the approval
    # (``operations.approved_reveal``).
    approval_reveal_fetch_window_seconds: int = Field(default=900, ge=60, le=86400)
    mcp_own_request_status: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_run_approved_request: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_approval_exit_code: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    approval_same_call_reuse: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    approval_retry_own_audit_row: bool = Field(default=True, json_schema_extra=AGENT_FACING)
    redirect_on_change_result: bool = Field(default=False, json_schema_extra=AGENT_FACING)

    @field_validator("approval_presence_touch")
    @classmethod
    def _approval_presence_touch_must_be_known(cls, value: str) -> str:
        """Stop the start when ``APPROVAL_PRESENCE_TOUCH`` is not off, observe or required.

        A typo must not turn the passkey touch off without a word, so an
        unknown value fails at startup.
        """
        if value not in APPROVAL_PRESENCE_TOUCH_MODES:
            allowed = ", ".join(APPROVAL_PRESENCE_TOUCH_MODES)
            raise ValueError(f"APPROVAL_PRESENCE_TOUCH must be one of: {allowed}. Got: {value!r}")
        return value


def approval_env() -> dict[str, Any]:
    """Read the fields of :class:`ApprovalSettings` from the environment."""
    return env_kwargs(
        grant_expiry_tick_interval_seconds=int(
            os.environ.get("GRANT_EXPIRY_TICK_INTERVAL_SECONDS", "300"),
        ),
        grant_expiry_enabled=parse_bool_env(
            os.environ.get("GRANT_EXPIRY_ENABLED", "true"),
        ),
        # Test mode is off unless YOLO_MODE is set; the boot step in
        # ``meho_backplane.yolo_mode`` refuses an empty robot login.
        yolo_mode=parse_bool_env(os.environ.get("YOLO_MODE", "false")),
        yolo_mode_robot_sub=os.environ.get("YOLO_MODE_ROBOT_SUB", "").strip(),
        # #6214 -- how long a started passkey touch stays valid.
        approval_presence_touch_valid_seconds=int(
            os.environ.get("APPROVAL_PRESENCE_TOUCH_VALID_SECONDS", "120"),
        ),
        # #6215 -- the passkey touch of a console approve: off | observe.
        approval_presence_touch=os.environ.get("APPROVAL_PRESENCE_TOUCH", "").strip().lower()
        or "off",
        # #6218 -- per-person limits on approval steps.
        approval_touch_start_limit=_whole_number_env("APPROVAL_TOUCH_START_LIMIT", 10),
        approval_touch_window_seconds=_whole_number_env("APPROVAL_TOUCH_WINDOW_SECONDS", 60),
        approval_decide_limit=_whole_number_env("APPROVAL_DECIDE_LIMIT", 60),
        # #3979 -- which acr values mean a one-time code step.
        approval_one_time_code_acr_values=tuple(
            chunk.strip()
            for chunk in os.environ.get("APPROVAL_ONE_TIME_CODE_ACR_VALUES", "").split(",")
            if chunk.strip()
        ),
        # #2322 — approval-TTL default + sweeper knobs.
        approval_default_ttl_seconds=int(
            os.environ.get("APPROVAL_DEFAULT_TTL_SECONDS", str(14 * 24 * 3600)),
        ),
        approval_expiry_enabled=parse_bool_env(
            os.environ.get("APPROVAL_EXPIRY_ENABLED", "true"),
        ),
        approval_expiry_tick_interval_seconds=int(
            os.environ.get("APPROVAL_EXPIRY_TICK_INTERVAL_SECONDS", "300"),
        ),
        # #5026 -- when a started run with no result counts as outcome unknown.
        approval_outcome_unknown_after_minutes=int(
            os.environ.get("APPROVAL_OUTCOME_UNKNOWN_AFTER_MINUTES", "15"),
        ),
        mcp_own_request_status=parse_bool_env(
            os.environ.get("MCP_OWN_REQUEST_STATUS"),
        ),
        mcp_run_approved_request=parse_bool_env(
            os.environ.get("MCP_RUN_APPROVED_REQUEST"),
        ),
        mcp_approval_exit_code=parse_bool_env(
            os.environ.get("MCP_APPROVAL_EXIT_CODE"),
        ),
        approval_same_call_reuse=parse_bool_env(
            os.environ.get("APPROVAL_SAME_CALL_REUSE", "true"),
        ),
        approval_retry_own_audit_row=parse_bool_env(
            os.environ.get("APPROVAL_RETRY_OWN_AUDIT_ROW", "true"),
        ),
        redirect_on_change_result=parse_bool_env(
            os.environ.get("REDIRECT_ON_CHANGE_RESULT"),
        ),
    )
