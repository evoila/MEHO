#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Run the policy plan's test cases against a running test install of MEHO.

The cases come from ``policy_plan_cases.py``, which writes them from the
plan's data file. Every expected answer comes from the cases: this script
holds none. The stand-in file says which real operation of the install
stands for each risk level and each rule, and which logins make the calls.

For each case and each way in, it checks the answer (runs, waits,
refused), who may approve, and the audit row (the rule and the kind of
caller). Who may approve is checked on the explain lines and by the "who
approves" cases: a preview answer has no list of who may approve, so a
preview line compares none. A line passes only when every check it expects
was made. It writes one result line per case and way, prints a short
summary, and at the end rejects every request of this run that may still
wait.

It rejects only a request whose ID came back from its own call in this run
and that carries that call's work reference; a read afterwards must show
it rejected. Anything else (a call with no clear answer, a reject that is
not confirmed) is a ``[left]`` line and exit code 1.

It uses REST and MCP. The console way is Task #7715: its lines are "not
covered".

Before the first case it proves what the agent-rule and standing-grant
cases need. An agent-rule case counts only when a call of the login with
the rule runs and MEHO names the rule of the cases file for it (the audit
row). A standing-grant case counts only when a read of every page of the
login's grants shows an active grant for this login, this operation, this
target and the connector that MEHO's own preview of the call names
(``connector_id``). No grant lets a ``destructive`` call run, so an ordinary
grant is what the case needs: the call must still wait with it in place.
MEHO has no delete grant any more. It reads the grants again for each REST
and MCP check of the case; for a real call it reads them after the preview
that prepares the call, right before it sends the call. For an MCP call the
MCP session is open first, so only the call itself follows the read. A
check counts only after MEHO itself says that the login is a service login
(the ``principal_kind`` of a request of that login). Anything else makes
the case "not covered", with the reason.

Every call that may run goes through :meth:`Runner.call`. It keeps one record
of the call (:class:`Call`), with one step each for the token, the MCP
session, the preview, the call, the read of its request and the read of its
audit row. A call counts as sent only when it went out: the clean-up looks
for no request of a call that did not. A step that MEHO answers with HTTP
401 gets one more try of its own, with a new token. A call that went out is
kept for the "who approves" cases of its login and level: none of them
sends it again, also when a read after it failed.

A line passes only with a clean record. :meth:`Runner._save` saves every
line, for every kind of case. First it reads the record of every call that
the line used: when a step failed, the line is "fail" and names every such
step with its own reason, whatever else the calls gave.

A case of the tables ``high_risk`` (the high-risk raise) and
``imported_level`` (the level of an imported operation) is one REST preview
of the admin's token, with the operation that the stand-in file names for
the cell. The line compares the answer and, when it waits, the level in
force and the rule. A ``high_risk`` line counts only when MEHO shows the
operation stored below the level the rule raises to, and, for the rule
``high_risk_target``, when a read of the target shows its mark "high risk".
An ``imported_level`` line also compares the stored level
(``registered_level``). No answer of MEHO shows the level that the confirmed
facts give: where the cell's facts are above the stored level, the level in
force proves them; elsewhere the line proves only that they do not raise it,
and its note says so (:data:`FACTS_NOT_SHOWN`).

A case of the table ``missing_attribute`` (an operation that leaves out a
fact) runs with the operation that the stand-in file names for its row. A
call line compares the answer and the audit row. A preview line and an
explain line compare the answer and, when it waits, the level in force and
the rule: only the reason text of an answer that waits names them. A
preview line of a package row also compares ``registered_level`` with the
level the package registered. A preview shows the level in force as
``safety_level``: a preview line fails when it is missing, below
``registered_level``, or not the level that the reason text names, and
when ``registered_level`` is missing. The reason text of an answer that
runs names no level in force, and a call carries none: there the line
compares the answer, and a call line the rule of its audit row.

A "who approves" case whose request can never wait (the cases say so) is
"proven by test": no run can cover it, and its note names the tests in the
repo that prove it (:data:`PROVEN_BY`). That holds only when a named test
checks the cell and the case's answer equals the answer that test expects,
read from a data file made from the tests' own tables
(``policy_plan_pinned.json``, read by ``policy_plan_pinned.py``). A cell no named
test checks is "not covered", and so is a "Reader never waits" case of
another role or another relation. When the answers differ, the line is
"differs from the test": the cell counts as not covered, the summary names
it, and the run ends with exit code 1. A data file that cannot be read
(missing, not JSON, a table missing) gives the same "differs from the
test" line for each cell it touches, and the run goes on to the next case.

A result line holds only fixed fields from an answer of MEHO, each checked
to have its shape (a word from a known set, a rule name, an ID). Anything
else is written as its kind and length, never as its text.

It never approves a request. It sends a call that may run (REST or MCP
``call_operation``) only when the stand-in file marks the operation with
``may_run: true``: :meth:`Runner.call` decides that for every way in.

It starts only on a test install: ``yolo_mode`` on, or ``sandbox_mode`` on
while that field exists, in ``/api/v1/health``. The run has one tenant ID,
fixed at the start from the named ``tenant`` or from the admin's health
answer; every login must be able to use it, or the run stops before any call.

A login with a refresh token renews its token during the run. When a
renewal fails, the run starts no new case, still tries the clean-up, and
ends with exit code 1.

Before the first case it sends one HEAD request, with no token, to the
install and one to the token address. When one gets no HTTP answer, the run
stops there with one line that says why (for example "the server's
certificate is not trusted: ..."), and ends with exit code 1.

Usage::

    python3 scripts/acceptance/policy_plan_cases.py --out cases.json
    python3 scripts/acceptance/policy_plan_e2e.py --cases cases.json \\
        --stand-in stand-in.yaml --out results.jsonl

Exit codes: 0 no case failed; 1 a case failed, a request of the run may
still wait, no cell was covered, or the run stopped early; 2 wrong use, or
an install the runner may not use.
How to read the result: docs/acceptance/policy-plan-e2e.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import uuid
from collections.abc import Callable, Collection, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from policy_plan_cases import COVER_PROOF, GROUP_OF_ROLE, REQUESTER_KINDS
from policy_plan_covers import grant_covers, read_grants
from policy_plan_install import (
    Hider,
    Install,
    Key,
    RenewalError,
    Reply,
    SecretLeftError,
    answer_word,
    quote,
    reach,
)
from policy_plan_pinned import (
    PinnedTableError,
    approve_answer,
    approve_covers,
    grid_answer,
    grid_covers,
)
from policy_plan_standin import (
    Login,
    Operation,
    StandIn,
    StandInError,
    load_stand_in,
)

PASS, FAIL, NOT_COVERED, PROVEN = "pass", "fail", "not covered", "proven by test"
DIFFERS = "differs from the test"

APPROVE_TABLE_TEST = (
    "backend/tests/test_policy_approve_rule.py::test_every_cell_of_the_approve_table"
)
DEFAULT_GRID_TEST = "backend/tests/test_policy_model.py::test_every_cell_of_the_default_grid"

#: For each ``request`` of a "who approves" case that can never wait: why,
#: and the tests in the repo that prove the cell instead of a run.
PROVEN_BY: dict[str, tuple[str, tuple[str, ...]]] = {
    "runs_at_once": (
        "the call that would make the request runs at once, so no request waits",
        (DEFAULT_GRID_TEST, APPROVE_TABLE_TEST),
    ),
    "reader_never_waits": (
        "a Reader's own call never waits: a change is refused, a plain read runs at once",
        (
            "backend/tests/test_reader_change_refused.py::test_a_reader_call_of_each_kind_is_refused",
            "backend/tests/test_reader_change_refused.py::test_a_reader_plain_read_runs_at_once",
            APPROVE_TABLE_TEST,
        ),
    ),
}

#: The only cells where a Reader's own call makes the request.
_READER_OWN = ("own", "own_agent")
#: Why a "Reader never waits" case of another role or relation is not covered.
NOT_READER_OWN = "not covered: those tests prove only a Reader's own call; this cell is not one"
#: Why a cell that no named test checks is not covered.
NOT_PINNED = "not covered: the named test does not cover this cell"

#: Why every console line, and every request made in the console, is not covered.
CONSOLE_WAY = "not covered: the console way is Task #7715"
#: The key under ``callers`` of the login of a case, after its kind of caller, per cover.
_COVER_KEY = {"none": "", "agent_rule": "_with_rule", "standing_grant": "_with_grant"}
#: The rule MEHO names when an agent rule lets a cell run above the limit of
#: the caller's role: the call waits (``policy/model.py``).
ABOVE_LIMIT = "model:above_limit_waits"
#: Why an explain line of an operation with parameters is not covered: explain
#: asks about a call with no parameters, so it cannot ask the same call.
EXPLAIN_PARAMS = "not covered: meho policy explain cannot send the call's parameters"

#: The note of an ``imported_level`` line that passed where the facts do not
#: raise the stored level. MEHO shows the stored level and the level in force,
#: never the level the facts give: the line proves only that they do not raise it.
FACTS_NOT_SHOWN = (
    "the level the facts give comes from the stand-in file: MEHO shows only that "
    "it is not above the stored level"
)

#: The shapes of the fields a result line takes from an answer of MEHO.
#: Why a line of ``missing_attribute`` is not covered when no operation stands for its row.
NO_MISSING_OPERATION = "the stand-in file names no operation for missing_attribute.{row}"
#: The level in force, its reasons and the rule, as the reason text of an answer that waits
#: names them (``_reason`` in ``backend/src/meho_backplane/operations/decide_call.py``).
_LEVEL_IN_FORCE = re.compile(r"\(level in force: ([a-z]+); ")
_REASONS_IN_REASON = re.compile(r"\(level in force: [a-z]+; (?P<reasons>[^;()]*); rule ")
_RULE_IN_REASON = re.compile(r"; rule ([a-z]+:[a-z_]{1,60})\)(?:$|; )")
_LEVELS = ("safe", "caution", "dangerous", "destructive")
#: The ways whose answer is a preview: it shows ``safety_level`` and ``registered_level``.
_PREVIEW_WAYS = ("rest_preview", "mcp_preview")
_SOURCE_KINDS = ("typed", "ingested", "composite")
_EXTERNAL_RAISES = frozenset(
    {
        "high_risk_target",
        "inside_meho",
        "raised_by_install",
        "raised_by_tenant",
        "unknown_is_destructive",
    }
)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_RULE = re.compile(r"[a-z]+:[a-z_]{1,60}")
_STATUSES = ("ok", "awaiting_approval", "denied", "error", "unavailable", "rate_limited")
_ANSWERS = ("run", "wait", "refused")
_KINDS = ("person", "personal_agent", "service_agent", "system", "runner")
_ROLES = ("Reader", "Operator", "Admin", "Platform Admin")
_MODES = ("on", "off", "missing")
_REQUEST_STATUSES = ("pending", "approved", "rejected", "expired", "withdrawn")
#: ``principal_kind`` of a request: what kind of login made it (``PrincipalKind``
#: of the backend). MEHO reads standing grants only for ``service``.
_PRINCIPAL_KINDS = ("user", "agent", "service", "runner")
_SERVICE_KIND = "service"

#: The codes that MEHO itself defines and a result line may show. Any other
#: value is written as its kind and length: a pattern cannot tell a code
#: from a secret word.
_ERROR_CODES = (
    "unknown_op",
    "unknown_connector",
    "invalid_params",
    "rate_limited",
    "policy_denied",
    "preview_required",
    "preview_binding_required",
    "preview_hash_mismatch",
    "preview_unavailable",
    "write_capability_denied",
    "target_required",
    "no_target",
    "no_connector",
    "not_found",
    "connector_error",
    "connector_timeout",
    "connector_auth_failed",
    "dispatch_error",
    # The other codes of a preview answer (``operations/_request_preview.py``
    # and the builders in ``operations/_errors.py`` it uses).
    "invalid_op_schema",
    "ambiguous_connector",
    "ambiguous_target",
    "target_invalid_type",
    "unqualified_target_version",
    "target_connector_mismatch",
    "connector_not_allowed",
    "connector_package_not_installed",
    "operation_left_out",
    "ingested_ops_not_accepted",
    "imported_under_another_name",
    "handler_unreachable",
    "license_read_off",
    "refused_before_approval",
    "connector_code_not_installed",
    "denied",
    "insufficient_role",
    "agent_no_grant",
    "agent_steps_not_declared",
    "read_scope_denied",
)
#: The ``detail`` codes of an approvals answer that is not HTTP 200.
_DETAILS = (
    "insufficient_role",
    "approval_request_not_found",
    "approval_request_already_approved",
    "approval_request_already_rejected",
    "approval_request_already_expired",
    "approval_request_already_withdrawn",
    "tenant_not_member",
    "tenant_not_found",
)
#: ``may_approve_reason`` (``ApproveRightReason`` of the backend).
_REASONS = (
    "ok",
    "own_change",
    "wrong_group",
    "role_too_low",
    "rights_change",
    "no_approval_access",
    "not_a_person",
    "not_pending",
)


def shape(value: Any, known: Collection[str] = (), pattern: re.Pattern[str] | None = None) -> str:
    """*value* when it has the shape of its field; else only its kind and length."""
    if isinstance(value, str) and (value in known or (pattern and pattern.fullmatch(value))):
        return value
    size = len(value) if isinstance(value, str | list | dict) else 0
    return f"({type(value).__name__} of length {size})"


#: Who makes the request that the approver reads, per relation:
#: (whose login, and whether it calls in the console or with its token).
#: ``reader`` is the approver's own login; ``requesters.*`` is the login
#: that the stand-in file names for that relation.
_REQUESTER = {
    "own": ("reader", "console"),
    "own_agent": ("reader", "token"),
    "any_agent": ("requesters.any_agent", "token"),
    "unknown_requester": ("requesters.unknown_requester", "token"),
    "other_person": ("person", "console"),
}

#: What ``people_behind_known`` on the request must say, per relation that
#: the stand-in file states.
_PEOPLE_KNOWN = {"any_agent": True, "unknown_requester": False}


#: A check of a good preview: None, or why what follows it does not count.
BeforeSend = Callable[[Mapping[str, Any]], str | None]
#: A check of a call line once MEHO answered: None, or why the line does not count.
NotCounted = Callable[["Line"], str | None]
#: One read for a standing-grant check: the grants, the target, the login ID.
GrantsRead = tuple[list[Any], Mapping[str, Any] | None, str]


class RefusedError(RuntimeError):
    """The runner may not start."""


class UnreachableError(RuntimeError):
    """The install or the token address gave no HTTP answer. Its text is the runner's own."""


class _Failed(str):
    """Why a case cannot run, when that is a fault and not a missing stand-in."""


#: The statuses of a good answer: a preview answers ``ok``; a call answers
#: its verdict (runs, waits, refused).
_GOOD_PREVIEW = ("ok",)
_GOOD_CALL = ("ok", "awaiting_approval", "denied")

#: Known role limits, as (HTTP code, detail). A case that meets one is "not covered".
_KNOWN_LIMITS = ((403, "insufficient_role"),)


def _http(reply: Reply) -> str:
    """``HTTP <code>``, and the runner's own words of why a call failed, when it has them."""
    if reply.code:
        return f"HTTP {reply.code}: {reply.error}" if reply.error else f"HTTP {reply.code}"
    return f"no HTTP answer: {reply.error}" if reply.error else "no HTTP answer"


def _answered(reply: Reply) -> str:
    """``answered HTTP <code>``, or ``gave no HTTP answer: <why>``."""
    return f"answered {_http(reply)}" if reply.code else f"gave {_http(reply)}"


def _detail(reply: Reply, detail: Any) -> str:
    """The shaped ``detail`` of an HTTP answer, after a space; nothing without an answer."""
    return f" {shape(detail, _DETAILS)}" if reply.code else ""


def _bad(reply: Reply) -> str:
    """Why an answer that is not good failed: :func:`_http`; for a plain HTTP 200, what it lacks."""
    if reply.code == 200 and not reply.error:
        return "HTTP 200, but not the expected JSON"
    return _http(reply)


def _call_problem(answer: Reply) -> str:
    """Why a call is not good: its HTTP answer, and its status when it shows one."""
    body = answer.body if isinstance(answer.body, dict) else {}
    if "status" in body:
        return f"the call answered {_http(answer)} with status {shape(body['status'], _STATUSES)}"
    return f"the call answered {_bad(answer)}" if answer.code else f"the call {_answered(answer)}"


def _limit(reply: Reply) -> bool:
    detail = reply.body.get("detail") if isinstance(reply.body, dict) else None
    return (reply.code, detail) in _KNOWN_LIMITS


def _unread(what: str, reply: Reply) -> str:
    """Why a read did not work: *what*, its HTTP answer, and MEHO's ``detail`` code if known."""
    detail = reply.body.get("detail") if isinstance(reply.body, dict) else None
    why = f"{what} ({_bad(reply)}{f' {detail}' if detail in _DETAILS else ''})"
    return f"a known role limit: {why}" if _limit(reply) else why


def _good(reply: Reply, statuses: tuple[str, ...] = _GOOD_PREVIEW) -> bool:
    """The one test of an answer: HTTP 200, a JSON object, and a good status."""
    return reply.ok and reply.body.get("status") in statuses


def _good_preview(reply: Reply, unavailable_ok: Mapping[str, bool]) -> bool:
    """A good preview: ``ok``; or ``unavailable`` where the plan allows it.

    An ``unavailable`` preview still shows the level and the answer. It is
    good only for a level whose row of the plan allows it (*unavailable_ok*,
    from the cases file); for any other level, or no level, it is not.
    """
    if _good(reply):
        return True
    if not _good(reply, ("unavailable",)):
        return False
    level = reply.body.get("safety_level")
    return isinstance(level, str) and unavailable_ok.get(level, False) is True


def _preview_problem(reply: Reply, unavailable_ok: Mapping[str, bool]) -> str | None:
    """None for a good preview; else why: a known role limit, or a :class:`_Failed`."""
    if _good_preview(reply, unavailable_ok):
        return None
    if _limit(reply):
        return f"a known role limit: the login may not make this call ({_http(reply)})"
    if not reply.code:
        return _Failed(f"the preview {_answered(reply)}")
    status = reply.body.get("status") if isinstance(reply.body, dict) else None
    if status is None:
        return _Failed(f"the preview answered {_bad(reply)}")
    code = _error_code(reply.body)
    return _Failed(
        f"the preview answered {_http(reply)} with status {shape(status, _STATUSES)}"
        + (f" ({code})" if code else "")
    )


def _error_code(body: Any) -> str:
    """MEHO's own error code of an answer, from its fixed list; never the error text."""
    extras = body.get("extras") if isinstance(body, dict) else None
    code = extras.get("error_code") if isinstance(extras, dict) else None
    return shape(code, _ERROR_CODES) if code else ""


#: The steps of every call, in the order the runner takes them: get or renew
#: the token; start the MCP session (an MCP call only); the preview that
#: prepares the call; the runner's own checks (``may_run``, and the check right
#: before the call); the call itself; the admin's read of the request that the
#: call saved; the read of its audit row. A later read about the call adds a step.
STEPS = ("token", "session", "preview", "check", "send", "request", "audit")
NOT_TRIED, DONE, FAILED = "not tried", "done", "failed"


@dataclass
class Step:
    """One step of a call: not tried, done (with what it gave), or failed (with its own reason).

    A done step can have given a clear "no" that is not a fault: a known role
    limit of the login, or the runner's own check that stops the call. Then
    *why* says so.
    """

    state: str = NOT_TRIED
    gave: Any = None
    why: str = ""


@dataclass
class Call:
    """The record of one call: a :class:`Step` for each of :data:`STEPS`.

    Every report line, every "why" text and the clean-up read only this
    record to say what happened to the call.
    """

    ref: str
    login: str
    #: What stands before the reasons in a report, for a call that is not a line's own.
    what: str = ""
    #: The way in that the call takes: ``rest`` or ``mcp``.
    way: str = "rest"
    steps: dict[str, Step] = field(default_factory=lambda: {name: Step() for name in STEPS})
    #: MEHO answered a step with HTTP 401, and the runner tried it once more.
    retried: bool = False
    #: The request that the call saved, once a read shows it as this run's.
    request: str | None = None

    def done(self, step: str, gave: Any = None) -> None:
        self.steps[step] = Step(DONE, gave)

    def fail(self, step: str, why: str, gave: Any = None) -> None:
        self.steps[step] = Step(FAILED, gave, why)

    def no(self, step: str, why: str, gave: Any = None) -> None:
        """*step* is done and gave a clear "no"; a *why* that is a fault fails it."""
        self.steps[step] = Step(FAILED if isinstance(why, _Failed) else DONE, gave, why)

    @property
    def sent(self) -> bool:
        """True only when the step ``send`` ran: the call went out."""
        return self.steps["send"].state != NOT_TRIED

    @property
    def answer(self) -> Reply:
        """MEHO's answer to the call, good or failed; ``Reply(0)`` without one."""
        gave = self.steps["send"].gave
        return gave if isinstance(gave, Reply) else Reply(0)

    @property
    def reply(self) -> dict[str, Any]:
        return self.answer.body if isinstance(self.answer.body, dict) else {}

    def _whys(self, own: tuple[str, ...], *states: str) -> list[str]:
        """The reason of each step in one of *states*, in step order.

        A later read about the call is a step of the line that made it: it
        counts only when *own* names it.
        """
        mine = [step for name, step in self.steps.items() if name in STEPS or name in own]
        return [step.why for step in mine if step.why and step.state in states]

    def failures(self, *own: str) -> list[str]:
        """The reason of each failed step, in step order."""
        return self._whys(own, FAILED)

    def refused(self, *own: str) -> str | None:
        """The first clear "no" of a done step; None when no step gave one."""
        return next(iter(self._whys(own, DONE)), None)

    def report(self, *own: str) -> str:
        """What a line says when a step failed: every such step with its reason; else nothing.

        A clear "no" of another step is named with them: a role limit of the
        call next to the failed read of its audit row.
        """
        if not self.failures(*own):
            return ""
        return self.what + "; ".join(self._whys(own, FAILED, DONE))

    @property
    def open(self) -> bool:
        """Whether the clean-up must look the call up: it was sent, and nothing says what it made.

        A sent call is closed by a clear answer (it ran, or it was refused), by
        a known role limit, or by its request, once a read shows it as this run's.
        """
        if not self.sent or self.request is not None:
            return False
        word = answer_word(self.reply.get("status"))
        clear = _good(self.answer, _GOOD_CALL) and word in ("run", "refused")
        return not (clear or _limit(self.answer))


@dataclass
class Line:
    """One result line: one case, one way in."""

    cell: str
    way: str
    expected: dict[str, Any]
    got: dict[str, Any] = field(default_factory=dict)
    result: str = PASS
    audit_id: str | None = None
    note: str = ""

    def fail(self, why: str) -> None:
        self.result = FAIL
        self.note = f"{self.note}; {why}" if self.note else why

    def not_covered(self, why: str) -> Line:
        self.result = NOT_COVERED
        self.note = why
        return self

    def proven(self, request: str) -> Line:
        why, tests = PROVEN_BY[request]
        self.result = PROVEN
        self.note = f"proven by test: {why}; {', '.join(tests)}"
        return self

    def differs(self, why: str) -> Line:
        self.result = DIFFERS
        self.note = f"differs from the test: {why}"
        return self


def _tenant_of(reply: Reply) -> str | None:
    """The tenant ID of a health answer, when it has the shape of an ID; else None."""
    operator = reply.body.get("operator") if reply.ok else None
    tenant = operator.get("tenant_id") if isinstance(operator, dict) else None
    return tenant if isinstance(tenant, str) and _UUID.fullmatch(tenant) else None


def check_test_install(reply: Reply) -> None:
    """Raise :class:`RefusedError` unless the health answer says this is a test install."""
    if not reply.ok:
        raise RefusedError(f"refused: /api/v1/health {_answered(reply)}; it must answer 200")
    body = reply.body
    if body.get("yolo_mode") == "on":
        return
    if "sandbox_mode" in body and body.get("sandbox_mode") == "on":
        return
    raise RefusedError(
        "refused: this is not a test install (yolo_mode: "
        f"{shape(body.get('yolo_mode', 'missing'), _MODES)}, sandbox_mode: "
        f"{shape(body.get('sandbox_mode', 'missing'), _MODES)}). Run it only on a test install."
    )


class Runner:
    """Runs the cases on one install. :meth:`run` gives the exit code."""

    def __init__(
        self,
        cases: dict[str, Any],
        stand_in: StandIn,
        install: Install,
    ) -> None:
        self.levels: list[str] = cases["levels"]
        self.cases: list[dict[str, Any]] = cases["cases"]
        #: level -> may its preview answer ``unavailable`` (the plan says).
        self.unavailable_ok: dict[str, bool] = cases.get("preview_may_be_unavailable", {})
        self.s = stand_in
        self.install = install
        self.lines: list[Line] = []
        #: request id -> login name: only requests that this run may reject.
        self.requests: dict[str, str] = {}
        #: The record of every call of the run, in the order they were made.
        self.calls: list[Call] = []
        #: The line that is worked out now; the records it reads, by work
        #: reference; and the later reads that it made itself.
        self._line: Line | None = None
        self._used: dict[str, Call] = {}
        self._own: set[str] = set()
        #: work reference -> what the line in work says before the report of that record.
        self._said: dict[str, str] = {}
        #: (kind of caller, cover) -> the records of the calls of that set-up.
        self._set_up: dict[tuple[str, str], list[Call]] = {}
        #: request id -> ``people_behind_known`` as the admin read it.
        self.people_known: dict[str, Any] = {}
        self.left: list[str] = []
        self.rejected = 0
        #: Why the clean-up could not renew the admin's token (None: it could, or had no need).
        self.cleanup_renewal: RenewalError | None = None
        #: (login name, how, level) -> the calls that a "who approves" case can
        #: read its request from: each call of that login at that level that went out.
        self._made: dict[tuple[str, str, str], list[Call]] = {}
        self._level_problem: dict[str, str] = {}
        #: login name -> its login ID (``sub``) from its health answer.
        self._subs: dict[str, str] = {}
        #: (kind of caller, cover) -> why its cases cannot count.
        self._cover_problem: dict[tuple[str, str], str] = {}
        #: (kind of caller, level) -> the rule MEHO names at that level for the
        #: login with the agent rule, and that login's role.
        self._ruled: dict[tuple[str, str], tuple[str, str]] = {}
        #: login name -> whether MEHO refuses it every approvals read. Only a
        #: read with a clear answer is kept: a list, or the known role refusal.
        self._approvals_refused: dict[str, bool] = {}
        #: login name -> ``principal_kind`` that MEHO shows on a request of that login.
        self._kinds: dict[str, Any] = {}
        self._count = 0

    # --- start and end --------------------------------------------------------

    def check_reach(self) -> None:
        """Raise :class:`UnreachableError` when the install or the token address gives no answer."""
        places = [("the install", self.install.url.rstrip("/") + "/api/v1/health")]
        if self.s.renew is not None:
            places.append(("the token address (renew.token_url)", self.s.renew.token_url))
        for what, url in places:
            why = reach(url, self.s.ca_file)
            if why:
                raise UnreachableError(f"{what} cannot be reached: {why}")

    def start(self) -> None:
        """Fix the tenant ID and check every login with it; then the level of each operation."""
        admin = self.install.rest("GET", "/api/v1/health", self.s.admin.key)
        check_test_install(admin)
        tenant = _tenant_of(admin)
        if not tenant:
            raise RefusedError(
                "refused: the admin's health answer names no tenant; "
                "name the test tenant in the stand-in file (tenant)"
            )
        self.install.tenant = tenant
        for login in self.s.logins.values():
            reply = self.install.rest("GET", "/api/v1/health", login.key)
            # A role limit comes after the tenant check: that login may use the tenant.
            if not _limit(reply) and _tenant_of(reply) != tenant:
                raise RefusedError(
                    f"refused: the login {login.name} cannot work in the tenant {tenant} "
                    f"({_http(reply)})"
                )
            operator = reply.body.get("operator") if reply.ok else None
            sub = operator.get("sub") if isinstance(operator, dict) else None
            if isinstance(sub, str) and sub:
                self._subs[login.name] = sub
        for level, op in self.s.levels.items():
            reply = self.install.rest(
                "POST", "/api/v1/operations/preview", self.s.admin.key, op.body()
            )
            problem = _preview_problem(reply, self.unavailable_ok)
            got = reply.body.get("registered_level") if problem is None else None
            if problem is not None:
                self._level_problem[level] = _Failed(f"{op.op_id} for {level}: {problem}")
            elif got not in self.levels:
                self._level_problem[level] = _Failed(
                    f"{op.op_id} for {level}: the preview gave no registered level "
                    f"({shape(got, self.levels)})"
                )
            elif got != level:
                self._level_problem[level] = (
                    f"the stand-in operation {op.op_id} for {level} has the level "
                    f"{shape(got, self.levels)} here"
                )

    def run(self) -> int:
        self.check_reach()
        self.start()
        try:
            # Its calls may make requests: the clean-up below rejects them too.
            self.check_covers()
            for case in self.cases:
                handler = getattr(self, f"_case_{case['table']}")
                # Each way in saves its own line when it finishes.
                for line in handler(case):
                    self._save(line)
        except RenewalError as exc:
            # No token: the run stops. The line in work fails and says which step failed;
            # a step outside a call's record (a read, a preview line) is named here.
            if self._line is not None:
                if not self._faults():
                    self._line.fail(f"the run stopped: {exc}")
                self._save(self._line)
            raise
        finally:
            self.reject_all()
        failed = any(line.result in (FAIL, DIFFERS) for line in self.lines)
        covered = any(line.result in (PASS, FAIL) for line in self.lines)
        bad = failed or self.left or not covered or self.cleanup_renewal is not None
        return 1 if bad else 0

    def _faults(self) -> list[str]:
        """Each record that the line in work reads and that has a failed step, as its report."""
        reports = [(record.ref, record.report(*self._own)) for record in self._used.values()]
        return [self._said.get(ref, "") + text for ref, text in reports if text]

    def _save(self, line: Line) -> None:
        """Save *line*. The one place that does, for every kind of case.

        The records of the calls of the line come first. When a step of one
        failed, the line is "fail" and its note names every such step with
        its reason: no other reading of the line counts then.
        """
        faults = self._faults()
        if faults:
            line.result, line.note = FAIL, "; ".join(faults)
        self._line, self._used, self._own, self._said = None, {}, set(), {}
        self.lines.append(line)

    def reject_all(self) -> None:
        """Reject every request of this run; each call with no clear answer is a ``[left]`` line.

        It reads the record of each call (:attr:`Call.open`). A call that
        was not sent made no request: nothing is looked up for it. A sent
        call with no clear answer is never cleaned: its request may still be
        made after any lookup. The lookup only names what it finds, so a person
        can reject it. Each lookup and each reject stands alone: any fault
        gives a ``[left]`` line.

        It renews the admin's token first, so it can reject also after a long
        run. When that renewal, or a later one that falls due, fails, it keeps
        the error in :attr:`cleanup_renewal` and still makes every call below
        with the token in hand, which may still work; a call that fails is a
        ``[left]`` line.
        """
        key = self.s.admin.key
        if key.can_renew:
            key.keep_token_on_failure()
            try:
                key.renew()
            except RenewalError as exc:
                self.cleanup_renewal = exc
                key.renew_only_on_401()
        for ref, name in [(call.ref, call.login) for call in self.calls if call.open]:
            try:
                self._look_up(ref, name)
            except Exception as exc:
                self.left.append(f"work reference {ref} of the login {name}: {type(exc).__name__}")
        for request, name in self.requests.items():
            try:
                self._reject(request, name)
            except Exception as exc:
                self.left.append(f"request {request} of the login {name}: {type(exc).__name__}")
        if self.cleanup_renewal is None:
            self.cleanup_renewal = key.failed_renewal

    def _look_up(self, ref: str, name: str) -> None:
        """One ``[left]`` line for *ref*, with the requests the lookup finds now."""
        where = f"work reference {ref} of the login {name}: the call gave no clear answer"
        found = self.install.rest(
            "GET", f"/api/v1/approvals?status=all&work_ref={quote(ref)}", self.s.admin.key
        )
        if found.code != 200 or not isinstance(found.body, list):
            self.left.append(f"{where}; the lookup {_answered(found)}")
            return
        ids, without_id = [], 0
        for request in found.body:
            if not isinstance(request, dict) or request.get("work_ref") != ref:
                continue
            rid = request.get("id")
            if isinstance(rid, str) and _UUID.fullmatch(rid):
                ids.append(rid)
            else:
                without_id += 1
        if ids:
            self.left.append(f"{where}; not rejected, check by hand: request {', '.join(ids)}")
        if without_id:
            self.left.append(f"{where}; a request was found that shows no id")
        if not ids and not without_id:
            self.left.append(f"{where}; no request found yet, one may still be made")

    def _reject(self, request: str, name: str) -> None:
        reason = (
            f"{self.install.run_ref}: rejected by the policy plan test runner at the end of its run"
        )
        reply = self.install.rest(
            "POST",
            f"/api/v1/approvals/{quote(request)}/reject",
            self.s.admin.key,
            {"reason": reason},
        )
        where = f"request {request} of the login {name}"
        if not reply.ok:
            # A 409 can mean that someone approved it: that is not clean.
            detail = reply.body.get("detail") if isinstance(reply.body, dict) else None
            self.left.append(f"{where}: the reject {_answered(reply)}{_detail(reply, detail)}")
            return
        answer = reply.body
        if answer.get("decision") != "rejected" or answer.get("approval_request_id") != request:
            self.left.append(f"{where}: the reject answer does not confirm the reject")
            return
        read = self.install.rest("GET", f"/api/v1/approvals/{quote(request)}", self.s.admin.key)
        status = read.body.get("status") if read.ok else None
        if status != "rejected":
            self.left.append(
                f"{where}: a read after the reject does not show it rejected "
                f"({_http(read)}, status {shape(status, _REQUEST_STATUSES)})"
            )
            return
        self.rejected += 1

    # --- calls ------------------------------------------------------------------

    def _ref(self) -> str:
        self._count += 1
        return f"{self.install.run_ref}-{self._count}"

    def _preview(self, login: Login, op: Operation, way: str, ref: str) -> Reply:
        if way == "mcp":
            return self.install.mcp(login.key, "preview_operation", op.body(), ref)
        return self.install.rest("POST", "/api/v1/operations/preview", login.key, op.body(), ref)

    def call(
        self,
        login: Login,
        op: Operation,
        way: str,
        before_send: BeforeSend | None = None,
        *,
        audit: bool = True,
        what: str = "",
    ) -> Call:
        """Send one call that may run, and read what it made: the record of every step.

        The one way to send a call, on every way in. A step that failed keeps
        its own reason, and the call counts as sent only when ``send`` ran.
        After a sent call come its reads, also when the call failed: the
        request it saved, and its audit row (not with ``audit=False``). The
        line in work reads the record (:meth:`_save`).
        """
        record = Call(self._ref(), login.name, what, way)
        self.calls.append(record)
        self._used[record.ref] = record
        try:
            self._send(record, login, op, way, before_send)
        except RenewalError as exc:
            # No token: the run stops. The attempt that needed it did not go out.
            record.fail("token", f"not sent: {exc}")
            raise
        if record.sent:
            # Every answer, good or failed, may name the request that the call saved.
            self._collect(record, login)
            if audit:
                self._audit(record, op)
        return record

    def _send(
        self, record: Call, login: Login, op: Operation, way: str, before_send: BeforeSend | None
    ) -> None:
        """The steps of a call up to ``send``, each kept in *record*.

        Only an operation with ``may_run: true`` is sent. *before_send* gets
        the good preview that prepares the call, and runs right before each
        attempt: nothing else is sent in between. Its reason stops the call.

        MEHO answers the call with HTTP 401: it did not take it. A login that
        can renew gets a new token, and the call one more attempt. Its steps
        take the place of the first one's in the record: the session of the
        new token, *before_send* again, the call.
        """
        if not op.may_run:
            record.no("check", f"not sent: the stand-in file does not let {op.op_id} run")
            return
        key, body = login.key, op.body()
        if self._ready(record, key, way) is None:
            return
        preview = self._preview(login, op, way, record.ref)
        problem = _preview_problem(preview, self.unavailable_ok)
        if problem is not None:
            record.no("preview", type(problem)(f"not sent: {problem}"))
            return
        record.done("preview", preview.body)
        if preview.body.get("preview_hash"):
            body["preview_hash"] = preview.body["preview_hash"]
        for attempt in (1, 2):
            # A renewal that fell due meanwhile comes first, with the session of its token.
            token = self._ready(record, key, way)
            if token is None:
                return
            stopped = None if before_send is None else before_send(preview.body)
            if stopped is not None:
                record.no("check", stopped)
                return
            record.done("check")
            answer = self._attempt(record, token, way, body)
            if attempt == 2 or answer.code != 401 or not key.can_renew:
                return
            record.retried = True
            record.steps.update(token=Step(), session=Step(), check=Step(), send=Step())
            key.renew()

    def _ready(self, record: Call, key: Key, way: str) -> str | None:
        """The steps ``token`` and ``session``: the token to send; None when no session started.

        A renewal that is due comes first. A renewed token starts an MCP
        session of its own, so only the call itself follows the check before
        it. A start that MEHO answers with HTTP 401 gets a new token and one
        more try of its own: it does not use up the one of the call.
        """
        failed = Reply(0)
        for again in (False, True):
            if again:
                record.retried = True
                key.renew()
            token = key.token()
            record.done("token")
            start = self.install.mcp_open(token) if way == "mcp" else None
            if start is None:
                if way == "mcp":
                    record.done("session")
                return token
            failed = start
            if failed.code != 401 or not key.can_renew:
                break
        detail = failed.error.removeprefix("the MCP session did not start")
        why = _bad(Reply(failed.code, None, detail.removeprefix(": ")))
        renewed = ", with the token renewed after HTTP 401" if record.retried else ""
        record.fail("session", f"not sent: the MCP session did not start{renewed} ({why})")
        return None

    def _attempt(self, record: Call, token: str, way: str, body: dict[str, Any]) -> Reply:
        """The step ``send``: MEHO's answer to the call, good or failed."""
        # From here on the call counts as sent, also when the runner gets no answer.
        record.fail("send", "the call got no answer")
        if way == "mcp":
            answer = self.install.mcp(token, "call_operation", body, record.ref)
        else:
            answer = self.install.rest("POST", "/api/v1/operations/call", token, body, record.ref)
        if _good(answer, _GOOD_CALL):
            record.done("send", answer)
        elif _limit(answer):
            limit = f"a known role limit: the login may not make this call ({_http(answer)})"
            record.no("send", limit, answer)
        else:
            record.fail("send", _call_problem(answer), answer)
        return answer

    def _read(self, record: Call, step: str, what: str, path: str, key: Key) -> Reply:
        """One read about a call, kept as *step* of its record: done, or failed with why.

        A known role limit is a clear "no" of the read, not a fault.
        """
        self._own.add(step)
        try:
            reply = self.install.rest("GET", path, key)
        except RenewalError as exc:
            record.fail(step, f"{what} ({exc})")
            raise
        if reply.ok:
            record.done(step, reply.body)
        else:
            (record.no if _limit(reply) else record.fail)(step, _unread(what, reply))
        return reply

    def _collect(self, record: Call, login: Login) -> None:
        """The step ``request``, and the one place that collects the request IDs of the run's calls.

        It reads every answer of a call, good or failed. A request is this
        run's only when a read shows the call's own work reference; only then
        may the cleanup reject it. A call without such a request stays open
        (:attr:`Call.open`): a ``[left]`` line.
        """
        extras = record.reply.get("extras")
        request = extras.get("approval_request_id") if isinstance(extras, dict) else None
        if not isinstance(request, str) or not _UUID.fullmatch(request):
            return
        path = f"/api/v1/approvals/{quote(request)}"
        read = self._read(
            record, "request", "the request of the call could not be read", path, self.s.admin.key
        )
        if not read.ok or read.body.get("work_ref") != record.ref:
            self.left.append(
                f"request {request} of the login {login.name}: the call gave its ID back, "
                f"but a read does not show the call's work reference {record.ref} "
                f"({_http(read)}); not rejected"
            )
            return
        record.request = request
        self.requests[request] = login.name
        self.people_known[request] = read.body.get("people_behind_known")
        self._kinds[login.name] = read.body.get("principal_kind")

    def _audit(self, record: Call, op: Operation) -> None:
        """The step ``audit``: the row by the call's audit ID, else by its work reference.

        A lookup that works and finds no row is done, with no row.
        """
        key = self.s.admin.key
        audit_id = record.reply.get("audit_id")
        if isinstance(audit_id, str) and _UUID.fullmatch(audit_id):
            what = "the audit row could not be read"
            self._read(record, "audit", what, f"/api/v1/audit/show/{audit_id}", key)
            return
        what, path = (
            "the audit rows could not be looked up",
            "/api/v1/audit/by-work-ref/",
        )
        found = self._read(record, "audit", what, path + quote(record.ref), key)
        if not found.ok:
            return
        rows = found.body.get("rows")
        rows = rows if isinstance(rows, list) else []
        row = next(
            (
                r
                for r in rows
                if isinstance(r, dict) and r.get("op_id") == op.op_id and r.get("policy_decision")
            ),
            None,
        )
        record.done("audit", row)

    # --- what the agent-rule and standing-grant cases need ----------------------

    def check_covers(self) -> None:
        """Prove each agent rule and standing grant that a case needs; else keep why not."""
        for case in self.cases:
            if case["table"] != "hard_limit" or case["cover"] == "none":
                continue
            key, login = self._login_of(case)
            op = self.s.levels.get(case["level"])
            if login is None or op is None:
                continue  # the case says why
            cover = (case["caller"], case["cover"])
            # When the run stops in this set-up, this line says which step failed.
            self._line = Line(case["id"], "rest", _expected_of(case["expect"], "rest"))
            if case["cover"] == "agent_rule":
                problem = self._prove_agent_rule(case, key, login)
            else:
                problem = self._prove_grant(key, login, op)
            # The calls of the set-up are calls of the case: each of its lines reads them.
            self._set_up.setdefault(cover, []).extend(self._used.values())
            self._line, self._used = None, {}
            if problem is not None:
                self._cover_problem[cover] = problem

    def _prove_agent_rule(self, case: dict[str, Any], key: str, login: Login) -> str | None:
        """None when MEHO names the proof's rule for a call of *login* at a level; else why not.

        Two different answers prove nothing: only the rule that MEHO itself
        names on the audit row counts. Each level it is proven at is kept,
        so the default-policy cells of that kind of caller there are not covered.
        """
        proof = case["proof"]
        usable = [
            level
            for level in proof["levels"]
            if level in self.s.levels
            and level not in self._level_problem
            and self.s.levels[level].may_run
        ]
        if not usable:
            return (
                "not covered: no level where an agent rule may change the answer "
                f"({', '.join(proof['levels'])}) has a good stand-in operation with may_run: true"
            )
        whys = []
        for level in usable:
            why, rule = self._agent_rule_at(login, self.s.levels[level], level, key, proof)
            if isinstance(why, _Failed):
                return why
            if rule is not None:
                self._ruled[(case["caller"], level)] = (rule, login.role)
            if why is not None:
                whys.append(why)
        return None if len(whys) < len(usable) else whys[0]

    def _agent_rule_at(
        self, login: Login, op: Operation, level: str, key: str, proof: dict[str, Any]
    ) -> tuple[str | None, str | None]:
        """Why the rule is not proven at *level* (None when it is), and the rule of the cell.

        The rule of the cell is what MEHO names when an agent rule decides it:
        the proof's rule, or ``model:above_limit_waits`` when the rule lets the
        cell run above the limit of the login's role. Else it is None.
        """
        where = f"the agent-rule check of callers.{key} at {level}"
        record = self.call(login, op, "rest", what=f"{where}: ")
        self._keep(login, level, record)
        if record.failures():
            # A failed step comes first. The lines of the case name each one (_save).
            return _Failed(record.report()), None
        why = record.refused()
        if why is not None:
            # A known role limit, of the login or of the admin's read, is not a fault.
            return f"not covered: {where}: {why}", None
        row = record.steps["audit"].gave
        if row is None:
            return _Failed(f"{where}: no audit row found for the call"), None
        got = shape(answer_word(record.reply.get("status")), _ANSWERS)
        rule = shape(row.get("policy_rule"), pattern=_RULE)
        if (got, rule) == (proof["answer"], proof["rule"]):
            return None, rule
        why = (
            f"not covered: MEHO does not say that an agent rule decided: {where} answered "
            f"{got} with the rule {rule} (audit row {shape(row.get('id'), pattern=_UUID)}); "
            f"the proof needs {proof['answer']} with {proof['rule']}"
        )
        return why, rule if (got, rule) == ("wait", ABOVE_LIMIT) else None

    def _prove_grant(self, key: str, login: Login, op: Operation) -> str | None:
        """None when a read shows an active grant of *login* for *op* on its target; else why.

        The login's own preview comes first: it names the connector that
        MEHO picks for the call, and the grant must name that connector.
        """
        preview = self._preview(login, op, "rest", self._ref())
        problem = _preview_problem(preview, self.unavailable_ok)
        if isinstance(problem, _Failed):
            return _Failed(f"the standing-grant check: {problem}")
        if problem is not None:
            return f"not covered: the standing-grant check: {problem}"
        return self._grant_gone(key, login, op, preview.body)

    def _read_grants(self, key: str, login: Login, op: Operation) -> GrantsRead | str:
        """The grants of *login*, the target of *op* and the login ID, as read now; or why not.

        A known role limit of the admin login on a read is "not covered"; any
        other read that fails is a fault.
        """
        sub = self._subs.get(login.name)
        if sub is None:
            return f"not covered: the health answer of callers.{key} names no login ID (sub)"
        admin = self.s.admin.key
        where = "the standing-grant check"
        target = None
        if op.target:
            read = self.install.rest("GET", f"/api/v1/targets/{quote(op.target)}", admin)
            if _limit(read):
                return (
                    f"not covered: {where}: a known role limit: the admin login may not read "
                    f"the target of {op.op_id} ({_http(read)})"
                )
            if not read.ok:
                return _Failed(f"{where}: reading the target of {op.op_id} {_answered(read)}")
            target = read.body
        grants, last = read_grants(lambda path: self.install.rest("GET", path, admin), sub)
        if grants is None:
            if last is not None and _limit(last):
                return (
                    f"not covered: {where}: a known role limit: the admin login may not read "
                    f"the grants ({_http(last)})"
                )
            why = _answered(last) if last is not None else "gave the same full page twice"
            return _Failed(f"{where}: reading the grants {why}")
        return grants, target, sub

    def _grant_gone(
        self,
        key: str,
        login: Login,
        op: Operation,
        preview: Mapping[str, Any],
        read: GrantsRead | str | None = None,
        *,
        found: list[Any] | None = None,
        only: Collection[Any] | None = None,
    ) -> str | None:
        """Why no active grant covers the call that *preview* shows; None when one does.

        The grants are read now, unless *read* holds a read made right before
        the preview. The grant must name the connector of *preview*: MEHO
        may pick another version than the stand-in file names. Each grant
        that covers the call goes into *found*, when it is given. With
        *only*, only a grant with one of those IDs counts.
        """
        if read is None:
            read = self._read_grants(key, login, op)
        if isinstance(read, str):
            return read
        grants, target, sub = read
        connector = preview.get("connector_id")
        if not isinstance(connector, str) or not connector:
            return _Failed("the standing-grant check: the preview names no connector_id")
        now = datetime.now(UTC)
        covering = [
            grant
            for grant in grants
            if grant_covers(grant, sub, op.op_id, connector, target, now)
            and (only is None or grant.get("id") in only)
        ]
        if found is not None:
            found.extend(covering)
        if covering:
            return None
        other = (
            ""
            if connector == op.connector
            else "; MEHO picks another connector for this call than the stand-in file names"
        )
        same = "" if only is None else "; the grant read before the preview is not active after it"
        return (
            f"not covered: no active standing grant of callers.{key} covers {op.op_id} "
            f"on its target ({len(grants)} grants read){other}{same}"
        )

    def _not_service(self, key: str, login: Login) -> str | None:
        """Why MEHO does not say that *login* is a service login; None when it does.

        The kind in the stand-in file is only a label. What counts is the
        ``principal_kind`` that MEHO shows on a request of the login in this run.
        """
        if login.name not in self._kinds:
            return (
                f"not covered: no request of callers.{key} in this run shows what kind of "
                "login MEHO sees (principal_kind); a standing grant counts only for a "
                "service login"
            )
        kind = self._kinds[login.name]
        if kind == _SERVICE_KIND:
            return None
        shown = "missing" if kind is None else shape(kind, _PRINCIPAL_KINDS)
        return (
            f"not covered: MEHO does not say that callers.{key} is a service login "
            f"(principal_kind: {shown}); it reads standing grants only for a service login"
        )

    # --- the columns: default policy and hard limit ------------------------------

    def _login_of(self, case: dict[str, Any]) -> tuple[str, Login | None]:
        """The key under ``callers`` of the login that makes the case's calls, and that login."""
        key = case["caller"] + _COVER_KEY[case["cover"]]
        return key, self.s.callers.get(key)

    def _case_default_policy(self, case: dict[str, Any]) -> list[Line]:
        key, login = self._login_of(case)
        op = self.s.levels.get(case["level"])
        for way in case["ways"]:
            line = self._line = Line(case["id"], way, _expected_of(case["expect"], way))
            if way == "console":
                # Decided first: no login, operation or setup result counts here.
                line.not_covered(CONSOLE_WAY)
            elif login is None:
                line.not_covered(f"the stand-in file names no login for callers.{key}")
            elif op is None:
                line.not_covered(f"the stand-in file names no operation for {case['level']}")
            elif (never := self._never_tested(way, op)) is not None:
                # Decided from the stand-in file alone, before any setup result.
                line.not_covered(never)
            elif not self._set_up_failed(case):
                self._tested_way(line, case, way, login, op)
            # Else the line names each failed step of the set-up (_save).
            self._save(line)
        return []

    def _tested_way(
        self, line: Line, case: dict[str, Any], way: str, login: Login, op: Operation
    ) -> None:
        """One line of a way in that the runner can test: what the set-up found, then the check."""
        key = self._login_of(case)[0]
        cover = self._cover_problem.get((case["caller"], case["cover"]))
        ruled = self._ruled.get((case["caller"], case["level"]))
        if case["level"] in self._level_problem:
            _mark(line, self._level_problem[case["level"]])
        elif cover is not None:
            _mark(line, cover)
        elif (changed := _ruled_cell(line, case, login, ruled)) is not None:
            line.not_covered(changed)
        elif case["cover"] == "standing_grant":
            self._grant_way(line, case, way, key, login, op)
        else:
            self._column_way(line, case, way, login, op)

    def _set_up_failed(self, case: dict[str, Any]) -> bool:
        """The line in work reads the records of the set-up of *case*: did a step of one fail?"""
        records = self._set_up.get((case["caller"], case["cover"]), [])
        self._used.update({record.ref: record for record in records})
        return bool(self._faults())

    def _never_tested(self, way: str, op: Operation) -> str | None:
        """Why the runner can never test this way in for *op*; None when it can.

        Only the stand-in file decides it, so it comes before any call or setup
        result: such a line is "not covered" whatever happens afterwards.
        """
        if way == "explain" and not self.install.cli:
            return "the stand-in file names no meho command line (cli)"
        if way == "explain" and op.params:
            return EXPLAIN_PARAMS
        if way in ("rest", "mcp_call") and not op.may_run:
            return f"not sent: the stand-in file does not let {op.op_id} run"
        return None

    _case_hard_limit = _case_default_policy

    def _column_way(
        self, line: Line, case: dict[str, Any], way: str, login: Login, op: Operation
    ) -> Line:
        if way == "explain":
            return self._explain(line, case["caller"], login, op)
        if way == "mcp_preview":
            return self._mcp_preview(line, login, op)
        return self._real_call(line, case["level"], login, op, way)

    def _mcp_preview(
        self, line: Line, login: Login, op: Operation, counts: BeforeSend | None = None
    ) -> Line:
        """The MCP preview line. *counts* gets the good preview; its reason marks the line."""
        reply = self.install.mcp(login.key, "preview_operation", op.body(), self._ref())
        if not _good_preview(reply, self.unavailable_ok):
            line.fail(str(_preview_problem(reply, self.unavailable_ok)))
            return line
        why = counts(reply.body) if counts is not None else None
        if why is not None:
            return _mark(line, why)
        return _check_answer(line, reply, "policy_verdict")

    def _grant_way(
        self, line: Line, case: dict[str, Any], way: str, key: str, login: Login, op: Operation
    ) -> Line:
        """One check of a standing-grant case: it counts only with the grant, read for this check.

        A real call: the grants are read after the preview that prepares the
        call, right before each attempt of the call (for an MCP call, after
        its MCP session is open); without a grant the call is not sent. A
        preview: the grants are read right before it, and again after it;
        the preview counts only when a grant of the first read still covers
        the call then. Both reads are matched with the connector the preview
        names. The check counts only when MEHO itself says that the login is
        a service login.
        """
        if way == "mcp_preview":
            read = self._read_grants(key, login, op)
            if isinstance(read, str):
                return _mark(line, read)

            def counts(preview: Mapping[str, Any]) -> str | None:
                before: list[Any] = []
                gone = self._grant_gone(key, login, op, preview, read, found=before)
                if gone is not None:
                    return gone
                # The same grant must still be active once MEHO has answered.
                ids = {grant.get("id") for grant in before}
                return self._grant_gone(key, login, op, preview, only=ids) or (
                    self._not_service(key, login)
                )

            return self._mcp_preview(line, login, op, counts)
        if way not in ("rest", "mcp_call"):
            return line.not_covered(f"not covered: {way} cannot ask a call that a grant covers")

        def not_counted(checked: Line) -> str | None:
            # When MEHO shows another kind of login, the comparison with the
            # plan is not counted, also one that failed, with or without a
            # read of the audit row.
            kind = self._kinds.get(login.name)
            other = isinstance(kind, str) and kind != _SERVICE_KIND
            return self._not_service(key, login) if checked.result == PASS or other else None

        return self._real_call(
            line,
            case["level"],
            login,
            op,
            way,
            lambda preview: self._grant_gone(key, login, op, preview),
            not_counted,
        )

    def _real_call(
        self,
        line: Line,
        level: str,
        login: Login,
        op: Operation,
        way: str,
        before_send: BeforeSend | None = None,
        not_counted: NotCounted | None = None,
    ) -> Line:
        kind = {"rest": "rest", "mcp_call": "mcp"}[way]
        record = self.call(login, op, kind, before_send)
        return self._check_call(line, level, login, record, not_counted)

    def _check_call(
        self,
        line: Line,
        level: str,
        login: Login,
        record: Call,
        not_counted: NotCounted | None = None,
    ) -> Line:
        """Check the answer of a call and its audit row, from its record.

        The line keeps what MEHO answered and its audit ID. A failed step
        comes first: the line then says only that (:meth:`_save`). Then the
        call's own answer: when it differs from the plan, the line fails,
        whatever a later read gave. A clear "no" (the call was not sent, a
        known role limit, or a read that the role may not make) makes it
        "not covered" only when the answer matches the plan or is missing.
        *not_counted* gets the line once MEHO answered and its audit row was
        read; its reason makes the line "not covered". It also gets a line
        whose answer differs while a read was refused, before that line fails.

        The record of a call that went out is kept for the "who approves"
        cases of the same login and level, also when a step after the call
        failed (:meth:`_keep`).
        """
        reply, row = record.reply, record.steps["audit"].gave
        # What MEHO already wrote stays on the line, also when a step failed:
        # the call's own audit ID first, then the row's.
        given = reply.get("audit_id")
        if isinstance(given, str) and _UUID.fullmatch(given):
            line.audit_id = given
        elif row is not None:
            line.audit_id = shape(row.get("id"), pattern=_UUID)
        if _good(record.answer, _GOOD_CALL):
            line.got["answer"] = shape(answer_word(reply.get("status")), _ANSWERS)
        self._keep(login, level, record)
        if self._faults():
            return line
        why = record.refused()
        if why is not None:
            return _clear_no(line, record, why, not_counted)
        _check_answer(line, Reply(200, reply), "status")
        if row is None:
            line.fail("no audit row found for the call")
            return line
        _check_audit_row(line, row)
        why = None if not_counted is None else not_counted(line)
        return line if why is None else line.not_covered(why)

    def _keep(self, login: Login, level: str, record: Call) -> None:
        """Keep *record* for the "who approves" cases of *login* at *level*, when its call went out.

        Whatever a read after the call gave, such a case reads a kept record
        and sends no call of its own (:meth:`_made_request`).
        """
        if record.sent:
            self._made.setdefault((login.name, "token", level), []).append(record)

    def _explain(self, line: Line, caller: str, login: Login, op: Operation) -> Line:
        # No command line, or params: decided before, in _never_tested.
        principal = "person" if caller in ("person", "personal_agent") else login.kind
        args = [
            op.connector,
            op.op_id,
            "--groups",
            GROUP_OF_ROLE[login.role],
            "--principal",
            principal,
        ]
        if caller != "service_agent":
            args += ["--via", "web" if caller == "person" else "token"]
        if op.target:
            args += ["--target", op.target]
        return _check_answer(line, self.install.explain(args), "answer")

    # --- who approves -------------------------------------------------------------

    def _case_approve(self, case: dict[str, Any]) -> list[Line]:
        line = self._line = Line(case["id"], "approval_read", dict(case["expect"]))
        waits = case["expect"].get("request", "waits")
        if waits in PROVEN_BY:
            # Decided first, from the case alone: no run can make this request wait.
            return [_proven_or_differs(line, case, waits)]
        reader = self.s.roles.get(case["role"])
        who, way = _REQUESTER.get(case["relation"], ("", ""))
        # The shortcut counts only when the case's requester is named: else
        # the case is "not covered", with that reason, below.
        named = (
            who == "reader" or self.s.requesters.get(who.removeprefix("requesters.")) is not None
        )
        refused = (
            self._refused_approvals(reader)
            if reader is not None and way != "console" and named
            else False
        )
        if isinstance(refused, _Failed):
            # A read that failed says nothing about the login: the line fails.
            line.fail(refused)
            return [line]
        if refused:
            # MEHO refuses this login every approvals read: it may approve nothing,
            # also when no request of this case waits.
            line.got = {"may_approve": False, "reason": "insufficient_role"}
            line.note = "the login may not read approvals (HTTP 403 insufficient_role)"
            return [_compare_may_approve(line)]
        found = self._approve_request(case)
        if isinstance(found, str):
            return [_mark(line, found)]
        reader, record, request, others = found
        # One more read about the requester's call: a step of its record.
        step, what = f"read as {reader.name}", "the approver's login could not read the request"
        path = f"/api/v1/approvals/{quote(request)}"
        reply = self._read(record, step, what, path, reader.key)
        if self._faults():
            return [line]
        if record.steps[step].why:
            # Only this refusal says the role may not approve; any other 403 is a fault.
            line.got = {"may_approve": False, "reason": "insufficient_role"}
        elif isinstance(reply.body.get("may_approve"), bool):
            line.got = {
                "may_approve": reply.body["may_approve"],
                "reason": shape(reply.body.get("may_approve_reason"), _REASONS),
            }
        else:
            line.fail("the request shows no may_approve (true or false)")
            return [line]
        line.note = f"request {request}{others}"
        if case["relation"] in _PEOPLE_KNOWN:
            known = self.people_known.get(request)
            if known is not _PEOPLE_KNOWN[case["relation"]]:
                line.fail(
                    f"the stand-in file names this login for requesters.{case['relation']}, "
                    f"but the request says people_behind_known: {shape_flag(known)}"
                )
        return [_compare_may_approve(line)]

    def _refused_approvals(self, reader: Login) -> bool | _Failed:
        """Whether MEHO refuses *reader* every approvals read; a fault when the read failed.

        The read of the approvals list has three answers. HTTP 403
        ``insufficient_role``: the login may not approve. A list: the login
        can read approvals. Both are kept, so each login reads once. Any
        other answer is a failed read: it is not kept, and it never counts
        as "the login can read approvals".
        """
        if reader.name not in self._approvals_refused:
            reply = self.install.rest("GET", "/api/v1/approvals?status=pending", reader.key)
            if _limit(reply):
                self._approvals_refused[reader.name] = True
            elif reply.code == 200 and isinstance(reply.body, list):
                self._approvals_refused[reader.name] = False
            else:
                detail = reply.body.get("detail") if isinstance(reply.body, dict) else None
                return _Failed(
                    f"reading the approvals list {_answered(reply)}{_detail(reply, detail)}"
                )
        return self._approvals_refused[reader.name]

    def _approve_request(self, case: dict[str, Any]) -> tuple[Login, Call, str, str] | str:
        """The approver's login and what :meth:`_made_request` gives; or why there is no request."""
        reader = self.s.roles.get(case["role"])
        if reader is None:
            return f"the stand-in file names no login for the role {case['role']}"
        if case["relation"] not in _REQUESTER:
            return f"the runner knows no requester for the relation {case['relation']}"
        who, how = _REQUESTER[case["relation"]]
        if how == "console":
            return CONSOLE_WAY
        if who == "reader":
            requester: Login | None = reader
        else:
            requester = self.s.requesters.get(who.removeprefix("requesters."))
        if requester is None:
            return f"the stand-in file names no login for {who}"
        if case["relation"] == "other_person" and requester.name == reader.name:
            return "the approver is the person who made the request"
        op = self.s.levels.get(case["level"])
        if op is None:
            return f"the stand-in file names no operation for {case['level']}"
        # Decided from the stand-in file alone, before any setup result.
        never = self._never_tested("rest", op)
        if never is not None:
            return never
        if case["level"] in self._level_problem:
            return self._level_problem[case["level"]]
        made = self._made_request(requester, how, case["level"], op)
        return made if isinstance(made, str) else (reader, *made)

    def _made_request(
        self, login: Login, how: str, level: str, op: Operation
    ) -> tuple[Call, str, str] | str:
        """The call of *login* at *level*, the waiting request it made, and a note; or why not.

        The call is one that went out before (:meth:`_keep`), when there is
        one: then no call is sent here. The case reads a call with no failed
        step and a request that a read showed. The note then names that call
        and each other call with a failed step.

        Without such a call, a failed step comes first, also when a read
        shows the request that the call saved: the line fails and names each
        call with a failed step (:meth:`_save`). A fault is a :class:`_Failed`.
        """
        key = (login.name, how, level)
        if key not in self._made:
            # No call went out yet: the request alone is needed, not the audit row.
            self._made[key] = [self.call(login, op, "rest", audit=False)]
        records = self._made[key]
        failed = [record for record in records if record.failures()]
        clean = [record for record in records if not record.failures()]
        for record in clean:
            if record.request is not None:
                self._used[record.ref] = record
                others = [f"; {_named(other)} is not used: {other.report()}" for other in failed]
                mine = f" of {_named(record)}" if failed else ""
                return record, record.request, mine + "".join(others)
        if failed:
            self._used.update({record.ref: record for record in failed})
            if len(failed) > 1:
                self._said = {record.ref: f"{_named(record)}: " for record in failed}
            return _Failed("; ".join(self._faults()))
        # No call made a request. A call that MEHO answered says why, before
        # a call with a clear "no".
        record = next((record for record in clean if record.refused() is None), clean[0])
        self._used[record.ref] = record
        why = record.refused()
        # A refused read of the audit row says nothing about the request: the answer does.
        if why is not None and why != record.steps["audit"].why:
            return why
        answer = answer_word(record.reply.get("status"))
        why = f"the call of {login.name} at {level} was answered {answer}, so no request waits"
        return why if answer == "run" else _Failed(why)

    # --- the rule table ------------------------------------------------------------

    def _case_rule_table(self, case: dict[str, Any]) -> list[Line]:
        line = self._line = Line(case["id"], "rest_preview", dict(case["expect"]))
        op = self.s.rules.get(case["rule"])
        if op is None:
            return [
                line.not_covered(
                    f"the stand-in file names no operation for the rule {case['rule']}"
                )
            ]
        reply = self.install.rest("POST", "/api/v1/operations/preview", self.s.admin.key, op.body())
        if not _good_preview(reply, self.unavailable_ok):
            line.fail(str(_preview_problem(reply, self.unavailable_ok)))
            return [line]
        level = shape(reply.body.get("safety_level"), self.levels)
        line.got = {"level": level}
        least = line.expected["min_level"]
        if level not in self.levels:
            line.fail(f"the preview gave no risk level ({_http(reply)})")
        elif self.levels.index(level) < self.levels.index(least):
            line.fail(f"level {level} is below {least}")
        return [line]

    # --- an operation that leaves out a fact ----------------------------------------

    def _case_missing_attribute(self, case: dict[str, Any]) -> list[Line]:
        """One line per way in, with the operation the stand-in file names for the case's row.

        No agent rule changes these cells: MEHO reads the default cells for
        a package operation that leaves out a fact, and the two imported
        rows wait whatever an agent rule says.
        """
        key, login = self._login_of(case)
        op = self.s.missing_attribute.get(case["row"])
        for way in case["ways"]:
            line = self._line = Line(case["id"], way, _expected_of(case["expect"], way))
            if way == "console":
                line.not_covered(CONSOLE_WAY)
            elif login is None:
                line.not_covered(f"the stand-in file names no login for callers.{key}")
            elif op is None:
                line.not_covered(NO_MISSING_OPERATION.format(row=case["row"]))
            elif (never := self._never_tested(way, op)) is not None:
                line.not_covered(never)
            elif way == "explain":
                self._explain(line, case["caller"], login, op)
            elif way == "mcp_preview":
                self._mcp_preview(line, login, op)
            else:
                # Its own key: no "who approves" case reads the request of this call.
                self._real_call(line, case["id"], login, op, way)
            self._save(line)
        return []

    # --- the high-risk raise and the level of an imported operation ---------------

    def _case_high_risk(self, case: dict[str, Any]) -> list[Line]:
        """One preview of an operation that the rule reaches, stored below the raised level."""
        line = self._line = Line(case["id"], "rest_preview", _shown(case["expect"]))
        op = self.s.high_risk.get(case["rule"])
        if op is None:
            return [
                line.not_covered(
                    f"the stand-in file names no operation for high_risk.{case['rule']}"
                )
            ]
        if case["marked_target"]:
            why = self._not_marked(op)
            if why is not None:
                return [_mark(line, why)]
        reply = self._admin_preview(line, op)
        if reply is None:
            return [line]
        stored = line.got["registered"]
        if self.levels.index(stored) >= self.levels.index(case["expect"]["level"]):
            return [
                line.not_covered(
                    f"not covered: {op.op_id} is stored at {stored} here, "
                    "so the raise does not show"
                )
            ]
        _check_answer(line, reply, "policy_verdict")
        if line.result != FAIL and line.expected["answer"] == "wait":
            reasons = _level_reasons(reply.body.get("policy_reason"))
            if reasons is None:
                line.fail("the answer names no reason for the level in force")
            elif case["rule"] not in reasons:
                return [
                    line.not_covered(
                        f"not covered: {op.op_id} reached {line.expected['level']} without "
                        f"{case['rule']}, so this rule did not raise it"
                    )
                ]
        return [line]

    def _not_marked(self, op: Operation) -> str | None:
        """Why MEHO does not show the target of *op* as high risk; None when it does."""
        if not op.target:
            return f"not covered: the stand-in operation {op.op_id} names no target"
        read = self.install.rest("GET", f"/api/v1/targets/{quote(op.target)}", self.s.admin.key)
        if _limit(read):
            return (
                f"not covered: the admin login may not read the target of {op.op_id} "
                f"({_http(read)})"
            )
        if not read.ok:
            return _Failed(f"reading the target of {op.op_id} {_answered(read)}")
        if read.body.get("high_risk") is not True:
            return f"not covered: MEHO does not show the target of {op.op_id} as high risk"
        return None

    def _case_imported_level(self, case: dict[str, Any]) -> list[Line]:
        """One preview of the imported operation that the stand-in file names for the cell."""
        line = self._line = Line(case["id"], "rest_preview", _shown(case["expect"]))
        op = self.s.imported_level.get(f"{case['stored']}:{case['facts']}")
        if op is None:
            return [
                line.not_covered(
                    f"the stand-in file names no operation for imported_level."
                    f"{case['stored']}:{case['facts']}"
                )
            ]
        reply = self._admin_preview(line, op)
        if reply is None:
            return [line]
        source_kind = reply.body.get("source_kind")
        if not isinstance(source_kind, str) or source_kind not in _SOURCE_KINDS:
            line.fail(f"the preview gave no source kind ({_http(reply)})")
            return [line]
        if source_kind != "ingested":
            return [
                line.not_covered(
                    f"not covered: {op.op_id} is a {source_kind} operation here, "
                    "not an imported one"
                )
            ]
        _check_answer(line, reply, "policy_verdict")
        raised = self.levels.index(case["facts"]) > self.levels.index(case["stored"])
        if line.result != FAIL and line.expected["answer"] == "wait":
            reasons = _level_reasons(reply.body.get("policy_reason"))
            want = (
                "imported_by_table"
                if self.levels.index(case["facts"]) >= self.levels.index(case["stored"])
                else "imported_stored_level"
            )
            if reasons is None:
                line.fail("the answer names no reason for the level in force")
                return [line]
            external = sorted(r for r in reasons if r in _EXTERNAL_RAISES)
            if external:
                return [
                    line.not_covered(
                        f"not covered: {op.op_id} was raised by {', '.join(external)} here, "
                        "so the imported-level rule did not decide it"
                    )
                ]
            if want not in reasons:
                line.fail(f"level reason: expected {want}")
                return [line]
        if line.result != FAIL and not raised:
            line.note = FACTS_NOT_SHOWN
        return [line]

    def _admin_preview(self, line: Line, op: Operation) -> Reply | None:
        """The admin's REST preview of *op*, its stored level in the line; None when it failed."""
        reply = self._preview(self.s.admin, op, "rest", self._ref())
        if not _good_preview(reply, self.unavailable_ok):
            line.fail(str(_preview_problem(reply, self.unavailable_ok)))
            return None
        line.got["registered"] = shape(reply.body.get("registered_level"), self.levels)
        if line.got["registered"] not in self.levels:
            line.fail(f"the preview gave no stored level ({_http(reply)})")
            return None
        return reply


def _named(record: Call) -> str:
    """How a note names the call of *record* next to another call: its way in and work reference."""
    way = {"rest": "REST", "mcp": "MCP"}[record.way]
    return f"the {way} call (work reference {record.ref})"


def _clear_no(line: Line, record: Call, why: str, not_counted: NotCounted | None) -> Line:
    """The line of a call with a clear "no" of a step (*why*): "not covered", or failed.

    The call's own answer comes first: a later read cannot hide that it
    differs from the plan. Then the line fails and names *why* too. Only a
    reason of *not_counted* (the kind of login that MEHO already showed)
    makes such a line "not covered".
    """
    if _good(record.answer, _GOOD_CALL):
        _check_answer(line, Reply(200, record.reply), "status")
        if line.result == FAIL:
            other = None if not_counted is None else not_counted(line)
            if other is None:
                line.fail(why)
                return line
            why = other
    return line.not_covered(why)


def _check_audit_row(line: Line, row: dict[str, Any]) -> None:
    """Compare the rule and the kind of caller of the audit row *row* with what *line* expects.

    A line that already failed keeps the note that says why.
    """
    line.got["rule"] = shape(row.get("policy_rule"), pattern=_RULE)
    line.got["caller_kind"] = shape(row.get("caller_kind"), _KINDS)
    for key in ("rule", "caller_kind"):
        if line.expected[key] is None:
            if line.result != FAIL:
                line.note = "the rule name is not covered: the model names no rule for this answer"
        elif line.got[key] != line.expected[key]:
            line.fail(f"audit row {key}: expected {line.expected[key]}, got {line.got[key]}")


def _ruled_cell(
    line: Line, case: dict[str, Any], login: Login, ruled: tuple[str, str] | None
) -> str | None:
    """Why an agent rule of the tenant makes this default-policy cell not covered; else None.

    Where the rule lets the cell run above the limit of the role, the cell
    waits with ``model:above_limit_waits``: the line then expects that, for a
    login with the same role as the login of the proof.
    """
    if ruled is None:
        return None
    rule, role = ruled
    if rule == ABOVE_LIMIT and login.role == role:
        line.expected["answer"] = "wait"
        if "rule" in line.expected:
            line.expected["rule"] = ABOVE_LIMIT
        return None
    return (
        f"not covered: an agent rule of this tenant changes the cell of {case['caller']} at "
        f"{case['level']} (MEHO names {rule} for a login with the role {role}); "
        "check this cell in a tenant without agent rules"
    )


def _compare_may_approve(line: Line) -> Line:
    if line.got["may_approve"] != line.expected["may_approve"]:
        line.fail(
            f"may approve: expected {line.expected['may_approve']}, got {line.got['may_approve']}"
        )
    return line


def shape_flag(value: Any) -> str:
    """``true``, ``false`` or ``missing`` for a field that must be true or false."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return "missing"


def _mark(line: Line, why: str) -> Line:
    """*line* failed when *why* is a fault, else not covered."""
    if isinstance(why, _Failed):
        line.fail(why)
        return line
    return line.not_covered(why)


def _expected_of(expect: dict[str, Any], way: str) -> dict[str, Any]:
    """What one way in can show: a call its audit row, explain who approves.

    A preview answer has no list of who may approve, so a preview line
    expects none. For a case that names a level in force, a preview and
    explain also show that level and the rule, but only in the reason text
    of an answer that waits. A preview shows the registered level
    (``registered_level``) and the level in force (``safety_level``).
    """
    keep = ["answer"]
    if way in ("rest", "mcp_call", "console"):
        keep += ["rule", "caller_kind"]
    else:
        keep += ["approvers"] if way == "explain" else []
        keep += ["level", "rule"] if "level" in expect and expect["answer"] == "wait" else []
        keep += ["registered"] if way == "mcp_preview" else []
    return {k: expect[k] for k in keep if k in expect}


def _shown(expect: dict[str, Any]) -> dict[str, Any]:
    """What a preview shows of *expect*: the level in force and the rule only when it waits."""
    if expect["answer"] == "wait":
        return dict(expect)
    return {k: v for k, v in expect.items() if k not in ("level", "rule")}


def _pinned_differences(case: dict[str, Any], request: str) -> list[str]:
    """Where the case's answer is not the one that the tests named for *request* expect."""
    level, relation = case["level"], case["relation"]
    found = []
    pinned = approve_answer(case["role"], level, relation)
    if pinned != case["expect"]["may_approve"]:
        found.append(
            f"the plan says may approve {case['expect']['may_approve']}, "
            f"{APPROVE_TABLE_TEST} expects {pinned}"
        )
    if request == "runs_at_once":
        for kind in REQUESTER_KINDS[relation]:
            answer = grid_answer(level, kind)
            if answer != "run":
                found.append(
                    f"the plan lets {kind} run at {level}, {DEFAULT_GRID_TEST} expects {answer}"
                )
    return found


def _pinned_cover(case: dict[str, Any], request: str) -> bool:
    """Do the tests named for *request* check this cell (role, level, relation, callers)?"""
    level, relation = case["level"], case["relation"]
    if not approve_covers(case["role"], level, relation):
        return False
    if request != "runs_at_once":
        return True
    kinds = REQUESTER_KINDS.get(relation, ())
    return bool(kinds) and all(grid_covers(level, kind) for kind in kinds)


def _proven_or_differs(line: Line, case: dict[str, Any], request: str) -> Line:
    """Proven by test only when a named test checks the cell and expects the case's answer."""
    if request == "reader_never_waits" and (
        case["role"] != "Reader" or case["relation"] not in _READER_OWN
    ):
        return line.not_covered(NOT_READER_OWN)
    try:
        if not _pinned_cover(case, request):
            return line.not_covered(NOT_PINNED)
        found = _pinned_differences(case, request)
    except PinnedTableError as exc:
        return line.differs(f"cannot read the test's table: {exc}")
    except Exception as exc:
        # Any other fault in the data file (a missing file, a file that is
        # not JSON): the cell is not proven and the run goes on.
        # Only the kind of error goes into the line, never its text.
        return line.differs(f"cannot read the test's table: {type(exc).__name__}")
    return line.differs("; ".join(found)) if found else line.proven(request)


def _check_answer(line: Line, reply: Reply, key: str) -> Line:
    """Compare the answer, and who approves when the line expects it.

    Only an explain line expects who approves. The field ``approvers`` of
    any other reply is not read. The roles are compared as explain names
    them, the lowest first, with the roles of the case: the same roles in
    the same order.

    Only shaped fields of the reply go into the line (:func:`shape`).
    """
    if not reply.ok:
        line.got = {"answer": "no answer"}
        line.fail(f"no answer (HTTP {reply.code}) {reply.error}".strip())
        return line
    body = reply.body
    line.got["answer"] = shape(answer_word(body.get(key)), _ANSWERS)
    if line.got["answer"] != line.expected["answer"]:
        # Only MEHO's own error code, from its fixed list: never the error text.
        code = _error_code(body)
        line.fail(f"expected {line.expected['answer']}, got {line.got['answer']} {code}".strip())
    if "approvers" in line.expected and line.got["answer"] == "wait":
        shown = body.get("approvers")
        roles = shown.get("roles") if isinstance(shown, dict) else None
        if not isinstance(roles, list):
            line.fail("the answer shows no list of who may approve")
            return line
        # The roles as explain names them, in its order: no role is merged
        # with another one, so a missing role fails the line.
        line.got["approvers"] = [shape(role, _ROLES) for role in roles]
        if line.got["approvers"] != line.expected["approvers"]:
            line.fail(
                f"who may approve: expected {', '.join(line.expected['approvers'])}, "
                f"got {', '.join(line.got['approvers'])}"
            )
    _check_levels(line, body)
    return line


def _level_reasons(reason: Any) -> tuple[str, ...] | None:
    """The comma-separated level-in-force reasons from *reason*, or None when absent.

    The caller never copies raw reason text into a line: it checks membership
    against known constant names only, so secrets in *reason* cannot leak.
    """
    if not isinstance(reason, str):
        return None
    found = _REASONS_IN_REASON.search(reason)
    if found is None:
        return None
    parts = tuple(part.strip() for part in found.group("reasons").split(",") if part.strip())
    return parts or None


def _shown_level(line: Line, body: Mapping[str, Any]) -> str:
    """The level in force a preview shows (``safety_level``); a missing or low one fails *line*.

    MEHO never shows a level in force below the registered level. Every
    preview shows ``registered_level``: a line that does not compare it still
    fails when it is missing.
    """
    shown = shape(body.get("safety_level"), _LEVELS)
    registered = shape(body.get("registered_level"), _LEVELS)
    if "registered" not in line.expected and registered not in _LEVELS:
        line.fail(f"the preview gave no registered level (registered_level): got {registered}")
    if shown not in _LEVELS:
        line.fail(f"the preview gave no level in force (safety_level): got {shown}")
    elif registered in _LEVELS and _LEVELS.index(shown) < _LEVELS.index(registered):
        line.fail(
            f"level in force (safety_level) {shown} is below the registered level {registered}"
        )
    return shown


def _check_levels(line: Line, body: Mapping[str, Any]) -> None:
    """Compare the registered level, the level in force and the rule, where *line* expects them.

    The registered level is the preview field ``registered_level``. The level
    in force is the preview field ``safety_level``, and the reason text of
    an answer that waits names it and the rule: ``policy_reason`` of a
    preview, ``today.reason`` of explain. Only the level words and the rule
    id go into the line, never the reason text.

    A preview with no ``registered_level`` or no ``safety_level`` fails the
    line: no other field stands in for them.
    """
    if "registered" in line.expected:
        line.got["registered"] = shape(body.get("registered_level"), _LEVELS)
        if line.got["registered"] != line.expected["registered"]:
            line.fail(
                f"registered level (registered_level): expected {line.expected['registered']}, "
                f"got {line.got['registered']}"
            )
    shown = _shown_level(line, body) if line.way in _PREVIEW_WAYS else None
    if "level" not in line.expected or line.got["answer"] != "wait":
        return
    today = body.get("today")
    reason = today.get("reason") if isinstance(today, dict) else body.get("policy_reason")
    found = _LEVEL_IN_FORCE.search(reason) if isinstance(reason, str) else None
    if found is None:
        line.fail("the answer names no level in force")
    else:
        line.got["level"] = shape(found.group(1), _LEVELS)
        if line.got["level"] != line.expected["level"]:
            line.fail(f"level in force: expected {line.expected['level']}, got {line.got['level']}")
        elif shown in _LEVELS and shown != line.got["level"]:
            line.fail(
                f"level in force (safety_level): the reason text says {line.got['level']}, "
                f"got {shown}"
            )
    found = _RULE_IN_REASON.search(reason) if isinstance(reason, str) else None
    if found is None:
        line.fail("the answer names no rule")
        return
    line.got["rule"] = shape(found.group(1), pattern=_RULE)
    if line.got["rule"] != line.expected["rule"]:
        line.fail(f"rule: expected {line.expected['rule']}, got {line.got['rule']}")


def cell_groups(cells: list[str], lines: list[Line]) -> dict[str, list[str]]:
    """Each cell in one of four groups: ran and equal, ran and different, proven, not covered.

    A cell ran when one of its lines ran; it is different when one of those
    failed. A cell that did not run is proven when one of its lines is and
    none differs from the test; else it is not covered. The extra key
    :data:`DIFFERS` lists the not covered cells that differ from the test.
    """
    by_cell: dict[str, set[str]] = {}
    for line in lines:
        by_cell.setdefault(line.cell, set()).add(line.result)
    groups: dict[str, list[str]] = {PASS: [], FAIL: [], DIFFERS: [], PROVEN: [], NOT_COVERED: []}
    for cell in cells:
        results = by_cell.get(cell, set())
        if FAIL in results:
            groups[FAIL].append(cell)
        elif PASS in results:
            groups[PASS].append(cell)
        elif DIFFERS in results:
            groups[NOT_COVERED].append(cell)
            groups[DIFFERS].append(cell)
        elif PROVEN in results:
            groups[PROVEN].append(cell)
        else:
            groups[NOT_COVERED].append(cell)
    return groups


def summary(runner: Runner, url: str) -> str:
    """The short text summary of a run."""
    cells = list(dict.fromkeys(case["id"] for case in runner.cases))
    groups = cell_groups(cells, runner.lines)
    covered = groups[PASS] + groups[FAIL]
    count = {r: sum(1 for x in runner.lines if x.result == r) for r in groups}
    text = [
        f"policy plan test, run {runner.install.run_ref}, install {url}",
        f"cells: {len(cells)}; ran and equal: {len(groups[PASS])}; "
        f"ran and different: {len(groups[FAIL])}; proven by test: {len(groups[PROVEN])}; "
        f"not covered: {len(groups[NOT_COVERED])} "
        f"(of these, differs from the test: {len(groups[DIFFERS])})",
        f"lines: pass {count[PASS]}, fail {count[FAIL]}, differs from the test {count[DIFFERS]}, "
        f"proven by test {count[PROVEN]}, not covered {count[NOT_COVERED]}",
        f"requests of this run rejected at the end: {runner.rejected}; "
        f"may still wait: {len(runner.left)}",
    ]
    if not covered:
        text.append("[FAIL] no cell was covered")
    for line in runner.lines:
        if line.result == FAIL:
            text.append(
                f"[FAIL] {line.cell} ({line.way}): {line.note}; audit row {line.audit_id or 'none'}"
            )
        elif line.result == DIFFERS:
            text.append(f"[DIFFERS] {line.cell}: {line.note}")
    for left in runner.left:
        text.append(f"[left] {left}")
    return "\n".join(text) + "\n"


def _out(hider: Hider, text: str, to: Any) -> bool:
    """The one writer of the tool: hide, check for every secret, then write to a path or stream.

    Nothing is written, and it gives False, when a secret value is still in the text.
    """
    try:
        text = hider.safe(text)
    except SecretLeftError:
        return False
    if isinstance(to, Path):
        to.write_text(text, encoding="utf-8")
    else:
        to.write(text)
    return True


def _say(hider: Hider, text: str) -> None:
    if not _out(hider, f"policy_plan_e2e: {text}\n", sys.stderr):
        sys.stderr.write("policy_plan_e2e: a message was held back: it held a secret value\n")


def _without_proof(cases: dict[str, Any]) -> str | None:
    """The first case that misses a part a newer generator writes, and that part; else None.

    A hard-limit case with a cover needs its proof. A case of ``high_risk``
    and ``imported_level`` needs the answer it expects.
    """
    for case in cases["cases"]:
        case_id = shape(case.get("id"), pattern=re.compile(r"[a-z_:]{1,120}"))
        needs = case["table"] == "hard_limit" and case.get("cover") in COVER_PROOF
        if needs and not isinstance(case.get("proof"), dict):
            return f"{case_id} has no proof"
        preview = case["table"] in ("high_risk", "imported_level")
        if preview and (not isinstance(case.get("expect"), dict) or "answer" not in case["expect"]):
            return f"{case_id} has no answer"
    return None


def main(
    argv: list[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--cases", type=Path, required=True, help="the cases (policy_plan_cases.py)"
    )
    parser.add_argument("--stand-in", type=Path, required=True, help="the stand-in file (YAML)")
    parser.add_argument("--out", type=Path, default=Path("policy-plan-e2e-results.jsonl"))
    args = parser.parse_args(argv)
    hider = Hider()
    cases = json.loads(args.cases.read_text(encoding="utf-8"))
    old = _without_proof(cases)
    if old is not None:
        _say(
            hider,
            f"the cases file is from an older policy_plan_cases.py: the case {old}; "
            "make the cases file again with scripts/acceptance/policy_plan_cases.py",
        )
        return 2
    rules = [case["rule"] for case in cases["cases"] if case["table"] == "rule_table"]
    of_missing = [case["row"] for case in cases["cases"] if case["table"] == "missing_attribute"]
    high_risk = [case["rule"] for case in cases["cases"] if case["table"] == "high_risk"]
    imported = [
        f"{case['stored']}:{case['facts']}"
        for case in cases["cases"]
        if case["table"] == "imported_level"
    ]
    try:
        stand_in = load_stand_in(
            args.stand_in,
            os.environ if env is None else env,
            hider,
            cases["levels"],
            rules,
            list(dict.fromkeys(of_missing)),
            high_risk,
            imported,
        )
    except StandInError as exc:
        _say(hider, str(exc))
        return 2
    run_ref = f"policy-plan-e2e-{uuid.uuid4().hex[:8]}"
    install = Install(
        stand_in.install, hider, run_ref, stand_in.cli, stand_in.tenant, stand_in.ca_file
    )
    runner = Runner(cases, stand_in, install)
    try:
        code = runner.run()
    except RefusedError as exc:
        _say(hider, str(exc))
        return 2
    except (RenewalError, UnreachableError) as exc:
        # Its text is the runner's own sentence: a login name, an HTTP code, why it got no answer.
        _say(hider, f"the run stopped: {exc}")
        code = 1
    except Exception as exc:
        # Only the kind of fault: its text may hold a value. What ran is still written.
        _say(hider, f"the run stopped: {type(exc).__name__}")
        code = 1
    if runner.cleanup_renewal is not None:
        _say(hider, f"the clean-up could not renew a token: {runner.cleanup_renewal}")
        code = 1
    text = "".join(json.dumps(hider.hide(asdict(x))) + "\n" for x in runner.lines)
    if not _out(hider, text, args.out):
        _say(hider, "nothing written: a secret value is still in the result")
        return 1
    if not _out(hider, summary(runner, stand_in.install), sys.stdout):
        _say(hider, "the summary was held back: a secret value is still in it")
        return 1
    return code


if __name__ == "__main__":
    raise SystemExit(main())
