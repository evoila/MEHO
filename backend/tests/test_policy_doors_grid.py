# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The default policy of the policy plan, cell by cell, through every way in.

The expected answers come from the owner's policy plan (29 November 2026),
not from the code: each cell names the line of the plan that decides it
(``plan.md`` of the plan, written ``L<n>`` in the test id).

* The grid (L22-L27): ``safe`` runs for every caller; ``caution`` runs for a
  person in the web console and waits for an agent; ``dangerous`` and
  ``destructive`` wait.
* What is ``safe``, every caller may run, also an agent (L35).
* Refusals come from the role: a Reader may not run a change (L39).
* A ``destructive`` operation needs a preview first (L188). Each
  ``destructive`` call runs three times. With no preview it is refused: the
  made-up operation has no preview and the call names none. A second made-up
  operation has a preview that shows what else is affected. A call of it
  that sends no hash is refused too. With the valid hash it waits: the cell
  asks the door's own preview for the hash, checks that this preview gave
  its planned answer, and sends the hash with the call.
* A hosted agent run never does more than its person may do (L37), so it
  takes the agent column.

Each cell runs for four roles (Reader, Operator, Admin, Platform Admin) and
four logins: a person in the web console, the person's own token, an agent
login and a service login (the plan's three kinds of caller; the last two
are both the plan's service agent, L38 and L399). Each door is a real route:
REST call and preview, MCP ``call_operation`` and ``preview_operation``, the
explain route, and the console's call and preview. A hosted agent run and
the ``system`` caller have no route of their own; they ask the same
meta-tools in process.

A cell passes only on the planned answer:

* a refusal must have the planned reason code, and the answer the planned
  HTTP code (a door's refusal by role is a 403 on REST and in the console);
* a call's audit row is the row the door names, and it names the caller, the
  kind of caller and the rule that decided (L40);
* a call that waits stored its approval request;
* a preview's audit row names the rule too. The console preview page shows
  the request and not the answer, so this row is what tells "runs" from
  "waits" there;
* explain names the rule of a call that waits, and for a ``destructive``
  call it lists the preview check among the checks it did not make.

:data:`NOT_RUN` names every cell of the full table that this module does not
run, with the reason. A control fails when a cell is in neither.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Final

import pytest
import structlog

from meho_backplane.auth.delegation import ACTOR_SUB_KEY, delegated_operator
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.operations._preview import PreviewContext, register_preview_builder
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.operations.role_floors import READER_CHANGE_SENTENCE
from tests._hard_to_undo_helpers import TENANT, add_connector, seed_target
from tests._policy_doors_helpers import (
    ALL_DOORS,
    CALLER_KIND,
    DOOR_ROLE_REFUSAL,
    DOOR_ROLE_REFUSAL_HTTP,
    DOORS,
    Answer,
    Doors,
    check_call_row,
    check_preview_row,
    doors_env,
    read_call,
    read_explain,
    read_mcp,
    read_preview,
    seed_tenant,
)
from tests.test_policy_switch_cells import _CONNECTOR, _FACTS, _PRODUCT, _op_id, _register

_TARGET = "cell-box-01"
_LEVELS = ("safe", "caution", "dangerous", "destructive")
_ROLES = ("Reader", "Operator", "Admin", "Platform Admin")
_TENANT_ROLE = {
    "Reader": TenantRole.READ_ONLY,
    "Operator": TenantRole.OPERATOR,
    "Admin": TenantRole.TENANT_ADMIN,
    "Platform Admin": TenantRole.TENANT_ADMIN,
}
#: A ``destructive`` operation with a preview that shows what else is affected.
_PREVIEWED = "cellbox.box.destructive_previewed"
#: The three ways each ``destructive`` call runs: the operation with no preview, and the
#: operation with a preview, once with no hash and once with the valid hash.
_PREVIEWS = ("no_preview", "preview_not_sent", "valid_preview")
#: The ways that call the operation with a preview.
_OF_THE_PREVIEWED = ("preview_not_sent", "valid_preview")
#: The refusal of a Reader's call that asks for a change: the code and its sentence.
READER_CHANGE: Final[str] = f"insufficient_role: {READER_CHANGE_SENTENCE}"
#: The preview door that gives the hash for each call door.
_PREVIEW_DOOR = {
    "console_call": "console_preview",
    "rest_call": "rest_preview",
    "mcp_call": "mcp_preview",
    "inproc_call": "inproc_preview",
}
#: The agent of the hosted run.
_HELPER = "agent:cell-helper"

#: One cell of the table: level, login, role, door, and the preview of a ``destructive`` call.
Cell = tuple[str, str, str, str, str]


#: Expected until #7977: each of these Reader cells expects today's door refusal.
#: The call doors ask for the Operator role before the policy gate, so a
#: Reader is refused there: a ``safe`` read, which the plan says runs (L35),
#: and ``vault.kv.read``, which the plan says waits (L63, L82, L26). Each cell
#: is run and must give exactly this refusal; #7977 moves these cells to the
#: plan's answer and removes this list.
READER_DOOR_REFUSAL_UNTIL_7977: frozenset[tuple[str, str, str, str]] = frozenset(
    [("safe", column, "Reader", door) for column, doors in DOORS.items() for door in doors]
    + [
        ("vault.kv.read", "person", "Reader", "console_call"),
        ("vault.kv.read", "personal_agent", "Reader", "rest_call"),
        ("vault.kv.read", "personal_agent", "Reader", "mcp_call"),
    ]
)

_TOKEN_IS_A_PERSONAL_AGENT = (
    "the person login is the console session; a person's token at this door "
    "is the login personal_agent"
)
_NO_CONSOLE_SESSION = "this login has a token and no console session"
#: A login and a door that do not exist together, with the reason.
_NO_SUCH_DOOR: Final[dict[tuple[str, str], str]] = {
    ("person", "rest_call"): _TOKEN_IS_A_PERSONAL_AGENT,
    ("person", "rest_preview"): _TOKEN_IS_A_PERSONAL_AGENT,
    ("person", "mcp_call"): _TOKEN_IS_A_PERSONAL_AGENT,
    ("person", "mcp_preview"): _TOKEN_IS_A_PERSONAL_AGENT,
    ("personal_agent", "console_call"): _NO_CONSOLE_SESSION,
    ("personal_agent", "console_preview"): _NO_CONSOLE_SESSION,
    ("agent_login", "console_call"): _NO_CONSOLE_SESSION,
    ("agent_login", "console_preview"): _NO_CONSOLE_SESSION,
    ("service_login", "console_call"): _NO_CONSOLE_SESSION,
    ("service_login", "console_preview"): _NO_CONSOLE_SESSION,
}
_A_READER_GETS_NO_PREVIEW = (
    "a Reader is refused at the preview door, so there is no valid preview hash to send"
)


def _previews(level: str, door: str) -> tuple[str, ...]:
    """The ways a call of *level* runs at *door*: three for a ``destructive`` call, else one."""
    return _PREVIEWS if level == "destructive" and door.endswith("_call") else ("",)


#: Every cell of the full table that this module does not run, with the reason.
NOT_RUN: Final[dict[Cell, str]] = {
    **{
        (level, column, role, door, preview): reason
        for (column, door), reason in _NO_SUCH_DOOR.items()
        for level in _LEVELS
        for role in _ROLES
        for preview in _previews(level, door)
    },
    **{
        ("destructive", column, "Reader", door, "valid_preview"): _A_READER_GETS_NO_PREVIEW
        for column, doors in DOORS.items()
        for door in doors
        if door.endswith("_call")
    },
}


@dataclass(frozen=True)
class Expected:
    """The planned answer of one cell.

    ``reason`` is the reason code of a refusal. ``rule`` is the rule the
    audit row of the request names; it is empty when no rule decided (a
    door refused the role). ``lines`` are the plan lines. ``http`` is the
    HTTP code of the door's answer; a call in process has none.
    """

    answer: str
    reason: str = ""
    rule: str = ""
    lines: str = ""
    http: int = 200


def plan_answer(level: str, column: str, role: str) -> tuple[str, str]:
    """The answer of the plan for a call, and the plan lines that decide it."""
    if level == "safe":
        return "run", "L24-L35"
    if role == "Reader":
        return "refuse", "L39"
    if level == "caution":
        return ("run" if column == "person" else "wait"), "L25"
    if level == "dangerous":
        return "wait", "L26"
    return "wait", "L27-L33"


def expected_rule(level: str, column: str, answer: str) -> str:
    """The rule id the audit row names for a call that runs or waits."""
    del column
    if level == "destructive":
        return "model:destructive_waits"
    if answer == "run":
        return "model:safe_runs" if level == "safe" else "model:person_runs_caution"
    return "model:waits_for_person"


def _at_the_gate(level: str, column: str, answer: str, lines: str, preview: str) -> Expected:
    """What a call or a preview shows when the policy gate decides *answer*."""
    rule = expected_rule(level, column, answer)
    if preview in ("no_preview", "preview_not_sent"):
        # It needs a preview first; the call sends no hash of one.
        return Expected("refuse", "preview_binding_required", rule, f"{lines}+L188")
    if preview == "valid_preview":
        return Expected("wait", rule=rule, lines=f"{lines}+L188")
    return Expected(answer, rule=rule, lines=lines)


def expected(level: str, column: str, role: str, door: str, preview: str) -> Expected:
    """The planned answer of one cell of the grid at *door*."""
    answer, lines = plan_answer(level, column, role)
    by_role = DOOR_ROLE_REFUSAL_HTTP[door]
    if (level, column, role, door) in READER_DOOR_REFUSAL_UNTIL_7977:
        lines = f"{lines}-door_refuses_until_7977"
        return Expected("refuse", DOOR_ROLE_REFUSAL[door], lines=lines, http=by_role)
    if answer == "refuse":
        # A call door names the change; a preview door and explain refuse the role.
        reason = READER_CHANGE if door.endswith("_call") else DOOR_ROLE_REFUSAL[door]
        return Expected("refuse", reason, lines=lines, http=by_role)
    planned = _at_the_gate(level, column, answer, lines, preview)
    if door == "console_preview":
        # The console preview page shows the request, not the answer.
        return Expected("shown", rule=planned.rule, lines=lines)
    if door == "rest_explain" and answer == "run":
        # Explain gives a reason, and so a rule, only for a call that does not run at once.
        return Expected("run", lines=lines)
    return planned


def _id(*parts: str) -> str:
    return "-".join(part for part in parts if part).replace(" ", "_")


def _grid() -> list[Any]:
    cells = []
    for level in _LEVELS:
        for column, doors in DOORS.items():
            for role in _ROLES:
                for door in doors:
                    for preview in _previews(level, door):
                        if (level, column, role, door, preview) in NOT_RUN:
                            continue
                        expect = expected(level, column, role, door, preview)
                        cells.append(
                            pytest.param(
                                level,
                                column,
                                role,
                                door,
                                preview,
                                expect,
                                id=_id(level, column, role, door, expect.lines, preview),
                            )
                        )
    return cells


async def _what_else_is_affected(ctx: PreviewContext) -> dict[str, Any]:
    """The block a ``destructive`` call needs before it may wait for approval."""
    del ctx
    return {
        "blast_radius": {
            "object": {"kind": "box", "id": "box-1"},
            "children": [],
            "irreversibility": "permanent",
        }
    }


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The made-up operations, one for each level, and a target that is not high risk.

    A second ``destructive`` operation has a preview that shows what else
    is affected.
    """
    with doors_env(monkeypatch):
        add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
        seed_tenant()

        async def _seed() -> None:
            for level, facts in _FACTS.items():
                await _register(_op_id(level), level, **facts)
            await _register(_PREVIEWED, "destructive", **_FACTS["destructive"])
            await seed_target(_TARGET, product="cellbox", version="1.x")

        asyncio.run(_seed())
        register_preview_builder(_PREVIEWED, _what_else_is_affected, blast_radius=True)
        yield
        # Take the mark off again; the shared test setup puts the builders back.
        register_preview_builder(_PREVIEWED, _what_else_is_affected)


def _body(op_id: str) -> dict[str, Any]:
    return {"connector_id": _CONNECTOR, "op_id": op_id, "target": _TARGET, "params": {}}


def _cell_op(level: str, preview: str) -> str:
    return _PREVIEWED if preview in _OF_THE_PREVIEWED else _op_id(level)


def _check_answer(got: Answer, expect: Expected) -> None:
    """The door gave the planned answer, with the planned reason code and HTTP code."""
    found = (got.answer, got.reason, got.http_status)
    assert found == (expect.answer, expect.reason, expect.http), got


def _check_preview(got: Answer, expect: Expected, doors: Doors, op_id: str) -> None:
    """A preview door gave its planned answer, and the audit row of this preview names the rule."""
    _check_answer(got, expect)
    if not expect.rule:
        # A door refused the role before any rule decided: the reason code is the proof.
        return
    if expect.answer == "shown":
        assert op_id in got.body, "the page is the preview of this operation"
    check_preview_row(got, sub=doors.sub, kind=CALLER_KIND[doors.column], rule=expect.rule)


def _check_explained(got: Answer, level: str, expect: Expected) -> None:
    """Explain names the rule of a wait, and the preview check only for ``destructive``."""
    assert got.body["today"]["verdict"] == expect.answer, got.body
    if expect.rule:
        assert f"rule {expect.rule}" in got.body["today"]["reason"], got.body
    not_checked = got.body["not_checked"]
    assert ("destructive_preview_binding" in not_checked) == (level == "destructive"), not_checked


def _mcp_result(flag: bool | None, content: dict[str, Any]) -> dict[str, Any]:
    """An MCP ``tools/call`` answer with *content*; *flag* is its ``isError``, None for no flag."""
    result: dict[str, Any] = {"structuredContent": content}
    if flag is not None:
        result["isError"] = flag
    return {"jsonrpc": "2.0", "id": 1, "result": result}


def _read_mcp_call(body: dict[str, Any]) -> Answer:
    return read_mcp(body, read_call)


def _read_mcp_preview(body: dict[str, Any]) -> Answer:
    return read_mcp(body, read_preview)


_BY_ROLE = "insufficient_role"
_DENY = ("refuse", _BY_ROLE)
_NEEDS_A_PREVIEW = {"status": "denied", "extras": {"error_code": "preview_binding_required"}}


def test_every_cell_of_the_table_is_run_or_named_as_not_run() -> None:
    """A control: the full table is the cells of the grid and the cells of ``NOT_RUN``."""
    every = {
        (level, column, role, door, preview)
        for level in _LEVELS
        for column in DOORS
        for role in _ROLES
        for door in ALL_DOORS
        for preview in _previews(level, door)
    }
    run = [tuple(cell.values[:5]) for cell in _grid()]
    assert len(run) == len(set(run)) == 337
    assert len(NOT_RUN) == 207
    assert not set(run) & set(NOT_RUN)
    assert sorted(every - set(run) - set(NOT_RUN)) == []
    assert set(run) | set(NOT_RUN) == every
    assert all(NOT_RUN.values())


@pytest.mark.parametrize(
    ("read", "body"),
    [
        (read_call, {"status": "error", "extras": {"error_code": "connector_error"}}),
        (read_call, {"status": "denied", "extras": {}}),
        (read_preview, {"status": "denied", "policy_verdict": "needs-approval"}),
        (read_preview, {"status": "error", "policy_verdict": "auto-execute"}),
        (read_preview, {"status": "unavailable", "policy_verdict": "auto-execute"}),
        (read_explain, {"status": "error", "answer": "run", "error": "unknown_op"}),
        (read_explain, {"status": "ok", "answer": "refuse", "today": {"reason": _BY_ROLE}}),
        (_read_mcp_call, _mcp_result(True, {"status": "ok"})),
        (_read_mcp_call, _mcp_result(False, _NEEDS_A_PREVIEW)),
        (_read_mcp_call, _mcp_result(None, {"status": "ok"})),
        (_read_mcp_preview, _mcp_result(True, {"status": "ok", "policy_verdict": "auto-execute"})),
    ],
    ids=[
        "call-failed_operation",
        "call-denied_with_no_code",
        "preview-denied_with_a_wait_verdict",
        "preview-error_with_a_run_verdict",
        "preview-unavailable_with_no_code",
        "explain-error_with_an_answer",
        "explain-a_value_the_route_does_not_define",
        "mcp_call-tool_error_flag_with_status_ok",
        "mcp_call-no_tool_error_flag_with_status_denied",
        "mcp_call-no_flag_at_all",
        "mcp_preview-tool_error_flag_with_status_ok",
    ],
)
def test_an_error_is_never_an_answer(read: Any, body: dict[str, Any]) -> None:
    """A control: a door answer that is an error stays an error, with its text."""
    got = read(body)
    assert got.answer.startswith("error: "), got
    assert got.answer not in ("run", "wait", "refuse", "shown")


@pytest.mark.parametrize(
    ("read", "body", "answer", "reason"),
    [
        (read_explain, {"status": "ok", "answer": "deny", "today": {"reason": _BY_ROLE}}, *_DENY),
        (_read_mcp_call, _mcp_result(True, _NEEDS_A_PREVIEW), "refuse", "preview_binding_required"),
        (_read_mcp_call, _mcp_result(False, {"status": "awaiting_approval"}), "wait", ""),
        (_read_mcp_call, _mcp_result(False, {"status": "ok"}), "run", ""),
    ],
    ids=[
        "explain-deny_is_a_refusal",
        "mcp_call-tool_error_flag_with_status_denied",
        "mcp_call-no_tool_error_flag_with_a_wait",
        "mcp_call-no_tool_error_flag_with_status_ok",
    ],
)
def test_the_values_a_route_gives_are_answers(
    read: Any, body: dict[str, Any], answer: str, reason: str
) -> None:
    """A control: the other side of the one above, so the readers refuse no true answer."""
    got = read(body)
    assert (got.answer, got.reason) == (answer, reason), got


@pytest.mark.parametrize(
    "body",
    [
        {"status": "error", "policy_verdict": "needs-approval", "preview_hash": "ab" * 32},
        {"status": "denied", "policy_verdict": "needs-approval", "preview_hash": "ab" * 32},
    ],
    ids=["status_error", "status_denied"],
)
def test_a_preview_that_failed_gives_no_hash(body: dict[str, Any]) -> None:
    """A control: a call never takes its hash from a preview that is an error."""
    got = read_preview(body)
    assert got.answer.startswith("error: "), got
    assert got.preview_hash == ""
    made = read_preview({**body, "status": "ok"})
    assert (made.answer, made.preview_hash) == ("wait", "ab" * 32), made


@pytest.mark.parametrize(("level", "column", "role", "door", "preview", "expect"), _grid())
def test_each_cell_through_each_door(
    box: None, level: str, column: str, role: str, door: str, preview: str, expect: Expected
) -> None:
    del box
    doors = Doors(column, role)
    op_id = _cell_op(level, preview)
    sent: dict[str, Any] = {}
    if preview == "valid_preview":
        # The hash counts only when its preview gave the planned answer.
        preview_door = _PREVIEW_DOOR[door]
        seen = doors.ask(preview_door, _body(op_id))
        _check_preview(seen, expected(level, column, role, preview_door, ""), doors, op_id)
        sent["preview_hash"] = seen.preview_hash
        assert sent["preview_hash"], f"the preview door gives a hash: {seen}"
    got = doors.ask(door, _body(op_id), extra=sent)
    if door.endswith("_preview"):
        _check_preview(got, expect, doors, op_id)
        return
    _check_answer(got, expect)
    if door == "rest_explain":
        if expect.answer != "refuse":
            _check_explained(got, level, expect)
        return
    if not expect.rule:
        # A door refused the role before any rule decided: the reason code is the proof.
        return
    check_call_row(
        got,
        op_id=op_id,
        sub=doors.sub,
        kind=CALLER_KIND[column],
        rule=expect.rule,
        preview_hash=sent.get("preview_hash", ""),
    )


# -- a hosted agent run and the system caller: the meta-tools in process ----


def _person(role: str) -> Operator:
    return Operator(
        sub=f"hosted-{role}".replace(" ", "-").lower(),
        raw_jwt=".".join(("header", "payload", "signature")),
        tenant_id=TENANT,
        tenant_role=_TENANT_ROLE[role],
        platform_admin=role == "Platform Admin",
        web_session=True,
        token_checked=True,
    )


def _in_process(
    operator: Operator, door: str, body: dict[str, Any], *, actor: str | None
) -> Answer:
    async def _do() -> dict[str, Any]:
        if actor is None:
            return await _meta(operator, door, body)
        with structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: actor}):
            return await _meta(operator, door, body)

    answer = asyncio.run(_do())
    return read_call(answer) if door == "inproc_call" else read_preview(answer)


async def _meta(operator: Operator, door: str, body: dict[str, Any]) -> dict[str, Any]:
    if door == "inproc_call":
        return await call_operation(operator, body)
    return await preview_operation(operator, body)


def _hosted_expected(level: str, role: str, door: str, preview: str) -> Expected:
    """The planned answer of a hosted run: the agent column (L37), decided at the gate."""
    answer, lines = plan_answer(level, "service_login", role)
    lines = f"{lines}+L37"
    if answer == "refuse" and door == "inproc_call":
        return Expected("refuse", "insufficient_role", "gate:reader_change", lines)
    if answer == "refuse":
        return Expected("refuse", READER_CHANGE, lines=lines)
    return _at_the_gate(level, "service_login", answer, lines, preview)


def _hosted() -> list[Any]:
    return [
        pytest.param(
            level,
            role,
            door,
            preview,
            expect,
            id=_id(level, "hosted_run", role, door, expect.lines, preview),
        )
        for level in _LEVELS
        for role in _ROLES
        for door in ("inproc_call", "inproc_preview")
        for preview in _previews(level, door)
        for expect in [_hosted_expected(level, role, door, preview)]
    ]


def _check_hosted_preview(got: Answer, expect: Expected) -> None:
    """A preview in process gave its planned answer; for a wait, its reason names the rule."""
    assert (got.answer, got.reason) == (expect.answer, expect.reason), got
    if expect.answer == "wait":
        # A preview in process has no request, so no audit row: its reason names the rule.
        assert f"rule {expect.rule}" in got.body["policy_reason"], got.body


@pytest.mark.parametrize(("level", "role", "door", "preview", "expect"), _hosted())
def test_each_cell_of_a_hosted_agent_run(
    box: None, level: str, role: str, door: str, preview: str, expect: Expected
) -> None:
    del box
    person = _person(role)
    operator = delegated_operator(person)
    op_id = _cell_op(level, preview)
    sent: dict[str, Any] = {}
    if preview == "valid_preview":
        # The hash counts only when its preview gave the planned answer.
        seen = _in_process(operator, "inproc_preview", _body(op_id), actor=_HELPER)
        _check_hosted_preview(seen, _hosted_expected(level, role, "inproc_preview", ""))
        sent["preview_hash"] = seen.preview_hash
        assert sent["preview_hash"], f"the preview gives a hash: {seen}"
    got = _in_process(operator, door, {**_body(op_id), **sent}, actor=_HELPER)
    if door == "inproc_preview":
        _check_hosted_preview(got, expect)
        return
    assert (got.answer, got.reason) == (expect.answer, expect.reason), got
    # A hosted run is a service agent, also when a person started it (L37).
    check_call_row(
        got,
        op_id=op_id,
        sub=person.sub,
        kind="service_agent",
        rule=expect.rule,
        preview_hash=sent.get("preview_hash", ""),
    )


@pytest.mark.parametrize("door", ["inproc_call", "inproc_preview"])
def test_the_system_caller_runs_a_safe_read(box: None, door: str) -> None:
    """L35: what is ``safe``, every caller may run. The other levels are not in the plan."""
    del box
    operator = Operator(
        sub="meho-system-job",
        raw_jwt=".".join(("header", "payload", "signature")),
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
    )
    op_id = _op_id("safe")
    got = _in_process(operator, door, _body(op_id), actor=None)
    assert (got.answer, got.reason) == ("run", ""), got
    if door == "inproc_call":
        check_call_row(got, op_id=op_id, sub=operator.sub, kind="system", rule="model:safe_runs")
