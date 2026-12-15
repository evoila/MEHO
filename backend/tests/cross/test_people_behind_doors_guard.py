# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every place that decides an approval uses the people-behind check.

The check that a request of an agent, service or runner login counts as a
request of the people behind it lives in a few shared functions. This guard
lists every door that decides or answers "may I approve?":

* :func:`~meho_backplane.operations.approval_queue.approve_request` (REST
  approve and decide, the CLI, the web console, approve in order);
* :func:`~meho_backplane.operations.approval_queue.reject_request`, which
  asks the same function as the approve;
* :func:`~meho_backplane.operations.approval_rights.approve_right` and
  :func:`~meho_backplane.operations.approval_rights.approve_right_any_status`
  (the button, the lists, the waiting count, web push);
* :meth:`~meho_backplane.operations.run_approvals.RunApprovalService.approve`
  and the turn-down of a pending list
  (:meth:`~meho_backplane.operations.run_approvals.RunApprovalService.revoke`);
* :func:`~meho_backplane.policy.approve.may_approve` (the policy evaluator).

It fails when a new function writes an approval without being on the list,
or when a listed door stops calling the shared check. A write counts as an
attribute write and as an ``update(...)`` or ``insert(...)`` with
``.values(...)``. A writer with no check of its own
(:func:`~meho_backplane.operations.run_approvals._approve_if_still_pending`)
may be called only by its listed callers, each after its people-behind check.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import meho_backplane
from meho_backplane.operations import approval_queue, approval_rights, run_approvals
from meho_backplane.policy import approve as policy_approve

_SRC = Path(meho_backplane.__file__).parent

#: The functions that write an approval decision, by module and name.
_KNOWN_WRITERS = {
    ("operations/approval_queue.py", "approve_request"),
    ("operations/run_approvals.py", "_approve_if_still_pending"),
}

#: A writer that does not check by itself, and the only functions that may call it.
#: Each of them calls its check before the writer (``test_each_writer_helper_...``).
_HELPER_WRITERS: dict[tuple[str, str], dict[str, str]] = {
    ("operations/run_approvals.py", "_approve_if_still_pending"): {
        "approve": "_check_may_decide",
    },
}


def _sets_an_approval(field: str, value: ast.expr) -> bool:
    """True when setting *field* to *value* records an approve."""
    return field == "approved_by_sub" or (field == "status" and "APPROVED" in ast.unparse(value))


def _writes_an_approval(node: ast.AST) -> bool:
    """True when *node* records an approve: on an attribute, or with ``.values(...)``.

    An attribute write sets ``status`` to APPROVED or sets
    ``approved_by_sub``. A statement ``update(...).values(...)`` or
    ``insert(...).values(...)`` does the same with a keyword or a dict key.
    """
    for child in ast.walk(node):
        if isinstance(child, ast.Assign):
            for target in child.targets:
                if isinstance(target, ast.Attribute) and _sets_an_approval(
                    target.attr, child.value
                ):
                    return True
        if (
            isinstance(child, ast.Call)
            and isinstance(child.func, ast.Attribute)
            and child.func.attr == "values"
        ):
            for keyword in child.keywords:
                if keyword.arg is not None and _sets_an_approval(keyword.arg, keyword.value):
                    return True
            for arg in child.args:
                if isinstance(arg, ast.Dict):
                    for key, value in zip(arg.keys, arg.values, strict=True):
                        if (
                            isinstance(key, ast.Constant)
                            and isinstance(key.value, str)
                            and _sets_an_approval(key.value, value)
                        ):
                            return True
    return False


def test_the_scan_finds_each_way_to_write_an_approval() -> None:
    writes = {
        "obj.approved_by_sub = sub",
        "row.status = ApprovalStatus.APPROVED",
        "update(Row).where(Row.id == x).values(approved_at=now, approved_by_sub=sub)",
        "insert(Row).values(status=ApprovalStatus.APPROVED)",
        "update(Row).values({'approved_by_sub': sub})",
    }
    no_writes = {
        "row.status = ApprovalStatus.REJECTED",
        "update(Row).where(Row.id == x).values(revoked_at=now)",
        "insert(Row).values(status=ApprovalStatus.PENDING)",
    }
    for code in writes:
        assert _writes_an_approval(ast.parse(code)), code
    for code in no_writes:
        assert not _writes_an_approval(ast.parse(code)), code


def test_no_new_function_writes_an_approval_without_the_check() -> None:
    found: set[tuple[str, str]] = set()
    for path in _SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and _writes_an_approval(
                node
            ):
                found.add((path.relative_to(_SRC).as_posix(), node.name))

    assert found == _KNOWN_WRITERS, (
        "A function that writes an approval decision must use the people-behind check "
        "(check_may_decide, with _relation for run approvals). Add it to "
        f"_KNOWN_WRITERS and to the call checks below. Found: {sorted(found)}"
    )


def _calls(function: object) -> set[str]:
    tree = ast.parse(inspect.getsource(function).lstrip())  # type: ignore[arg-type]
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            names.add(func.attr if isinstance(func, ast.Attribute) else ast.unparse(func))
    return names


def test_the_single_request_doors_reach_the_shared_check() -> None:
    assert "_load_pending_for_approval" in _calls(approval_queue.approve_request)
    assert "check_may_decide" in _calls(approval_queue._load_pending_for_approval)
    assert "_right" in _calls(approval_rights.approve_right)
    assert "_right" in _calls(approval_rights.approve_right_any_status)
    assert "check_may_decide" in _calls(approval_rights._right)
    shared = _calls(approval_queue.check_may_decide)
    assert {
        "_check_reviewer_role",
        "check_rights_change_approval",
        "check_grant_approval",
        "_check_approve_rule",
        "_check_approver_role_floor",
    } <= shared
    assert {"approval_relation", "may_approve"} <= _calls(approval_queue._check_approve_rule)
    relation = _calls(approval_queue.approval_relation)
    assert {"is_person_behind", "people_behind_unknown"} <= relation


def test_the_reject_asks_the_function_of_the_approve_and_no_check_of_its_own() -> None:
    """The reject path calls the one function, and none of its parts itself."""
    reject = _calls(approval_queue.reject_request)
    assert "check_may_decide" in reject
    assert "_load_pending" in reject
    assert "_load_pending" in _calls(approval_queue._load_pending_for_approval)
    own_checks = {
        "_check_reviewer_role",
        "check_rights_change_approval",
        "check_grant_approval",
        "_check_approve_rule",
        "_check_approver_role_floor",
        "may_approve",
        "role_floor_denial",
    }
    assert not own_checks & reject


def test_the_run_approval_door_reaches_the_check() -> None:
    assert "_check_may_decide" in _calls(run_approvals.RunApprovalService.approve)
    assert "_check_may_decide" in _calls(run_approvals.RunApprovalService.revoke)
    shared = _calls(run_approvals._check_may_decide)
    assert {"_check_role_floors", "_check_rights_changes", "_check_approve_rule"} <= shared
    own_checks = {"_check_role_floors", "_check_rights_changes", "_check_approve_rule"}
    assert not own_checks & _calls(run_approvals.RunApprovalService.approve)
    assert not own_checks & _calls(run_approvals.RunApprovalService.revoke)
    assert {"_relation", "may_approve"} <= _calls(run_approvals._check_approve_rule)
    assert {"is_person_behind", "people_behind_unknown"} <= _calls(run_approvals._relation)


def _callers_of(name: str) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef, int]]:
    """Each function under the package that calls *name*, with the line of the call."""
    found = []
    for path in _SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for call in ast.walk(node):
                if isinstance(call, ast.Call) and ast.unparse(call.func).split(".")[-1] == name:
                    found.append((path.relative_to(_SRC).as_posix(), node, call.lineno))
    return found


def _first_call_line(function: ast.FunctionDef | ast.AsyncFunctionDef, name: str) -> int | None:
    lines = [
        node.lineno
        for node in ast.walk(function)
        if isinstance(node, ast.Call) and ast.unparse(node.func).split(".")[-1] == name
    ]
    return min(lines) if lines else None


def test_each_writer_helper_is_called_only_after_the_check() -> None:
    """A writer with no check of its own runs only after its caller's people-behind check."""
    wrong = []
    for (file, helper), callers in _HELPER_WRITERS.items():
        for caller_file, function, line in _callers_of(helper):
            check = callers.get(function.name)
            if caller_file != file or check is None:
                wrong.append(f"{caller_file} ({function.name}) calls {helper} with no known check")
                continue
            check_line = _first_call_line(function, check)
            if check_line is None or check_line > line:
                wrong.append(f"{caller_file} ({function.name}) calls {helper} before {check}")
    assert not wrong, "\n".join(wrong)
    for (file, helper), callers in _HELPER_WRITERS.items():
        found = {function.name for caller_file, function, _ in _callers_of(helper)}
        assert found == set(callers), (file, helper, sorted(found))


def test_the_helper_check_finds_a_call_without_the_check() -> None:
    tree = ast.parse(
        "async def approve(session, row):\n"
        "    await _approve_if_still_pending(session, row)\n"
        "    await _check_may_decide(session, row)\n"
    )
    function = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef))
    assert _first_call_line(function, "_check_may_decide") == 3
    assert _first_call_line(function, "_approve_if_still_pending") == 2


def test_the_policy_evaluator_knows_the_people_behind() -> None:
    source = inspect.getsource(policy_approve._relation)
    assert "people_behind" in source
    assert "requester_unknown" in source
    assert "_relation" in _calls(policy_approve._group_rule)
