# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every call that goes ahead under a person's approval passes one check, and binds the approval.

Two source checks of the package:

* Every place that lets a call or a step go ahead under an approval asks
  :func:`~meho_backplane.operations.approved_run_rights.may_go_ahead`. Such a
  place sets the step gate's answer ``_GoAhead.PERSON`` or marks a child call
  as cleared by a person (``mark_child_cleared_by_person``), or is the check of
  the approved call itself. The one exception is named in ``may_go_ahead``:
  an approved call with no approval bound goes ahead; a step or a child call
  with no approval bound does not. Each path that runs a call that waited
  for a person calls its check: the approved call in the dispatcher and in
  the re-run, a step in the step gate, and a child call in the dispatcher.
* Every product call that passes an approved ``_approved`` value, to any
  function, and every ``dispatch(**...)`` runs inside the ``with`` that binds
  the approval (``bind_approved_run``). The callers are listed by name, so a
  new one must be added here on purpose. The step gate lets a step go ahead
  in two places, each right after its own check.
"""

from __future__ import annotations

import ast
from pathlib import Path

from meho_backplane.operations.approved_run_rights import may_go_ahead

_SOURCE = Path(may_go_ahead.__code__.co_filename).resolve().parents[1]

#: The functions that let a call go ahead under an approval, and the calls in each
#: of them that decide it: functions that ask ``may_go_ahead``.
_GO_AHEAD_PLACES: dict[str, tuple[str, ...]] = {
    "operations/composite.py::_gate_subop": (
        "approved_step_refusal_now",
        "run_step_wait_reason",
    ),
    "operations/dispatcher.py::_dispatch_now": ("run_step_wait_reason",),
}

#: Each path that runs a call that waited for a person, and the checks it calls.
_CHECKED_PATHS: dict[str, set[str]] = {
    "operations/dispatcher.py::_dispatch_now": {"approved_run_refusal", "run_step_wait_reason"},
    "operations/composite.py::_gate_subop": {"approved_step_refusal_now", "run_step_wait_reason"},
    "operations/approval_rerun.py::_rights_refusal": {"approved_run_refusal"},
}

#: The functions that ask ``may_go_ahead`` for one kind of call.
_ASKERS = {
    "operations/approved_run_rights.py::approved_run_refusal",
    "operations/approved_run_rights.py::approved_step_refusal_now",
    "operations/run_step_rules.py::_not_covered",
}

#: The product callers of ``dispatch`` with an approved value, and the function that
#: binds the approval around that call (the caller itself, or the one that calls it).
_APPROVED_DISPATCHERS: dict[str, str] = {
    "operations/approval_queue.py::_dispatch_resume_with_bound_context": (
        "operations/approval_queue.py::_dispatch_resume_with_bound_context"
    ),
    "operations/meta_tools.py::_call_operation_impl": (
        "agent/approval_wait.py::_redispatch_approved"
    ),
}


def _functions() -> dict[str, ast.AST]:
    found: dict[str, ast.AST] = {}
    for path in sorted(_SOURCE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found[f"{path.relative_to(_SOURCE)}::{node.name}"] = node
    return found


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _calls(function: ast.AST, name: str) -> list[ast.Call]:
    return [n for n in ast.walk(function) if isinstance(n, ast.Call) and _name(n.func) == name]


def _sets_go_ahead(function: ast.AST) -> bool:
    for node in ast.walk(function):
        if isinstance(node, ast.Attribute) and (node.attr, _name(node.value)) == (
            "PERSON",
            "_GoAhead",
        ):
            return True
        if isinstance(node, ast.Call) and _name(node.func) == "mark_child_cleared_by_person":
            return True
    return False


def test_every_go_ahead_under_an_approval_asks_the_one_check() -> None:
    functions = _functions()
    places = {
        key
        for key, node in functions.items()
        if _sets_go_ahead(node) and not key.endswith("::mark_child_cleared_by_person")
    }
    assert places == set(_GO_AHEAD_PLACES), "a new place lets a call go ahead under an approval"
    for key, deciders_of_place in _GO_AHEAD_PLACES.items():
        for decider in deciders_of_place:
            assert _calls(functions[key], decider), f"{key} does not ask {decider}"
    for key in _ASKERS:
        assert _calls(functions[key], "may_go_ahead"), f"{key} does not ask may_go_ahead"
    for key, checks in _CHECKED_PATHS.items():
        for check in checks:
            assert _calls(functions[key], check), f"{key} does not call {check}"
    deciders = {"approved_step_refusal_now", "run_step_wait_reason", "_not_covered"}
    assert _calls(functions["operations/run_step_rules.py::run_step_wait_reason"], "_not_covered")
    assert deciders >= {name for names in _GO_AHEAD_PLACES.values() for name in names}


def test_each_go_ahead_of_the_step_gate_follows_its_own_check() -> None:
    """The step gate lets a step go ahead in two places, each right after its own check.

    The approved step goes ahead after ``approved_step_refusal_now``; a step
    on the card goes ahead after ``run_step_wait_reason``.
    """
    function = _functions()["operations/composite.py::_gate_subop"]
    checks = ("approved_step_refusal_now", "run_step_wait_reason")
    asked = sorted((call.lineno, name) for name in checks for call in _calls(function, name))
    returns = [
        node.lineno
        for node in ast.walk(function)
        if isinstance(node, ast.Return)
        and node.value is not None
        and ast.unparse(node.value) == "_GoAhead.PERSON"
    ]
    assert len(returns) == 2, "the step gate lets a step go ahead in another place"
    after = {max((line, name) for line, name in asked if line < ret)[1] for ret in returns}
    assert after == set(checks), "a go-ahead of the step gate does not follow its own check"


def test_the_one_exception_is_an_approved_call_with_no_approval_bound() -> None:
    """``may_go_ahead`` lets only an approved call with no bound approval go ahead unchecked."""
    function = _functions()["operations/approved_run_rights.py::may_go_ahead"]
    early = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.IfExp) and "call.approved_call" in ast.unparse(node.test)
    ]
    assert [ast.unparse(node) for node in early] == [
        "None if call.approved_call else Stop(NO_APPROVAL_OF_THE_RUN, _NO_APPROVAL_TEXT)"
    ]


def test_every_approved_dispatch_binds_the_approval_first() -> None:
    functions = _functions()
    callers = {key for key, node in functions.items() if _passes_an_approval(node)}
    callers -= _FORWARDS_ITS_OWN_FLAG
    assert callers == set(_APPROVED_DISPATCHERS), "a new caller dispatches an approved call"
    assert [
        key for key, node in functions.items() if _calls(node, "call_operation_with_approval")
    ] == ["agent/approval_wait.py::_redispatch_approved"]
    for caller, binder in _APPROVED_DISPATCHERS.items():
        entry = "dispatch" if binder == caller else "call_operation_with_approval"
        sent = _calls(functions[binder], entry)
        assert sent, f"{binder} does not call {entry}"
        bound = _calls_inside_binding(functions[binder], entry)
        assert len(bound) == len(sent), f"{binder} calls {entry} outside the bound approval"
        if binder == caller:
            # Every call of the caller that passes an approval, not only its ``dispatch``.
            unbound = [ast.unparse(call) for call in _unbound_approval_calls(functions[caller])]
            assert unbound == [], f"{caller} passes an approval outside the binding: {unbound}"


#: The functions inside the dispatcher that hand on the flag they were called with.
_FORWARDS_ITS_OWN_FLAG = {"operations/dispatcher.py::dispatch"}


def _passes(call: ast.Call) -> bool:
    """True when *call* passes ``_approved`` (not ``False``), or is ``dispatch(**...)``."""
    for keyword in call.keywords:
        if keyword.arg is None and _name(call.func) == "dispatch":
            return True
        if keyword.arg == "_approved" and not (
            isinstance(keyword.value, ast.Constant) and keyword.value.value is False
        ):
            return True
    return False


def _approval_calls(function: ast.AST) -> list[ast.Call]:
    """Every call in *function* that passes an approval (:func:`_passes`)."""
    return [node for node in ast.walk(function) if isinstance(node, ast.Call) and _passes(node)]


def _passes_an_approval(function: ast.AST) -> bool:
    """True when *function* passes ``_approved`` to any call, or calls ``dispatch(**...)``."""
    return bool(_approval_calls(function))


def _inside_binding(function: ast.AST) -> list[ast.Call]:
    """Every call inside a ``with`` that binds the approval (``bind_approved_run``)."""
    found: list[ast.Call] = []
    for node in ast.walk(function):
        if isinstance(node, (ast.With, ast.AsyncWith)) and any(
            isinstance(item.context_expr, ast.Call)
            and _name(item.context_expr.func) == "bind_approved_run"
            for item in node.items
        ):
            for statement in node.body:
                found.extend(n for n in ast.walk(statement) if isinstance(n, ast.Call))
    return found


def _calls_inside_binding(function: ast.AST, name: str) -> list[ast.Call]:
    """The calls of *name* inside a ``with`` that binds the approval (``bind_approved_run``)."""
    return [call for call in _inside_binding(function) if _name(call.func) == name]


def _unbound_approval_calls(function: ast.AST) -> list[ast.Call]:
    """The calls in *function* that pass an approval outside a ``with`` that binds it."""
    bound = {id(call) for call in _inside_binding(function)}
    return [call for call in _approval_calls(function) if id(call) not in bound]


#: A listed function with a second call that passes the approval after the binding ends.
_SECOND_CALL_OUTSIDE = """
async def _dispatch_resume_with_bound_context(request, kwargs):
    with bind_approved_requester(request), bind_approved_run(request):
        first = await dispatch(op_id="a.b", _approved=True)
    await run_again(op_id="a.b", _approved=True)
    await dispatch(**kwargs)
    await read_only(op_id="a.b", _approved=False)
    return first
"""


def test_a_second_call_that_passes_an_approval_outside_the_binding_is_found() -> None:
    """The check sees every call of a listed function, not only the first ``dispatch``."""
    function = ast.parse(_SECOND_CALL_OUTSIDE).body[0]

    unbound = [ast.unparse(call) for call in _unbound_approval_calls(function)]

    # The call inside the binding is not named; the two outside are.
    assert unbound == ["run_again(op_id='a.b', _approved=True)", "dispatch(**kwargs)"]
    # The old check counted only the ``dispatch`` calls with keywords, so it saw none of them.
    assert len(_calls_inside_binding(function, "dispatch")) == 1
