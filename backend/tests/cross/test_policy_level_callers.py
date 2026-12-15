# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Calls of the level code (``policy/level.py``) and of the policy gate in the package."""

from __future__ import annotations

import ast
from pathlib import Path

from meho_backplane.policy.level import level_in_force


def _calls_of_level_in_force(tree: ast.AST) -> list[ast.Call]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Name) and node.func.id == "level_in_force")
            or (isinstance(node.func, ast.Attribute) and node.func.attr == "level_in_force")
        )
    ]


def _is_server_fact(node: ast.expr) -> bool:
    """True for ``has_blast_radius_preview(...)``: a fact from the registered preview."""
    func = node.func if isinstance(node, ast.Call) else None
    name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
    return name == "has_blast_radius_preview"


def test_every_caller_takes_has_preview_from_the_server() -> None:
    """The call path passes *has_preview* (release 0.50), and only as a fact of the server.

    It comes from the registered preview (``has_blast_radius_preview``),
    never from a field or a parameter of the call.
    """
    source = Path(level_in_force.__code__.co_filename).resolve().parents[1]
    passing, wrong = [], []
    for path in sorted(source.rglob("*.py")):
        for call in _calls_of_level_in_force(ast.parse(path.read_text(encoding="utf-8"))):
            for keyword in call.keywords:
                if keyword.arg == "has_preview":
                    where = f"{path.relative_to(source)}:{call.lineno}"
                    passing.append(where)
                    if not _is_server_fact(keyword.value):
                        wrong.append(where)
    assert passing, "no caller passes has_preview"
    assert wrong == [], f"has_preview must come from has_blast_radius_preview: {wrong}"


_TESTS = Path(__file__).resolve().parents[1]

#: Every module that asks ``policy_gate``, with the cell that checks its answer:
#: a test file under ``tests/`` and a test in it. A new caller fails
#: :func:`test_every_caller_of_the_policy_gate_has_a_cell` until it is added
#: here with a cell that exists.
_CELL_OF: dict[str, tuple[str, str]] = {
    "connectors/azure/_subscription_set.py": (
        "test_policy_switch_cells_callers.py",
        "test_the_azure_subscription_set_cell",
    ),
    # The check before the wait asks the gate with the target the params
    # name: a target-scoped agent grant that refuses it refuses the call.
    "connectors/targets/high_risk_ops.py": (
        "test_targets_high_risk_ops.py",
        "test_an_agent_grant_that_refuses_one_target_refuses_the_call_before_it_waits",
    ),
    "operations/_composite_preview.py": (
        "test_composite_preview_safe_view.py",
        "test_preview_hides_free_form_map_values_and_keeps_keys",
    ),
    "operations/_preview_steps.py": (
        "test_policy_switch_cells_callers.py",
        "test_the_step_pre_check_cell",
    ),
    "operations/_request_preview.py": (
        "test_policy_switch_cells_routes.py",
        "test_each_cell_over_rest_mcp_and_explain",
    ),
    "operations/approved_run_rights.py": (
        "test_approved_run_rights.py",
        "test_rerun_after_a_deny_grant_is_refused",
    ),
    "operations/composite.py": (
        "test_policy_switch_cells_callers.py",
        "test_the_step_gate_cell",
    ),
    "operations/dispatcher.py": (
        "test_policy_switch_cells_routes.py",
        "test_each_cell_over_rest_mcp_and_explain",
    ),
    "operations/gateway_commands.py": (
        "test_policy_switch_cells_callers.py",
        "test_the_gateway_command_cell",
    ),
    "operations/secondary_target_policy.py": (
        "test_policy_switch_cells_callers.py",
        "test_the_second_target_cell",
    ),
}


def _test_names(file_name: str) -> set[str]:
    tree = ast.parse((_TESTS / file_name).read_text(encoding="utf-8"))
    return {
        node.name for node in tree.body if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    }


def test_every_caller_of_the_policy_gate_has_a_cell() -> None:
    """Fails when a module asks ``policy_gate`` and no cell checks its answer."""
    root = Path(level_in_force.__code__.co_filename).resolve().parents[1]
    callers = {
        str(path.relative_to(root))
        for path in root.rglob("*.py")
        if "policy_gate(" in path.read_text() and path.name != "_validate.py"
    }
    assert callers == set(_CELL_OF), "a caller of policy_gate has no cell, or a cell has no caller"
    missing = [
        f"{caller}: {file_name}::{test}"
        for caller, (file_name, test) in sorted(_CELL_OF.items())
        if test not in _test_names(file_name)
    ]
    assert missing == [], f"the cell of a caller does not exist: {missing}"
