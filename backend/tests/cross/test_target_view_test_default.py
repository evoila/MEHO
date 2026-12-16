# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The list of test files that read targets as the whole tenant cannot grow by habit.

The list is ``tests/_target_view_test_default.py``. This test reads every
test file:

* a file on the list goes through no entrance: no ``call_operation``,
  ``preview_operation`` or ``dispatch`` call, no HTTP route and no MCP
  route or MCP tool call. A test through an entrance must fail when that entrance binds no
  view, so it never gets the default;
* a test file that calls the target resolver itself is on the list, or
  binds a view itself (``bound_target_view``, ``caller_view`` or
  ``asker_view``).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from tests._target_view_test_default import NO_ENTRANCE_FILES

_BACKEND = Path(__file__).resolve().parents[2]
_RESOLVER_CALLS = frozenset(
    {"resolve_target", "resolve_target_by_id", "resolve_route_target", "rows_in_view"}
)
_VIEW_BINDINGS = frozenset({"bound_target_view", "caller_view", "asker_view"})
#: A call or a route that goes through an entrance that binds a view.
_ENTRANCE = re.compile(
    r"\b(call_operation|preview_operation|call_operation_with_approval|dispatch"
    r"|handle_tools_call)\("
    r'|f?"/(api|ui|mcp)\b|"tools/call"|\b(TestClient|AsyncClient|ASGITransport)\('
)


def _called(source: str) -> set[str]:
    """The names of the functions *source* calls."""
    called: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name is not None:
                called.add(name)
    return called


def _test_files() -> list[Path]:
    return sorted((_BACKEND / "tests").rglob("test_*.py"))


def test_every_listed_file_exists() -> None:
    missing = sorted(name for name in NO_ENTRANCE_FILES if not (_BACKEND / name).is_file())
    assert missing == [], f"the list names a test file that is gone: {missing}"


def test_no_listed_file_goes_through_an_entrance() -> None:
    through = sorted(
        name
        for name in NO_ENTRANCE_FILES
        if _ENTRANCE.search((_BACKEND / name).read_text(encoding="utf-8"))
    )
    assert through == [], (
        "a listed test file goes through an entrance; take it off the list and bind "
        f"a view in the test that reads targets with no entrance: {through}"
    )


def test_every_file_that_calls_the_resolver_is_listed_or_binds_a_view() -> None:
    unlisted = []
    for path in _test_files():
        name = path.relative_to(_BACKEND).as_posix()
        called = _called(path.read_text(encoding="utf-8"))
        reads = called & _RESOLVER_CALLS and not called & _VIEW_BINDINGS
        if reads and name not in NO_ENTRANCE_FILES:
            unlisted.append(name)
    assert unlisted == [], (
        "a test file calls the target resolver with no view: bind one in the test "
        f"(bound_target_view), or list the file when it has no entrance: {unlisted}"
    )


def test_the_entrance_check_finds_each_kind_of_entrance() -> None:
    for text in (
        "await call_operation(operator, args)",
        "await preview_operation(operator, args)",
        "await dispatch(operator=operator)",
        'client.post("/api/v1/targets")',
        'client.get(f"/ui/targets/{name}")',
        'send("tools/call", payload)',
        'await handle_tools_call(operator, {"name": "list_targets"})',
        "TestClient(app)",
    ):
        assert _ENTRANCE.search(text), text
    assert not _ENTRANCE.search("await resolve_target(session, tenant_id, name)")
