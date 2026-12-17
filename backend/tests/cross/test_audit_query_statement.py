# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The writer of every audit row says whether it is an audit query (#8031).

The ``caller`` block of a personal agent follows only that statement
(:mod:`meho_backplane.auth.caller_record`). This check reads every source
file and fails when:

* an ``AuditLog(...)`` call has no ``audit_query=`` keyword;
* a call that binds ``audit_op_id`` (a REST route naming its row) has no
  ``row_is_audit_query=True`` or ``=False`` next to it. An MCP tool row
  takes the statement from the tool's registration
  (``ToolDefinition.audit_query``), and the REST row is never written for
  ``/mcp``, so the bindings under ``mcp/`` are not read;
* a shared writer takes the statement with a default;
* ``caller_record.py`` reads an op id, an op class or the aggregate-only
  list to guess it.
"""

from __future__ import annotations

import ast
import importlib
import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import meho_backplane
from meho_backplane.auth import caller_record
from meho_backplane.auth.caller_record import AUDIT_QUERY_BIND_KEY, apply_caller_block
from meho_backplane.mcp.audit import write_mcp_audit_row
from meho_backplane.mcp.handlers import _write_tool_call_row
from meho_backplane.mcp.registry import get_tool, registered_tool_names
from meho_backplane.operations import _audit

_SRC_ROOT = Path(meho_backplane.__file__).resolve().parent


def _called_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _scan_source(source: str, where: str) -> tuple[list[str], list[str]]:
    """Return ``(said, problems)`` for one module, as ``where:line`` strings."""
    said: list[str] = []
    problems: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        keywords = {k.arg: k.value for k in node.keywords if k.arg is not None}
        if _called_name(node) == "AuditLog":
            if "audit_query" in keywords:
                said.append(f"{where}:{node.lineno}")
            else:
                problems.append(f"{where}:{node.lineno}: AuditLog(...) without audit_query=")
        elif "audit_op_id" in keywords and not where.startswith("mcp/"):
            value = keywords.get(AUDIT_QUERY_BIND_KEY)
            if isinstance(value, ast.Constant) and isinstance(value.value, bool):
                said.append(f"{where}:{node.lineno}")
            else:
                problems.append(
                    f"{where}:{node.lineno}: audit_op_id bound without "
                    f"{AUDIT_QUERY_BIND_KEY}=True or =False"
                )
    return said, problems


def _scan_all() -> tuple[list[str], list[str]]:
    said: list[str] = []
    problems: list[str] = []
    for path in sorted(_SRC_ROOT.rglob("*.py")):
        found, bad = _scan_source(
            path.read_text(encoding="utf-8"), path.relative_to(_SRC_ROOT).as_posix()
        )
        said += found
        problems += bad
    return said, problems


def test_every_writer_and_route_binding_says_whether_its_row_is_an_audit_query() -> None:
    said, problems = _scan_all()

    assert problems == [], "rows whose writer does not say it:\n" + "\n".join(problems)
    # A scan that finds nothing (wrong root, renamed model) must not pass:
    # there are over 30 direct writers and over 150 route bindings today.
    assert len(said) >= 170, len(said)


def test_the_scan_flags_each_shape_that_does_not_say_it() -> None:
    source = (
        "a = AuditLog(id=1, event_class=x)\n"
        "b = models.AuditLog(**kwargs)\n"
        "bind_contextvars(audit_op_id='x.read', audit_op_class='read')\n"
        "bind_contextvars(audit_op_id='x.read', row_is_audit_query=flag)\n"
        "bind_contextvars(audit_op_id='x.read', row_is_audit_query='yes')\n"
        "c = AuditLog(id=2, event_class=x, audit_query=False)\n"
        "bind_contextvars(audit_op_id='x.read', row_is_audit_query=True)\n"
        "bind_contextvars(audit_slug='x')\n"
    )

    said, problems = _scan_source(source, "example.py")

    assert said == ["example.py:6", "example.py:7"]
    assert [p.split(":")[1] for p in problems] == ["1", "2", "3", "4", "5"]
    # An MCP tool's binding is not read: only its AuditLog calls count.
    said, problems = _scan_source(source, "mcp/tools/example.py")
    assert [p.split(":")[1] for p in problems] == ["1", "2"]


def test_only_the_audit_tools_say_their_mcp_row_is_an_audit_query() -> None:
    importlib.import_module("meho_backplane.main")  # registers every MCP tool
    marked = set()
    for name in registered_tool_names():
        entry = get_tool(name)
        assert entry is not None
        if entry[0].audit_query:
            marked.add(name)

    assert marked == {"query_audit", "meho_audit_replay"}


def test_the_bind_key_never_lands_in_the_payload() -> None:
    # The REST and MCP writers copy every ``audit_*`` key into the payload.
    assert not AUDIT_QUERY_BIND_KEY.startswith("audit_")


@pytest.mark.parametrize(
    "writer",
    [
        apply_caller_block,
        write_mcp_audit_row,
        _write_tool_call_row,
        _audit._store_row,
        _audit._write_short_row,
    ],
    ids=lambda f: f.__qualname__,
)
def test_shared_writers_take_the_statement_with_no_default(writer: Callable[..., Any]) -> None:
    param = inspect.signature(writer).parameters["audit_query"]
    assert param.default is inspect.Parameter.empty
    assert param.kind is inspect.Parameter.KEYWORD_ONLY


def test_the_caller_record_guesses_nothing_from_op_id_class_or_path() -> None:
    tree = ast.parse(inspect.getsource(caller_record))
    texts = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}

    assert not {"op_id", "op_class", "path"} & texts
    assert "AGGREGATE_ONLY_OP_CLASSES" not in names
