# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every read of the target table for a caller goes through the resolver.

The resolver (``targets/resolver.py``) keeps only the rows inside the bound
view of the caller first, and builds any answer or error text from them
(``targets/caller_view.py``). So a function that reads the target table
itself could show a target outside that view.

This test reads every module of ``backend/src``. It finds each function
that names the target table's model (a query, a ``get`` or ``get_one``, a
column list, a join), outside type hints and ``isinstance`` checks, and
each call of the statement helper ``target_by_id_stmt``. Each one is in
the resolver, in a folder on the list below with the reason why its
caller reads the whole tenant, or a function on the reviewed list with
its reason. A new one on no list fails.
"""

from __future__ import annotations

import ast
from pathlib import Path

import meho_backplane

_SOURCE = Path(meho_backplane.__file__).resolve().parent
_RESOLVER = "targets/resolver.py"
_MODELS = "meho_backplane.db.models"
_STATEMENT_HELPER = "target_by_id_stmt"

#: Folders and files whose readers see the whole tenant, with the reason.
_WHOLE_TENANT_PLACES: dict[str, str] = {
    "api/": (
        "REST routes: a signed-in REST call reads the targets of the whole tenant. "
        "REST has no MCP profile and no hosted agent's connector list."
    ),
    "ui/": (
        "Console pages: a signed-in person in a chosen tenant reads the targets of "
        "the whole tenant."
    ),
    "db/": "The table models themselves.",
    "first_start.py": "MEHO's own first start, with no caller.",
    "instance_settings/": "MEHO's own install settings; no caller reads a target row here.",
    "flight_recorder/": "MEHO's own recorder settings; no caller reads a target row here.",
    "audit_query/": (
        "The audit query joins the target of each audit row for a reader with the "
        "right to read the audit log of the tenant."
    ),
    "topology/": (
        "The topology graph and MEHO's own refresh jobs. The view of a topology "
        "query is set apart from this check."
    ),
}

#: ``<file>::<function>`` -> why this read needs no view of the caller.
_REVIEWED: dict[str, str] = {
    "agents/live_grants.py::_target_names": (
        "Names the targets that the live grants of an agent already name, for the "
        "person who reads that agent's grants."
    ),
    "connectors/azure/_subscription_set.py::_live_targets": (
        "The rows go through rows_in_view first."
    ),
    "connectors/azure/inventory_reads.py::_registered_subscription_ids": (
        "The rows go through rows_in_view first."
    ),
    "connectors/net/http_probe_trust.py::resolve_probe_trust": (
        "The rows go through rows_in_view first."
    ),
    "connectors/pfsense/ops_openvpn_user.py::_target_secret_paths": (
        "Reads only the stored secret paths of the tenant, to refuse a path that "
        "belongs to a target. The answer names only the path the caller sent."
    ),
    "connectors/spaces/drift.py::find_drift": ("The rows go through rows_in_view first."),
    "connectors/spaces/import_plan.py::_context": (
        "The spaces connector: an admin's view of the targets of a space. Not changed here."
    ),
    "connectors/spaces/overview.py::_targets_and_sensors": (
        "The spaces connector: an admin's view of the targets of a space. Not changed here."
    ),
    "connectors/targets/ops.py::_name_taken": (
        "targets.register: only whether the name is taken. A name is unique in the "
        "tenant, so a register with a taken name fails whoever can see that target. "
        "The answer holds no field of the row."
    ),
    "connectors/targets/register_secret_ref.py::machine_secret_ref_refusal": (
        "targets.register: reads only the stored credential paths of the tenant, to "
        "refuse a path that belongs to another target. The answer names only the "
        "path the caller sent."
    ),
    "mcp/tools/topology.py::_list_targets_handler": (
        "list_targets builds its query here; _read_target_page cuts each page to the view."
    ),
    "mcp/tools/topology.py::_read_target_page": (
        "list_targets cuts each page to the MCP profile of the session and to a "
        "hosted agent's connector list itself."
    ),
    "operations/approval_context.py::_resolve_target": (
        "Names the target of an approval request for a reader of that request. "
        "The request was made with that target."
    ),
    "operations/approval_context.py::resolve_target_names": (
        "Names the target of each approval request for a reader of those "
        "requests. Each request was made with its target."
    ),
    "operations/approval_resume_checks.py::park_time_target_hash": (
        "Hashes the connection settings of the target the call already found. "
        "No field reaches an answer."
    ),
    "operations/meta_tools.py::_service_may_read_targets": (
        "Checks the read scope of a service login on targets it already found. "
        "The answer is yes or no."
    ),
    "operations/service_grants.py::classify_orphaned_grants": (
        "Finds the grants whose target is gone, for the reader of the grant list. "
        "The grants name those targets already."
    ),
    "targets/high_risk.py::_marked_peer_at_same_address": (
        "Whether a high-risk target has the same address as the target of the "
        "call. The answer only raises the level of the call."
    ),
}


def _model_names(tree: ast.Module) -> set[str]:
    """The names the module gives the target table's model."""
    return {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == _MODELS
        for alias in node.names
        if alias.name == "Target"
    }


def _hint_nodes(function: ast.FunctionDef | ast.AsyncFunctionDef) -> set[int]:
    """The ids of the nodes inside the type hints of *function*."""
    hints: list[ast.expr] = [
        arg.annotation
        for arg in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs)
        if arg.annotation is not None
    ]
    if function.returns is not None:
        hints.append(function.returns)
    hints += [node.annotation for node in ast.walk(function) if isinstance(node, ast.AnnAssign)]
    return {id(node) for hint in hints for node in ast.walk(hint)}


class _Reads(ast.NodeVisitor):
    """Collect each function that reads the target table, and each statement-helper call."""

    def __init__(self, models: set[str]) -> None:
        self.found: dict[str, int] = {}
        self._models = models
        self._functions: list[tuple[str, set[int]]] = []

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._functions.append((node.name, _hint_nodes(node)))
        self.generic_visit(node)
        self._functions.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Call(self, node: ast.Call) -> None:
        called = node.func
        name = called.id if isinstance(called, ast.Name) else getattr(called, "attr", None)
        if name == "isinstance":
            return
        if name == _STATEMENT_HELPER:
            self.found.setdefault(f"{self._function()}::{_STATEMENT_HELPER}", node.lineno)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in self._models and self._functions and id(node) not in self._functions[-1][1]:
            self.found.setdefault(self._function(), node.lineno)

    def _function(self) -> str:
        return self._functions[-1][0] if self._functions else "<module>"


def _reads_in(source: str, models: set[str] | None = None) -> dict[str, int]:
    """``<function>`` (or ``<function>::target_by_id_stmt``) -> first line, for one module."""
    tree = ast.parse(source)
    visitor = _Reads(_model_names(tree) if models is None else models)
    visitor.visit(tree)
    return visitor.found


def _reads() -> dict[str, int]:
    """``<file>::<function>`` -> first line, for every module under ``backend/src``."""
    found: dict[str, int] = {}
    for path in sorted(_SOURCE.rglob("*.py")):
        where = path.relative_to(_SOURCE).as_posix()
        for function, line in _reads_in(path.read_text(encoding="utf-8")).items():
            found[f"{where}::{function}"] = line
    return found


def _place_reason(key: str) -> str | None:
    where = key.split("::", 1)[0]
    if where == _RESOLVER:
        return "the resolver"
    return next(
        (reason for place, reason in _WHOLE_TENANT_PLACES.items() if where.startswith(place)),
        None,
    )


def test_every_read_of_the_target_table_is_the_resolver_or_reviewed() -> None:
    reads = _reads()
    helper_calls = sorted(
        f"{key} (line {line})"
        for key, line in reads.items()
        if key.endswith(f"::{_STATEMENT_HELPER}") and not key.startswith(_RESOLVER)
    )
    assert helper_calls == [], (
        f"only the resolver runs {_STATEMENT_HELPER}; use resolve_target_by_id: {helper_calls}"
    )
    not_reviewed = sorted(
        f"{key} (line {line})"
        for key, line in reads.items()
        if _place_reason(key) is None and key not in _REVIEWED
    )
    assert not_reviewed == [], (
        "a read of the target table outside the resolver that is on no list; read "
        f"the target through the resolver, or add it with its reason: {not_reviewed}"
    )


def test_the_reviewed_list_names_only_reads_that_exist() -> None:
    reads = _reads()
    stale = sorted(key for key in _REVIEWED if key not in reads)
    assert stale == [], f"the reviewed list names a read that is gone: {stale}"
    in_a_place = sorted(key for key in _REVIEWED if _place_reason(key) is not None)
    assert in_a_place == [], f"the reviewed list names a read a folder covers: {in_a_place}"


def test_the_check_finds_every_form_of_a_read() -> None:
    """The check on a made-up module: each form of a read is found, a type hint is not."""
    found = _reads_in(
        "from meho_backplane.db.models import Target as TargetORM\n"
        "async def by_get_one(session, target_id) -> TargetORM:\n"
        "    return await session.get_one(TargetORM, target_id)\n"
        "async def by_columns(session):\n"
        "    columns = [getattr(TargetORM, 'name')]\n"
        "    return await session.execute(select(*columns))\n"
        "async def by_helper(session, tenant_id, target_id):\n"
        "    return await session.execute(target_by_id_stmt(tenant_id, target_id))\n"
        "def only_a_hint(row: TargetORM) -> bool:\n"
        "    return isinstance(row, TargetORM)\n"
    )

    assert set(found) == {"by_get_one", "by_columns", "by_helper::target_by_id_stmt"}
