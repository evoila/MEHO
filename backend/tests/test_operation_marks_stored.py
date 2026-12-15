# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every mark in code of what a call does reaches the stored row.

A built-in operation says in code whether a call is hard to undo
(``hard_to_undo``), whether it changes rights (``changes_rights``), whether
it reads or changes (``effect``), whether it deletes (``deletes``), and four
yes/no facts (``cannot_be_undone``, ``runs_caller_code``,
``turns_off_safeguard``, ``interrupts_service``). Each connector passes the
values on in its own ``register_typed_operation`` call, and a start writes
them into ``endpoint_descriptor``. A register call that leaves a value out
writes no mark for it. This test fails then.

The test reads the marks from the definitions in code, not from a copied
list, so a new connector is covered with no change here. The test reads
every module of every built-in connector package (the packages in
``meho_backplane.connectors``). A definition belongs to the package of the
registrar that registers it, or else to its built-in connector package.
The test finds definitions in three forms:

* an op record: a dataclass or named tuple with ``op_id`` and a handler
  field, or a dict with ``op_id`` and ``handler`` (a spec dict), held in a
  module variable, also inside nested tuples, lists and dicts. A record
  without a mark field has no mark;
* a call with an ``op_id=`` keyword, or with the op id in the place of the
  ``op_id`` parameter of the function it names: a register call with a
  plain op id (its marks are the plain values it writes, or none), or any
  other call that writes a mark as a plain value (a call that makes a
  record). A plain value can also come from a local variable of the
  function that is set once to a plain value, or from a dict that the call
  unpacks with ``**`` (a local dict, a dict of the module, or a dict
  written in the call). A value in a local dict can be such a local
  variable;
* a ``for`` loop that unpacks spec tuples of a module variable into names
  such as ``op_id`` and ``hard_to_undo``.

The test fails when:

* a stored row has no definition that the test read, also a row with no mark;
* two definitions of one operation give it different marks, for example a
  call that makes a record and the record it makes;
* a stored row holds other marks than its definition;
* a definition has no stored row, also when its package queues no
  registrar;
* a register call passes a mark from a place the test does not read. The
  test reads a plain value, a name set once to a plain value (a local name
  or a name of the module), a dict that is set once and unpacked with
  ``**``, and a field of an op record (``op.hard_to_undo``,
  ``spec["hard_to_undo"]``, ``spec.get("hard_to_undo")``, a ``**`` record
  of a loop, a name that a spec loop sets). A local dict literal is not a
  record. A call that leaves a mark out writes no mark. So a local dict that
  the function changes (for example with ``.pop``) or a local dict read by
  key fails here, with the file and the line of the call;
* a register function keeps a mark in a local variable or a local dict,
  and one of its register calls does not pass that value on. A local
  variable keeps a mark when its name holds ``undo`` (``hard_to_undo``) or
  ``rights`` (``changes_rights``), its value fits the mark (a text for
  ``hard_to_undo``, a bool for ``changes_rights``), and, when its name is
  not the name of the mark, no register call passes it under another
  keyword. A call that passes the local only under another keyword drops
  the mark, unless another call passes it on as the mark. A local dict
  keeps its marks also when the function changes it. A local set to a name
  of an enclosing function does not read the module name. The op ids in
  the message are the ones each call registered during the start;
* a spec dict has a key that its register call does not read;
* a ``safe`` row has a ``hard_to_undo`` or ``changes_rights`` mark. A
  ``safe`` row may declare ``effect``, ``deletes`` and the four yes/no
  facts, with any value; this rule does not read them.

A definition that names its connector (``product``, ``version`` and
``impl_id``) holds only for the row of that connector, so two versions of
one connector can give one op id different marks. A record that does not
name its connector holds for the connector of the register call that uses
it: during the start the test looks for the record in the variables of
the code that runs the register call. When that code holds more than one
record with the op id, the record is the one the running call names. A
call that makes a record in a module variable holds for the connectors of
the record it made.
"""

from __future__ import annotations

import ast
import asyncio
import contextvars
import functools
import importlib
import importlib.util
import inspect
import linecache
import os
import pkgutil
import sys
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable, Iterator
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from types import FrameType, ModuleType
from typing import Any

import pytest
from sqlalchemy import update

import meho_backplane.connectors
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations import typed_register
from meho_backplane.operations.typed_register import (
    _TYPED_OP_REGISTRARS,
    clear_typed_op_snapshot,
)
from meho_backplane.settings import get_settings
from tests.approval_table import register_all_descriptors

#: ``(hard_to_undo, changes_rights, effect, deletes, cannot_be_undone,
#: runs_caller_code, turns_off_safeguard, interrupts_service)``. No mark is
#: ``(None, False, None, None, None, None, None, None)``.
Mark = tuple[
    str | None, bool, str | None, bool | None, bool | None, bool | None, bool | None, bool | None
]
#: ``(product, version, impl_id)``.
Connector = tuple[str, str, str]
#: ``(file, line, column)`` of a register call in the source.
Site = tuple[str, int, int]

_NO_MARK: Mark = (None, False, None, None, None, None, None, None)
#: A value that the test cannot read.
_UNREAD: Any = type("_Unread", (), {"__repr__": lambda self: "<a value the test cannot read>"})()
#: The dict methods that read a dict and do not change it.
_READING_METHODS = frozenset({"get", "items", "keys", "values", "copy"})
#: The yes/no facts whose ``False`` is a declared "no": the row stores it, not NULL.
_YES_NO_FIELDS = (
    "deletes",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
)
_MARK_FIELDS = ("hard_to_undo", "changes_rights", "effect", *_YES_NO_FIELDS)
#: The four yes/no facts, not declared, as the end of a mark in a message.
_N4 = ", None, None, None, None"
_CONNECTOR_FIELDS = ("product", "version", "impl_id")
_HANDLER_FIELDS = ("handler", "handler_attr", "handler_name")
_REGISTER_CALLS = frozenset({"register_typed_operation", "register_composite_operation"})
_NESTING_LIMIT = 6

#: The package of the registrar that runs now.
_RUNNING_OWNER: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "marks_test_running_owner", default=None
)


@dataclass(frozen=True)
class _Key:
    """Where a definition holds: the registrar package, the connector (or any) and the op id."""

    owner: str
    connector: Connector | None
    op_id: str


@dataclass
class _Definitions:
    """The marks that code gives each key, with where each one was read."""

    marks: dict[_Key, dict[Mark, set[str]]] = field(
        default_factory=lambda: defaultdict(lambda: defaultdict(set))
    )
    #: ``owner -> the spec dicts of that owner, with where each was read``.
    spec_dicts: dict[str, list[tuple[dict[str, Any], str]]] = field(
        default_factory=lambda: defaultdict(list)
    )
    #: ``owner -> the dict keys that the register calls of that owner read``.
    keys_read: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: Local marks that no register call passes on.
    problems: list[str] = field(default_factory=list)

    def add(self, key: _Key, mark: Mark, where: str) -> None:
        self.marks[key][mark].add(where)


def _owner_of_registrar(registrar: Callable[..., Any]) -> str:
    module = sys.modules[registrar.__module__]
    if hasattr(module, "__path__"):
        return module.__name__
    return module.__name__.rpartition(".")[0]


def _owners() -> list[str]:
    return sorted({_owner_of_registrar(registrar) for registrar in _TYPED_OP_REGISTRARS})


def _built_in_packages() -> list[str]:
    """Every built-in connector package, also one that queues no registrar."""
    root = meho_backplane.connectors
    return sorted(
        f"{root.__name__}.{info.name}" for info in pkgutil.iter_modules(root.__path__) if info.ispkg
    )


def _owner_of_module(name: str, owners: list[str]) -> str | None:
    """The longest package in *owners* that holds module *name*."""
    holding = [owner for owner in owners if name == owner or name.startswith(f"{owner}.")]
    return max(holding, key=len) if holding else None


def _owner_modules(owners: list[str]) -> list[tuple[str, ModuleType]]:
    """Every module of every registrar package, with the package it belongs to."""
    modules: dict[str, ModuleType] = {}
    for name in owners:
        package = importlib.import_module(name)
        modules[name] = package
        for info in pkgutil.walk_packages(package.__path__, f"{name}."):
            modules[info.name] = importlib.import_module(info.name)
    found: list[tuple[str, ModuleType]] = []
    for name, module in sorted(modules.items()):
        owner = _owner_of_module(name, owners)
        assert owner is not None
        found.append((owner, module))
    return found


def _site(filename: str, node: ast.Call) -> Site:
    return (os.path.realpath(filename), node.lineno, node.col_offset)


@functools.cache
def _parsed_file(filename: str) -> ast.Module | None:
    source = "".join(linecache.getlines(filename))
    try:
        return ast.parse(source) if source else None
    except SyntaxError:
        return None


def _executing_call(frame: FrameType) -> ast.Call | None:
    """The call that *frame* runs now: the largest call inside the running instruction.

    The running instruction is the call itself, or the ``await`` around it.
    """
    positions = inspect.getframeinfo(frame, context=0).positions
    tree = _parsed_file(frame.f_code.co_filename)
    if tree is None or positions is None or positions.lineno is None:
        return None
    start = (positions.lineno, positions.col_offset or 0)
    end = (positions.end_lineno or positions.lineno, positions.end_col_offset or 0)
    inside = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and node.end_lineno is not None
        and node.end_col_offset is not None
        and start <= (node.lineno, node.col_offset)
        and (node.end_lineno, node.end_col_offset) <= end
    ]
    # The largest call starts first and, of those, ends last.
    return min(
        inside,
        key=lambda node: (
            node.lineno,
            node.col_offset,
            -(node.end_lineno or 0),
            -(node.end_col_offset or 0),
        ),
        default=None,
    )


def _caller_frames() -> Iterator[FrameType]:
    """The frames of the code that runs a register call, nearest first.

    The frames of this test and of the register module are left out.
    """
    skip = {os.path.realpath(__file__), os.path.realpath(typed_register.__file__)}
    frame = inspect.currentframe()
    while frame is not None:
        if os.path.realpath(frame.f_code.co_filename) not in skip:
            yield frame
        frame = frame.f_back


@dataclass
class _Tracked:
    """What the start stored: each row's registrar package, and the connectors of each record."""

    owners: dict[tuple[Connector, str], set[str]] = field(default_factory=lambda: defaultdict(set))
    #: ``id(record) -> (record, the connectors of the register calls that used it)``.
    records: dict[int, tuple[Any, set[Connector]]] = field(default_factory=dict)
    #: The op ids that each register call in the source registered.
    sites: dict[Site, set[str]] = field(default_factory=lambda: defaultdict(set))

    def clear(self) -> None:
        self.owners.clear()
        self.records.clear()
        self.sites.clear()

    def note_call(self, connector: Connector, op_id: str) -> None:
        """Note the register call that runs now, and the record it uses, if the test sees one."""
        frames = list(_caller_frames())
        call = _executing_call(frames[0]) if frames else None
        if call is not None:
            self.sites[_site(frames[0].f_code.co_filename, call)].add(op_id)
        for frame in frames:
            if self._note_record(frame, connector, op_id):
                return

    def _note_record(self, frame: FrameType, connector: Connector, op_id: str) -> bool:
        """Note the record with *op_id* in the locals of *frame*.

        The nearest frame that holds such a record is the code that runs the
        register call, for example a loop over the records. When it holds
        more than one, the record is the one that the running call names.
        Returns whether the frame holds such a record.
        """
        candidates: dict[int, tuple[str, Any]] = {}
        for name, value in list(frame.f_locals.items()):
            found = _record(value)
            if found is not None and found[0]["op_id"] == op_id:
                candidates.setdefault(id(value), (name, value))
        if not candidates:
            return False
        if len(candidates) > 1:
            call = _executing_call(frame)
            named = (
                set()
                if call is None
                else {node.id for node in ast.walk(call) if isinstance(node, ast.Name)}
            )
            candidates = {key: item for key, item in candidates.items() if item[0] in named}
        if len(candidates) == 1:
            ((_, value),) = candidates.values()
            self.records.setdefault(id(value), (value, set()))[1].add(connector)
        return True

    def connectors_of(self, record: Any) -> set[Connector]:
        return self.records.get(id(record), (None, set()))[1]


@pytest.fixture(autouse=True)
def _a_real_start(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Tracked]:
    """Run every registrar for real, with every operation on, as a start does.

    The suite replays the rows of its first registration pass; that is off
    here, so each start runs the register calls. The
    test notes which registrar writes each row, so a row is matched to the
    definitions of its own registrar package.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("MEHO_TEST_AMORTIZE_TYPED_OP_REGISTRARS", raising=False)
    get_settings.cache_clear()
    clear_typed_op_snapshot()

    tracked = _Tracked()
    write = typed_register._register_in_session

    @functools.wraps(write)
    async def noted_write(*args: Any, **kwargs: Any) -> None:
        owner = _RUNNING_OWNER.get()
        if owner is not None:
            connector = (kwargs["product"], kwargs["version"], kwargs["impl_id"])
            tracked.owners[(connector, kwargs["op_id"])].add(owner)
            tracked.note_call(connector, kwargs["op_id"])
        await write(*args, **kwargs)

    def noted(registrar: Callable[..., Awaitable[None]]) -> Callable[..., Awaitable[None]]:
        owner = _owner_of_registrar(registrar)

        @functools.wraps(registrar)
        async def run(**kwargs: Any) -> None:
            token = _RUNNING_OWNER.set(owner)
            try:
                await registrar(**kwargs)
            finally:
                _RUNNING_OWNER.reset(token)

        return run

    monkeypatch.setattr(typed_register, "_register_in_session", noted_write)
    monkeypatch.setattr(
        typed_register,
        "_TYPED_OP_REGISTRARS",
        [noted(registrar) for registrar in _TYPED_OP_REGISTRARS],
    )
    yield tracked
    clear_typed_op_snapshot()
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Reading the definitions
# ---------------------------------------------------------------------------


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _connector_of(values: dict[str, Any]) -> Connector | None:
    parts = [_text(values.get(name)) for name in _CONNECTOR_FIELDS]
    if all(parts):
        return (str(parts[0]), str(parts[1]), str(parts[2]))
    return None


def _record(value: Any) -> tuple[dict[str, Any], bool] | None:
    """The fields of an op record, and whether it is a spec dict; ``None`` for no record."""
    if isinstance(value, dict):
        if isinstance(value.get("op_id"), str) and "handler" in value:
            return value, True
        return None
    if isinstance(value, type):
        return None
    if is_dataclass(value):
        names = [item.name for item in fields(value)]
    elif isinstance(value, tuple) and hasattr(value, "_fields"):
        names = list(value._fields)
    else:
        return None
    if "op_id" not in names or not any(name in names for name in _HANDLER_FIELDS):
        return None
    values = {name: getattr(value, name) for name in names}
    if not isinstance(values["op_id"], str):
        return None
    return values, False


def _yes_no(value: Any) -> bool | None:
    return None if value is None else bool(value)


def _mark_of(values: dict[str, Any]) -> Mark:
    return (
        _text(values.get("hard_to_undo")),
        bool(values.get("changes_rights")),
        _text(values.get("effect")),
        _yes_no(values.get("deletes")),
        _yes_no(values.get("cannot_be_undone")),
        _yes_no(values.get("runs_caller_code")),
        _yes_no(values.get("turns_off_safeguard")),
        _yes_no(values.get("interrupts_service")),
    )


def _records(value: Any, depth: int = 0) -> Iterator[tuple[dict[str, Any], bool, Any]]:
    """Every op record in *value* (its fields, whether it is a spec dict, the record itself)."""
    found = _record(value)
    if found is not None:
        yield (*found, value)
        return
    if depth >= _NESTING_LIMIT:
        return
    if isinstance(value, dict):
        items: Any = value.values()
    elif isinstance(value, (tuple, list, set, frozenset)):
        items = value
    else:
        return
    for item in items:
        yield from _records(item, depth + 1)


def _assigned_names(tree: ast.Module) -> list[str]:
    """The names that the module itself sets at its top level (not the names it imports)."""
    names: list[str] = []
    for node in tree.body:
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
        names.extend(target.id for target in targets if isinstance(target, ast.Name))
    return names


@dataclass
class _Scope:
    """The plain values that code in a module or in one function can read by name."""

    module: ModuleType
    #: Local names that are set once, to a plain value.
    constants: dict[str, Any] = field(default_factory=dict)
    #: Names that are set to a dict literal with text keys.
    dicts: dict[str, dict[str, ast.expr]] = field(default_factory=dict)
    #: Local names that are set in another way; they hide a module name.
    shadowed: set[str] = field(default_factory=set)
    #: ``(local name, mark field, value)``: the marks that the function itself keeps.
    marks: list[tuple[str, str, Any]] = field(default_factory=list)
    #: The names that a ``for`` loop of the function sets, such as ``op`` or ``spec``.
    loop_names: set[str] = field(default_factory=set)
    #: The local names that are set to a dict literal.
    local_dicts: set[str] = field(default_factory=set)


def _mark_named(name: str, value: Any) -> str | None:
    """The mark that a local name keeps: a name with ``undo`` or ``rights`` in it.

    The value must fit the mark: a text or ``None`` for ``hard_to_undo``, a
    bool for ``changes_rights``. A local with the exact name of the mark also
    keeps it when its value is truthy, such as ``changes_rights = 1``. For
    ``deletes`` and the other yes/no facts, ``False`` is a mark too: the row
    stores it, not NULL.
    """
    if name in _MARK_FIELDS and (value or (name in _YES_NO_FIELDS and isinstance(value, bool))):
        return name
    lowered = name.lower()
    mark = next(
        (mark for mark in ("hard_to_undo", "changes_rights") if mark.rpartition("_")[2] in lowered),
        None,
    )
    if mark == "changes_rights" and isinstance(value, bool):
        return mark
    if mark == "hard_to_undo" and (value is None or isinstance(value, str)):
        return mark
    return None


def _changed_names(function: ast.AST) -> set[str]:
    """The names whose value the function changes after it sets it, such as ``d.pop(...)``."""
    changed: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Attribute) and node.attr not in _READING_METHODS:
            target: ast.expr = node.value
        elif isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load):
            target = node.value
        else:
            continue
        if isinstance(target, ast.Name):
            changed.add(target.id)
    return changed


def _text_dict(node: ast.expr) -> dict[str, ast.expr] | None:
    if not isinstance(node, ast.Dict):
        return None
    keys = [
        key.value
        for key in node.keys
        if isinstance(key, ast.Constant) and isinstance(key.value, str)
    ]
    if len(keys) != len(node.keys):
        return None
    return dict(zip(keys, node.values, strict=True))


def _module_scope(tree: ast.Module, module: ModuleType) -> _Scope:
    scope = _Scope(module)
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            literal = _text_dict(node.value)
            if len(targets) == 1 and isinstance(targets[0], ast.Name) and literal is not None:
                scope.dicts[targets[0].id] = literal
    return scope


def _function_scope(
    function: ast.FunctionDef | ast.AsyncFunctionDef, outer: _Scope, enclosing: set[str]
) -> _Scope:
    """The local names of *function* that are set once to a plain value or a dict literal.

    *enclosing* holds the names that the functions around *function* set.
    """
    simple: dict[int, ast.expr] = {}
    for node in ast.walk(function):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                simple[id(targets[0])] = node.value
    bound: dict[str, list[ast.expr | None]] = defaultdict(list)
    arguments = function.args
    for arg in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]:
        bound[arg.arg].append(None)
    for arg in (arguments.vararg, arguments.kwarg):
        if arg is not None:
            bound[arg.arg].append(None)
    for node in ast.walk(function):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound[node.id].append(simple.get(id(node)))
    scope = _Scope(outer.module, dicts=dict(outer.dicts))
    scope.loop_names = {
        name.id
        for node in ast.walk(function)
        if isinstance(node, (ast.For, ast.AsyncFor))
        for name in ast.walk(node.target)
        if isinstance(name, ast.Name)
    }
    changed = _changed_names(function)
    literals: dict[str, dict[str, ast.expr]] = {}
    for name, values in bound.items():
        scope.dicts.pop(name, None)
        value = values[0] if len(values) == 1 else None
        literal = _text_dict(value) if value is not None else None
        readable, plain = _local_value(value, {*bound, *enclosing}, outer.module)
        if readable:
            scope.constants[name] = plain
            mark = _mark_named(name, plain)
            if mark is not None:
                scope.marks.append((name, mark, plain))
        elif literal is not None:
            scope.local_dicts.add(name)
            literals[name] = literal
            if name in changed:
                scope.shadowed.add(name)
        else:
            scope.shadowed.add(name)
    # A dict value can be a local constant, so the dicts are read after them.
    # A dict that the function changes keeps its marks, but the test does not
    # read it when a call unpacks it.
    for name, literal in literals.items():
        if name not in changed:
            scope.dicts[name] = literal
        for key, item in literal.items():
            readable, value = _plain(item, scope)
            if key in _MARK_FIELDS:
                scope.marks.append((name, key, value if readable else _UNREAD))
    return scope


def _local_value(value: ast.expr | None, hidden: set[str], module: ModuleType) -> tuple[bool, Any]:
    """``(True, value)`` for a local set to a plain value or to a plain name of the module.

    A name in *hidden* is set in the function or a function around it, so it
    is no name of the module.
    """
    if isinstance(value, ast.Constant):
        return True, value.value
    if isinstance(value, ast.Name) and value.id not in hidden:
        found = getattr(module, value.id, _UNREAD)
        if found is None or isinstance(found, (str, bool)):
            return True, found
    return False, None


def _resolve(node: ast.expr, scope: _Scope) -> Any:
    """The value of a plain value, a local plain value or a module-level name, or ``None``."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in scope.constants:
            return scope.constants[node.id]
        if node.id not in scope.shadowed:
            return getattr(scope.module, node.id, None)
    return None


def _plain(node: ast.expr, scope: _Scope) -> tuple[bool, Any]:
    """``(True, value)`` for a plain value or a name set to one, else ``(False, None)``.

    The name is a local name set once, or a name of the module.
    """
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.Name) and node.id in scope.constants:
        return True, scope.constants[node.id]
    if isinstance(node, ast.Name) and node.id not in scope.shadowed:
        value = getattr(scope.module, node.id, _UNREAD)
        if value is None or isinstance(value, (str, bool)):
            return True, value
    return False, None


def _record_field(node: ast.expr, mark: str, scope: _Scope) -> bool:
    """Whether *node* reads *mark* from an op record: ``op.mark``, ``spec["mark"]``.

    ``spec.get("mark")`` and a name that a spec loop sets count too. A local
    dict literal is not a record.
    """
    if isinstance(node, ast.Name):
        return node.id == mark and node.id in scope.loop_names
    key: ast.expr
    if isinstance(node, ast.Attribute):
        record, key = node.value, ast.Constant(node.attr)
    elif isinstance(node, ast.Subscript):
        record, key = node.value, node.slice
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
        record, key = node.func.value, node.args[0]
        if node.func.attr != "get":
            return False
    else:
        return False
    return (
        isinstance(record, ast.Name)
        and record.id not in scope.local_dicts
        and isinstance(key, ast.Constant)
        and key.value == mark
    )


def _unread_marks(node: ast.Call, scope: _Scope) -> list[str]:
    """The marks of a register call that come from a place the test does not read.

    A mark comes from a keyword or a ``**`` dict the test reads (a plain
    value, a name set to one, a field of a record), from a ``**`` record of
    a loop, or the call leaves it out.
    """
    keywords: dict[str, ast.expr] = {}
    for keyword in node.keywords:
        if keyword.arg is not None:
            keywords[keyword.arg] = keyword.value
        elif not (isinstance(keyword.value, ast.Name) and keyword.value.id in scope.loop_names):
            unpacked = _unpacked(keyword.value, scope)
            if unpacked is None:
                return list(_MARK_FIELDS)
            keywords.update(unpacked)
    return [
        mark
        for mark in _MARK_FIELDS
        if mark in keywords
        and not _plain(keywords[mark], scope)[0]
        and not _record_field(keywords[mark], mark, scope)
    ]


def _unpacked(node: ast.expr, scope: _Scope) -> dict[str, ast.expr] | None:
    """The keywords that ``**node`` passes, or ``None`` when the test cannot read them."""
    literal = _text_dict(node)
    if literal is not None:
        return literal
    if not isinstance(node, ast.Name) or node.id in scope.constants:
        return None
    if node.id in scope.dicts:
        return scope.dicts[node.id]
    value = None if node.id in scope.shadowed else getattr(scope.module, node.id, None)
    if not isinstance(value, dict):
        return None
    return {key: ast.Constant(item) for key, item in value.items() if isinstance(key, str)}


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


def _positional_op_id(node: ast.Call, module: ModuleType) -> ast.expr | None:
    """The argument that a call passes as ``op_id`` by position, or ``None``.

    The test reads the signature of the function that the call names in its
    module, so a helper such as ``_make_op("x.delete", ..., hard_to_undo=...)``
    counts as a call with ``op_id=``.
    """
    if not node.args or not isinstance(node.func, ast.Name):
        return None
    function = getattr(module, node.func.id, None)
    if not callable(function):
        return None
    try:
        parameters = list(inspect.signature(function).parameters.values())
    except (TypeError, ValueError):
        return None
    positional = [
        parameter.name
        for parameter in parameters
        if parameter.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if "op_id" not in positional:
        return None
    index = positional.index("op_id")
    if index >= len(node.args) or isinstance(node.args[index], ast.Starred):
        return None
    if any(isinstance(arg, ast.Starred) for arg in node.args[:index]):
        return None
    return node.args[index]


def _call_keywords(node: ast.Call, scope: _Scope) -> dict[str, ast.expr] | None:
    """The keywords of a call, also those of the dicts it unpacks with ``**``.

    ``None`` for a register call that unpacks a dict the test cannot read:
    its marks may come in through that dict.
    """
    keywords: dict[str, ast.expr] = {}
    for keyword in node.keywords:
        if keyword.arg is not None:
            keywords[keyword.arg] = keyword.value
            continue
        unpacked = _unpacked(keyword.value, scope)
        if unpacked is None and _call_name(node) in _REGISTER_CALLS:
            return None
        keywords.update(unpacked or {})
    return keywords


def _call_definition(node: ast.Call, scope: _Scope) -> tuple[dict[str, Any], Mark] | None:
    """The definition in a call with ``op_id``, or ``None`` when the call defines nothing.

    The op id is the ``op_id=`` keyword, or the argument in the place of the
    ``op_id`` parameter of the function the call names.

    A register call with a plain op id defines the op: its marks are the
    plain values it writes, or none. A register call that takes a mark from
    a variable only passes a definition on. Any other call with ``op_id=``
    (a record, a log line, an error) defines a mark only when it writes the
    mark as a plain value. A keyword that comes in through ``**`` counts the
    same as a keyword written in the call.
    """
    keywords = _call_keywords(node, scope)
    if keywords is None:
        return None
    op_id_node = keywords.get("op_id") or _positional_op_id(node, scope.module)
    op_id = _resolve(op_id_node, scope) if op_id_node is not None else None
    if not isinstance(op_id, str):
        return None
    marks = {name: _plain(keywords[name], scope) for name in _MARK_FIELDS if name in keywords}
    if not all(readable for readable, _ in marks.values()):
        return None
    if not marks and _call_name(node) not in _REGISTER_CALLS:
        return None
    values = {name: value for name, (_, value) in marks.items()}
    values.update(
        {name: _resolve(keywords[name], scope) for name in _CONNECTOR_FIELDS if name in keywords}
    )
    values["op_id"] = op_id
    return values, _mark_of(values)


@dataclass
class _RegisterCall:
    """A register call in a function: its op ids and the marks it passes."""

    node: ast.Call
    #: The op ids it registered during the start, or its plain op id.
    op_ids: list[str]
    #: ``mark field -> (readable, value)``. A mark the call leaves out has its default.
    passed: dict[str, tuple[bool, Any]]


def _passed_marks(node: ast.Call, scope: _Scope) -> dict[str, tuple[bool, Any]]:
    """The value of each mark that a register call passes, also through ``**`` dicts."""
    keywords = _call_keywords(node, scope)
    if keywords is None:
        return dict.fromkeys(_MARK_FIELDS, (False, None))
    defaults = dict(zip(_MARK_FIELDS, _NO_MARK, strict=True))
    return {
        name: _plain(keywords[name], scope) if name in keywords else (True, defaults[name])
        for name in _MARK_FIELDS
    }


def _passes(call: _RegisterCall, name: str, mark: str, value: Any) -> bool:
    """Whether a call passes the local *name* on as *mark*, or passes its *value*."""
    return call.passed[mark] == (True, value) or any(
        isinstance(keyword.value, ast.Name)
        and keyword.value.id == name
        and keyword.arg in (None, mark)
        for keyword in call.node.keywords
    )


def _passes_as_other(call: _RegisterCall, name: str, mark: str) -> bool:
    """Whether a call passes the local *name* under a keyword that is not *mark*."""
    return any(
        isinstance(keyword.value, ast.Name)
        and keyword.value.id == name
        and keyword.arg not in (None, mark)
        for keyword in call.node.keywords
    )


def _local_mark_lines(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    scope: _Scope,
    calls: list[_RegisterCall],
) -> Iterator[str]:
    """A line for each local mark of *function* that one of its register *calls* drops.

    A local whose name is not the name of the mark, and that a register call
    passes under another keyword, is not a mark. A call that passes the local
    only under another keyword drops the mark, unless another call passes it
    on as the mark.
    """
    for name, mark, value in scope.marks:
        if (
            name in scope.constants
            and name != mark
            and any(_passes_as_other(call, name, mark) for call in calls)
        ):
            continue
        passed_on = any(_passes(call, name, mark, value) for call in calls)
        for call in calls:
            if _passes(call, name, mark, value) or (
                passed_on and _passes_as_other(call, name, mark)
            ):
                continue
            readable, sent = call.passed[mark]
            shown = f"{mark}={sent!r}" if readable else f"{mark} as a value the test cannot read"
            for op_id in call.op_ids or ["an op that the start did not register"]:
                yield (
                    f"{op_id}: its register function {function.name} "
                    f"({scope.module.__name__}:{function.lineno}) keeps {mark}={value!r} in "
                    f"the local {name!r}, but its register call (line {call.node.lineno}) "
                    f"passes {shown}"
                )


def _loop_definitions(node: ast.For, module: ModuleType) -> Iterator[dict[str, Any]]:
    """The spec tuples a ``for`` loop unpacks into ``op_id`` and the mark names."""
    if not isinstance(node.target, ast.Tuple) or not isinstance(node.iter, ast.Name):
        return
    names = [item.id if isinstance(item, ast.Name) else None for item in node.target.elts]
    if "op_id" not in names or not any(name in names for name in _MARK_FIELDS):
        return
    specs = getattr(module, node.iter.id, None)
    if not isinstance(specs, (tuple, list)):
        return
    for spec in specs:
        values = {name: value for name, value in zip(names, spec, strict=True) if name}
        yield values


def _keys_read(function: ast.AST) -> set[str]:
    """The dict keys that *function* reads.

    These are the plain keys of ``x["key"]`` and ``x.get("key")``, and, for a
    register call that unpacks a dict with ``**``, the names of the
    parameters of that register function.
    """
    keys: set[str] = set()
    for node in ast.walk(function):
        if (
            isinstance(node, ast.Call)
            and _call_name(node) in _REGISTER_CALLS
            and any(keyword.arg is None for keyword in node.keywords)
        ):
            register = getattr(typed_register, str(_call_name(node)))
            keys |= set(inspect.signature(register).parameters)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            if isinstance(node.slice.value, str):
                keys.add(node.slice.value)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            keys.add(node.args[0].value)
    return keys


def _register_functions(tree: ast.Module) -> Iterator[ast.AST]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            isinstance(inner, ast.Call) and _call_name(inner) in _REGISTER_CALLS
            for inner in ast.walk(node)
        ):
            yield node


def _function_scopes(
    tree: ast.Module, outer: _Scope
) -> tuple[dict[int, _Scope], list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, _Scope]]]:
    """The scope of each call (by node id), and each function with its scope."""
    scopes: dict[int, _Scope] = {}
    functions: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, _Scope]] = []
    #: ``id(function) -> the names that the functions around it set``.
    enclosing: dict[int, set[str]] = defaultdict(set)
    # ast.walk visits an outer function before the functions inside it, so
    # the innermost function sets the scope of its calls last.
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names = {arg.arg for arg in ast.walk(node.args) if isinstance(arg, ast.arg)}
            names |= {
                name.id
                for name in ast.walk(node)
                if isinstance(name, ast.Name) and isinstance(name.ctx, ast.Store)
            }
            for inner in ast.walk(node):
                if inner is not node and isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    enclosing[id(inner)] |= names
            scope = _function_scope(node, outer, enclosing[id(node)])
            functions.append((node, scope))
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call):
                    scopes[id(inner)] = scope
    return scopes, functions


def _read_records(
    owner: str, module: ModuleType, names: Iterable[str], tracked: _Tracked, found: _Definitions
) -> dict[tuple[str, str], set[Connector]]:
    """Read the records in module variables.

    Returns the connectors that the start used each record for, by
    ``(variable name, op id)``.
    """
    used: dict[tuple[str, str], set[Connector]] = defaultdict(set)
    for name in names:
        where = f"{module.__name__}.{name}"
        for values, is_spec_dict, record in _records(getattr(module, name, None)):
            used[(name, values["op_id"])] |= tracked.connectors_of(record)
            own = _connector_of(values)
            connectors = [own] if own else sorted(tracked.connectors_of(record)) or [None]
            for connector in connectors:
                found.add(_Key(owner, connector, values["op_id"]), _mark_of(values), where)
            if is_spec_dict:
                found.spec_dicts[owner].append((values, where))
    return used


def _variable_of_calls(tree: ast.Module) -> dict[int, str]:
    """The module variable that each call at the top level of the module helps to set."""
    variables: dict[int, str] = {}
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                for inner in ast.walk(node.value):
                    variables[id(inner)] = targets[0].id
    return variables


def _match_calls(node: ast.expr, value: Any, matched: dict[int, Any], depth: int = 0) -> None:
    """Match each call in the source of a module variable to the record it made."""
    if isinstance(node, ast.Call):
        if _record(value) is not None:
            matched[id(node)] = value
        return
    if depth >= _NESTING_LIMIT:
        return
    if isinstance(node, (ast.Tuple, ast.List)) and isinstance(value, (tuple, list)):
        if len(node.elts) == len(value) and not any(
            isinstance(item, ast.Starred) for item in node.elts
        ):
            for item_node, item in zip(node.elts, value, strict=True):
                _match_calls(item_node, item, matched, depth + 1)
    elif isinstance(node, ast.Dict) and isinstance(value, dict):
        for key, item_node in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and key.value in value:
                _match_calls(item_node, value[key.value], matched, depth + 1)


def _call_records(tree: ast.Module, module: ModuleType) -> dict[int, Any]:
    """The record that each call at the top level of the module made, by call node id."""
    matched: dict[int, Any] = {}
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                _match_calls(node.value, getattr(module, targets[0].id, None), matched)
    return matched


def _read_module(owner: str, module: ModuleType, tracked: _Tracked, found: _Definitions) -> None:
    try:
        tree = ast.parse(inspect.getsource(module))
    except (OSError, TypeError):
        return
    used = _read_records(owner, module, _assigned_names(tree), tracked, found)
    variables = _variable_of_calls(tree)
    records = _call_records(tree, module)
    filename = inspect.getsourcefile(module) or ""
    module_scope = _module_scope(tree, module)
    scopes, functions = _function_scopes(tree, module_scope)
    register_calls: dict[int, list[_RegisterCall]] = defaultdict(list)
    for node in ast.walk(tree):
        where = f"{module.__name__}:{getattr(node, 'lineno', '?')}"
        if isinstance(node, ast.Call):
            scope = scopes.get(id(node), module_scope)
            call = _call_definition(node, scope)
            if _call_name(node) in _REGISTER_CALLS:
                seen = sorted(tracked.sites.get(_site(filename, node), set()))
                op_id = next(
                    (_resolve(k.value, scope) for k in node.keywords if k.arg == "op_id"), None
                )
                op_ids = seen or (
                    [call[0]["op_id"]] if call else [op_id] if isinstance(op_id, str) else []
                )
                register_calls[id(scope)].append(
                    _RegisterCall(node, op_ids, _passed_marks(node, scope))
                )
                found.problems.extend(
                    f"{where}: the register call of {op_ids or 'an unknown op'} passes {mark} in "
                    "a form the test does not read. Pass it as a plain value, a name set once "
                    "to a plain value, a dict that is set once and unpacked with **, or a field "
                    f"of an op record such as op.{mark}"
                    for mark in _unread_marks(node, scope)
                )
            if call is None:
                continue
            values, mark = call
            # A call that makes a record in a module variable holds for the
            # connectors of that record.
            record = records.get(id(node))
            fields_of_record = _record(record) if record is not None else None
            if fields_of_record is not None and fields_of_record[0]["op_id"] == values["op_id"]:
                made = tracked.connectors_of(record)
            else:
                made = used.get((variables.get(id(node), ""), values["op_id"]), set())
            own = _connector_of(values)
            for connector in [own] if own else sorted(made) or [None]:
                found.add(_Key(owner, connector, values["op_id"]), mark, where)
        elif isinstance(node, ast.For):
            for values in _loop_definitions(node, module):
                key = _Key(owner, _connector_of(values), values["op_id"])
                found.add(key, _mark_of(values), where)
    for function, scope in functions:
        found.problems.extend(_local_mark_lines(function, scope, register_calls[id(scope)]))
    for function in _register_functions(tree):
        found.keys_read[owner] |= _keys_read(function)


def _definitions(tracked: _Tracked) -> _Definitions:
    found = _Definitions()
    for owner, module in _owner_modules(sorted({*_owners(), *_built_in_packages()})):
        _read_module(owner, module, tracked, found)
    return found


# ---------------------------------------------------------------------------
# Comparing them with the stored rows
# ---------------------------------------------------------------------------


def _connector_of_row(row: EndpointDescriptor) -> Connector:
    return (row.product, row.version, row.impl_id)


def _name(row: EndpointDescriptor) -> str:
    return f"{row.op_id} ({'/'.join(_connector_of_row(row))})"


def _marks_for(row: EndpointDescriptor, owner: str, found: _Definitions) -> dict[Mark, set[str]]:
    marks: dict[Mark, set[str]] = defaultdict(set)
    for key in (_Key(owner, None, row.op_id), _Key(owner, _connector_of_row(row), row.op_id)):
        for mark, places in found.marks.get(key, {}).items():
            marks[mark] |= places
    return marks


def _row_lines(
    rows: list[EndpointDescriptor], tracked: _Tracked, found: _Definitions
) -> tuple[list[str], int]:
    lines: list[str] = []
    marked = 0
    for row in sorted(rows, key=lambda item: (item.op_id, _connector_of_row(item))):
        stored = (
            row.hard_to_undo,
            row.changes_rights,
            row.effect,
            *(getattr(row, name) for name in _YES_NO_FIELDS),
        )
        if row.safety_level == "safe" and (row.hard_to_undo or row.changes_rights):
            lines.append(
                f"{_name(row)}: its risk level is safe, but it is stored with a mark {stored}"
            )
        owners = tracked.owners.get((_connector_of_row(row), row.op_id), set())
        if len(owners) != 1:
            lines.append(f"{_name(row)}: written by the registrars of {sorted(owners)}, not by one")
            continue
        marks = _marks_for(row, next(iter(owners)), found)
        if not marks:
            lines.append(
                f"{_name(row)}: stored {stored}, but the test reads no definition of it in "
                f"{next(iter(owners))}. Give the op a record with op_id, a handler and its "
                "marks in a module variable, or write op_id= and the marks as plain values "
                "in its register call"
            )
            continue
        if len(marks) > 1:
            detail = "; ".join(
                f"{mark} in {sorted(places)}" for mark, places in sorted(marks.items(), key=repr)
            )
            lines.append(
                f"{_name(row)}: the code gives it different marks: {detail}. If the marks are "
                "for different connectors, name product, version and impl_id in each definition"
            )
            continue
        (expected,) = marks
        marked += expected != _NO_MARK
        if stored != expected:
            lines.append(f"{_name(row)}: code {expected}, stored {stored}")
    return lines, marked


def _definition_lines(
    rows: list[EndpointDescriptor], tracked: _Tracked, found: _Definitions
) -> list[str]:
    stored: set[_Key] = set()
    for row in rows:
        for owner in tracked.owners.get((_connector_of_row(row), row.op_id), set()):
            stored.add(_Key(owner, None, row.op_id))
            stored.add(_Key(owner, _connector_of_row(row), row.op_id))
    queued = set(_owners())
    return [
        f"{key.op_id}: defined in {sorted(set().union(*places.values()))}, but {key.owner} "
        + ("stores no row of it" if key.owner in queued else "queues no registrar, so no row")
        + (f" for {'/'.join(key.connector)}" if key.connector else "")
        for key, places in sorted(found.marks.items(), key=repr)
        if key not in stored
    ]


def _spec_dict_lines(found: _Definitions) -> list[str]:
    lines: list[str] = []
    for owner, specs in sorted(found.spec_dicts.items()):
        read = found.keys_read[owner]
        for spec, where in specs:
            for key in sorted(set(spec) - read):
                lines.append(
                    f"{spec['op_id']}: its spec dict in {where} has the key {key!r}, "
                    f"which no register call of {owner} reads"
                )
    return lines


async def _built_in_rows() -> list[EndpointDescriptor]:
    return [row for row in await register_all_descriptors() if row.tenant_id is None]


def _assert_rows_match_code(rows: list[EndpointDescriptor], tracked: _Tracked) -> None:
    found = _definitions(tracked)
    lines, marked = _row_lines(rows, tracked, found)
    # The test reads its marks from code. If that reading broke, few ops would
    # carry one, and a dropped mark would go unseen.
    assert marked > 100, f"only {marked} built-in ops carry a mark in code"
    # The local mark check names the op ids of each register call that the
    # start saw. If that reading broke, a call with no plain op id would go
    # unseen.
    seen = set().union(*tracked.sites.values())
    unseen = sorted({row.op_id for row in rows} - seen)
    assert not unseen, f"the test saw no register call in the source for {unseen}"
    lines += _definition_lines(rows, tracked, found)
    lines += _spec_dict_lines(found)
    lines += found.problems
    assert not lines, (
        f"{len(lines)} problem(s) between the marks in code and the stored operation rows. "
        "Check that each register call passes "
        + ", ".join(_MARK_FIELDS)
        + " on:\n"
        + "\n".join(lines)
    )


@pytest.mark.asyncio
async def test_each_start_stores_the_marks_of_the_code(_a_real_start: _Tracked) -> None:
    # A fresh database.
    _assert_rows_match_code(await _built_in_rows(), _a_real_start)
    # An upgraded install: its rows are from before the mark columns and hold
    # no value. One start writes the values of the code.
    async with get_sessionmaker()() as session:
        emptied = await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.tenant_id.is_(None))
            .values(
                hard_to_undo=None,
                changes_rights=None,
                effect=None,
                **dict.fromkeys(_YES_NO_FIELDS),
            )
        )
        await session.commit()
    assert emptied.rowcount > 500
    _a_real_start.clear()
    _assert_rows_match_code(await _built_in_rows(), _a_real_start)


_CASE_MODULE = """
from dataclasses import dataclass


@dataclass(frozen=True)
class _Op:
    op_id: str
    handler: object


async def _handler():
    return None


async def register_typed_operation(**kwargs):
    return None


OPS = (_Op("zz.loop", _handler),)


async def register_loop():
    rights = {{"changes_rights": True}}
    for op in OPS:
        await register_typed_operation(op_id=op.op_id, handler=op.handler{passed})


async def register_local_name():
    enabled = True
    rights = {{"changes_rights": enabled}}
    await register_typed_operation(op_id="zz.plain", handler=_handler{passed})
"""


@pytest.mark.parametrize("passes_the_mark", [False, True], ids=["dropped", "passed"])
def test_a_local_mark_that_a_register_call_drops_is_a_problem(
    passes_the_mark: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both register functions keep ``changes_rights`` in a local dict.

    One loops over records and passes ``op_id=op.op_id``, so the call has no
    plain op id. The other sets the dict value from a local name. A call
    that drops the dict is a problem for each function; ``**rights`` is not.
    """
    name = f"zz_marks_case_{'passed' if passes_the_mark else 'dropped'}"
    path = tmp_path / f"{name}.py"
    path.write_text(_CASE_MODULE.format(passed=", **rights" if passes_the_mark else ""))
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)

    found = _Definitions()
    _read_module("zz", module, _Tracked(), found)

    if passes_the_mark:
        assert found.problems == []
    else:
        functions = sorted(
            function
            for function in ("register_loop", "register_local_name")
            if any(f"register function {function} " in line for line in found.problems)
        )
        assert functions == ["register_local_name", "register_loop"], found.problems


_DELETES_CASE_MODULE = """
async def _handler():
    return None


async def register_typed_operation(**kwargs):
    return None


async def register_plain():
    deletes = False
    await register_typed_operation(op_id="zz.plain", handler=_handler{passed})
"""


@pytest.mark.parametrize("passes_the_mark", [False, True], ids=["dropped", "passed"])
def test_a_local_deletes_false_that_a_register_call_drops_is_a_problem(
    passes_the_mark: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``deletes = False`` is a declared "no"; a call that drops it is a problem."""
    name = f"zz_deletes_case_{'passed' if passes_the_mark else 'dropped'}"
    path = tmp_path / f"{name}.py"
    path.write_text(
        _DELETES_CASE_MODULE.format(passed=", deletes=deletes" if passes_the_mark else "")
    )
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)

    found = _Definitions()
    _read_module("zz", module, _Tracked(), found)

    if passes_the_mark:
        assert found.problems == []
    else:
        assert len(found.problems) == 1, found.problems
        assert "register function register_plain " in found.problems[0]
        assert "deletes" in found.problems[0]


def _fake_row(**facts: Any) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="zz",
        version="1",
        impl_id="zz",
        op_id="zz.widget.list",
        safety_level="safe",
        hard_to_undo=None,
        changes_rights=False,
        **facts,
    )


@pytest.mark.parametrize(
    ("stored", "problems"),
    [
        (
            {"effect": None, "deletes": None},
            [
                f"zz.widget.list (zz/1/zz): code (None, False, 'read', False{_N4}), "
                f"stored (None, False, None, None{_N4})"
            ],
        ),
        (
            {"effect": "change", "deletes": False},
            [
                f"zz.widget.list (zz/1/zz): code (None, False, 'read', False{_N4}), "
                f"stored (None, False, 'change', False{_N4})"
            ],
        ),
        ({"effect": "read", "deletes": False}, []),
    ],
    ids=["not-stored", "other-value", "stored"],
)
def test_an_effect_in_code_that_does_not_reach_its_row_is_a_problem(
    stored: dict[str, Any], problems: list[str]
) -> None:
    """A fake ``safe`` definition declares ``effect="read"`` and ``deletes=False``.

    The row must hold both. ``read`` and no delete on a ``safe`` row is no
    problem: the rule "a ``safe`` row has a mark" does not count them.
    """
    found = _Definitions()
    found.add(
        _Key("zz", None, "zz.widget.list"),
        (None, False, "read", False, None, None, None, None),
        "zz:1",
    )
    tracked = _Tracked()
    tracked.owners[(("zz", "1", "zz"), "zz.widget.list")].add("zz")

    lines, _ = _row_lines([_fake_row(**stored)], tracked, found)

    assert lines == problems


@pytest.mark.parametrize(
    ("stored", "problems"),
    [
        (
            None,
            [
                "zz.widget.list (zz/1/zz): code (None, False, None, None, None, None, None, True), "
                "stored (None, False, None, None, None, None, None, None)"
            ],
        ),
        (
            False,
            [
                "zz.widget.list (zz/1/zz): code (None, False, None, None, None, None, None, True), "
                "stored (None, False, None, None, None, None, None, False)"
            ],
        ),
        (True, []),
    ],
    ids=["not-stored", "other-value", "stored"],
)
def test_an_interrupts_service_in_code_that_does_not_reach_its_row_is_a_problem(
    stored: bool | None, problems: list[str]
) -> None:
    """A fake ``safe`` definition declares ``interrupts_service=True``; the row must hold it.

    The rule "a ``safe`` row has a mark" does not count the four yes/no facts.
    """
    found = _Definitions()
    found.add(
        _Key("zz", None, "zz.widget.list"),
        (None, False, None, None, None, None, None, True),
        "zz:1",
    )
    tracked = _Tracked()
    tracked.owners[(("zz", "1", "zz"), "zz.widget.list")].add("zz")

    lines, _ = _row_lines(
        [_fake_row(effect=None, deletes=None, interrupts_service=stored)], tracked, found
    )

    assert lines == problems


def test_a_register_call_that_passes_a_yes_no_fact_defines_it() -> None:
    """A register call with ``cannot_be_undone=False`` defines a declared "no", not NULL."""
    tree = ast.parse(
        "register_typed_operation(op_id='zz.widget.wipe', deletes=True, "
        "cannot_be_undone=False, runs_caller_code=True)"
    )
    call = tree.body[0]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call)
    module = ModuleType("zz_yes_no_case")
    found = _call_definition(call.value, _Scope(module))
    assert found is not None
    assert found[1] == (None, False, None, True, False, True, None, None)


_FORMS_HEADER = """
async def _handler():
    return None


async def register_typed_operation(**kwargs):
    return None


RIGHTS = True
REASON = "deletes"
"""

#: ``form -> (the register function, its form with the mark passed, with it dropped)``.
_FORMS = {
    "a local with another name": (
        """
async def register():
    undo = "deletes"
    await register_typed_operation(op_id="zz.form", handler=_handler{passed})
""",
        ", hard_to_undo=undo",
    ),
    "a dict value from a module constant": (
        """
async def register():
    rights = {{"changes_rights": RIGHTS}}
    await register_typed_operation(op_id="zz.form", handler=_handler{passed})
""",
        ", **rights",
    ),
    "two register calls": (
        """
async def register():
    changes_rights = True
    await register_typed_operation(op_id="zz.first", handler=_handler, **{{"changes_rights": True}})
    await register_typed_operation(op_id="zz.form", handler=_handler{passed})
""",
        ", changes_rights=changes_rights",
    ),
    "a local set to a module constant": (
        """
async def register():
    undo = REASON
    await register_typed_operation(op_id="zz.form", handler=_handler{passed})
""",
        ", hard_to_undo=undo",
    ),
    "a dict passed by the first of two calls": (
        """
async def register():
    rights = {{"changes_rights": True}}
    await register_typed_operation(op_id="zz.first", handler=_handler, **rights)
    await register_typed_operation(op_id="zz.form", handler=_handler{passed})
""",
        ", **rights",
    ),
    "a mark taken out of a local dict": (
        """
async def register():
    rights = {{"changes_rights": True}}
    {passed}
    await register_typed_operation(op_id="zz.form", handler=_handler, **rights)
""",
        "pass",
    ),
}


def _case_problems(
    name: str, source: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> list[str]:
    """The problems that the test finds in a made-up module with *source*."""
    path = tmp_path / f"{name}.py"
    path.write_text(_FORMS_HEADER + source)
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    found = _Definitions()
    _read_module("zz", module, _Tracked(), found)
    return found.problems


@pytest.mark.parametrize("form", sorted(_FORMS))
@pytest.mark.parametrize("passes_the_mark", [False, True], ids=["dropped", "passed"])
def test_each_form_with_a_dropped_mark_is_a_problem(
    form: str, passes_the_mark: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A register call that drops a mark of its function is a problem, in each form."""
    function, passed = _FORMS[form]
    dropped = 'rights.pop("changes_rights")' if passed == "pass" else ""
    source = function.format(passed=passed if passes_the_mark else dropped)
    problems = _case_problems(
        f"zz_form_{len(form)}_{passes_the_mark}", source, tmp_path, monkeypatch
    )
    if passes_the_mark:
        assert problems == []
    else:
        assert problems and all("zz.form" in line for line in problems), problems


def test_a_mark_read_from_a_local_dict_by_key_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The test does not read this form, so it says so, also when the marks are right."""
    source = """
async def register():
    rights = {"changes_rights": True}
    await register_typed_operation(
        op_id="zz.form", handler=_handler, changes_rights=rights["changes_rights"]
    )
"""
    problems = _case_problems("zz_form_by_key", source, tmp_path, monkeypatch)
    assert any(
        "passes changes_rights in a form the test does not read" in line for line in problems
    )


#: ``change -> (the local dict, the line that changes it, the mark the test reports)``.
_CHANGED_DICTS = {
    "an item set": ('{"changes_rights": True}', 'rights["note"] = "x"', "changes_rights=True"),
    "update": ('{"changes_rights": True}', 'rights.update(note="x")', "changes_rights=True"),
    "setdefault": (
        '{"changes_rights": True}',
        'rights.setdefault("note", "x")',
        "changes_rights=True",
    ),
    "pop": (
        '{"changes_rights": True, "note": "x"}',
        'rights.pop("note", None)',
        "changes_rights=True",
    ),
    "del": ('{"changes_rights": True, "note": "x"}', 'del rights["note"]', "changes_rights=True"),
    "update of hard_to_undo": (
        '{"hard_to_undo": "deletes"}',
        'rights.update(note="x")',
        "hard_to_undo='deletes'",
    ),
}


@pytest.mark.parametrize("change", sorted(_CHANGED_DICTS))
def test_a_changed_local_dict_keeps_its_mark(
    change: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A register call that leaves out a changed local dict with a mark drops the mark."""
    literal, line, mark = _CHANGED_DICTS[change]
    source = f"""
async def register():
    rights = {literal}
    {line}
    await register_typed_operation(op_id="zz.form", handler=_handler)
"""
    problems = _case_problems(f"zz_changed_{len(change)}", source, tmp_path, monkeypatch)
    field_name = mark.partition("=")[0]
    default = "False" if field_name == "changes_rights" else "None"
    call_line = (
        (_FORMS_HEADER + source)
        .splitlines()
        .index('    await register_typed_operation(op_id="zz.form", handler=_handler)')
    )
    assert len(problems) == 1, problems
    assert problems[0].startswith("zz.form: its register function register ")
    assert (
        f"keeps {mark} in the local 'rights', but its register call (line {call_line + 1}) "
        f"passes {field_name}={default}"
    ) in problems[0], problems


def test_a_changed_local_dict_that_a_call_unpacks_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The call passes the dict on, so only the line about the form is there."""
    source = """
async def register():
    rights = {"changes_rights": True}
    rights["summary"] = "x"
    await register_typed_operation(op_id="zz.form", handler=_handler, **rights)
"""
    problems = _case_problems("zz_changed_unpacked", source, tmp_path, monkeypatch)
    assert problems and all("in a form the test does not read" in line for line in problems)


#: Forms that the test reads, with the mark passed on.
_READ_FORMS = {
    "a loop record field in a local dict": """
@dataclass(frozen=True)
class _Op:
    op_id: str
    handler: object
    changes_rights: bool


OPS = (_Op("zz.form", _handler, True),)


async def register():
    for op in OPS:
        marks = {"changes_rights": op.changes_rights}
        await register_typed_operation(op_id=op.op_id, handler=op.handler, **marks)
""",
    "an op id in a local with rights in its name": """
async def register():
    rights_op_id = "zz.form"
    await register_typed_operation(op_id=rights_op_id, handler=_handler)
""",
    "a summary in a local with rights in its name": """
async def register():
    copyrights = "x"
    await register_typed_operation(op_id="zz.form", handler=_handler, summary=copyrights)
""",
    "a bool in a local with undo in its name": """
async def register():
    undone = False
    await register_typed_operation(op_id="zz.form", handler=_handler, note=undone)
""",
}


@pytest.mark.parametrize("form", sorted(_READ_FORMS))
def test_a_form_that_passes_the_mark_on_is_not_a_problem(
    form: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local is a mark by the value it holds and what the register call does with it."""
    source = "from dataclasses import dataclass\n" + _READ_FORMS[form]
    problems = _case_problems(f"zz_read_{len(form)}", source, tmp_path, monkeypatch)
    assert problems == []


#: ``local -> (its line, the keyword of the call, the line the test gives)``.
_OTHER_KEYWORD_MARKS = {
    "changes_rights": (
        "changes_rights = True",
        "requires_approval=changes_rights",
        "keeps changes_rights=True in the local 'changes_rights'",
        "passes changes_rights=False",
    ),
    "hard_to_undo": (
        'hard_to_undo = "deletes"',
        "summary=hard_to_undo",
        "keeps hard_to_undo='deletes' in the local 'hard_to_undo'",
        "passes hard_to_undo=None",
    ),
}


@pytest.mark.parametrize("local", sorted(_OTHER_KEYWORD_MARKS))
def test_a_mark_passed_only_under_another_keyword_is_dropped(
    local: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local with the name of the mark, passed only under another keyword, drops the mark."""
    line, keyword, keeps, passes = _OTHER_KEYWORD_MARKS[local]
    call = f'    await register_typed_operation(op_id="zz.form", handler=_handler, {keyword})'
    source = f"""
async def register():
    {line}
{call}
"""
    problems = _case_problems(f"zz_other_{local}", source, tmp_path, monkeypatch)
    call_line = (_FORMS_HEADER + source).splitlines().index(call) + 1
    assert len(problems) == 1, problems
    assert problems[0].startswith("zz.form: its register function register "), problems
    assert f"{keeps}, but its register call (line {call_line}) {passes}" in problems[0], problems


#: ``value -> (the keyword of the call, the line the test gives, or None for no line)``.
_TRUTHY_MARKS = {
    "1, dropped": ("1", "", "keeps changes_rights=1 in the local 'changes_rights'"),
    "1, passed": ("1", ", changes_rights=changes_rights", None),
    "None, dropped": ("None", "", None),
}


@pytest.mark.parametrize("case", sorted(_TRUTHY_MARKS))
def test_a_local_named_as_the_mark_with_a_truthy_value_keeps_the_mark(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``changes_rights = 1`` is a mark: the database stores 1 as true. ``None`` is no mark."""
    value, keyword, keeps = _TRUTHY_MARKS[case]
    call = f'    await register_typed_operation(op_id="zz.form", handler=_handler{keyword})'
    source = f"""
async def register():
    changes_rights = {value}
{call}
"""
    problems = _case_problems(f"zz_truthy_{len(case)}_{value}", source, tmp_path, monkeypatch)
    if keeps is None:
        assert problems == []
        return
    call_line = (_FORMS_HEADER + source).splitlines().index(call) + 1
    assert len(problems) == 1, problems
    assert problems[0].startswith("zz.form: its register function register "), problems
    expected = f"{keeps}, but its register call (line {call_line}) passes changes_rights=False"
    assert expected in problems[0], problems


#: Forms where a local goes to a register call under another keyword, and no mark is dropped.
_OTHER_KEYWORD_FORMS = {
    "a local with rights in its name": """
async def register():
    rights = True
    await register_typed_operation(op_id="zz.form", handler=_handler, requires_approval=rights)
""",
    "a local that another call passes as the mark": """
async def register():
    changes_rights = True
    await register_typed_operation(
        op_id="zz.first", handler=_handler, changes_rights=changes_rights
    )
    await register_typed_operation(
        op_id="zz.form", handler=_handler, requires_approval=changes_rights
    )
""",
    "a local set to a name of an enclosing function": """
reason = "deletes"


def make_register(reason=None):
    async def register():
        undo = reason
        await register_typed_operation(op_id="zz.form", handler=_handler)

    return register
""",
}


@pytest.mark.parametrize("form", sorted(_OTHER_KEYWORD_FORMS))
def test_a_local_under_another_keyword_with_no_dropped_mark_is_not_a_problem(
    form: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    problems = _case_problems(
        f"zz_other_form_{len(form)}", _OTHER_KEYWORD_FORMS[form], tmp_path, monkeypatch
    )
    assert problems == []


_RECORDS_HEADER = """
import asyncio
import contextlib
from dataclasses import dataclass


@dataclass(frozen=True)
class _Op:
    op_id: str
    handler: object
    changes_rights: bool = False


async def _handler():
    return None


CALLS = []


async def register_typed_operation(**kwargs):
    CALLS.append((kwargs["op_id"], kwargs.get("hard_to_undo"), kwargs.get("changes_rights", False)))


OPS = (_Op("zz.form", _handler, changes_rights=True),)
SPECS = ({"op_id": "zz.form", "handler": _handler, "changes_rights": True, "summary": "s"},)
"""

#: ``form -> (the register function, the mark as the call passes it, or None)``.
#: With ``None`` the call passes the whole record, so no form drops the mark.
_RECORD_FORMS: dict[str, tuple[str, str | None]] = {
    "a loop record": (
        """
async def register():
    for op in OPS:
        await register_typed_operation(op_id=op.op_id, handler=op.handler{passed})
""",
        "op.changes_rights",
    ),
    "a loop spec dict that the loop changes": (
        """
async def register():
    for spec in SPECS:
        spec.pop("summary", None)
        await register_typed_operation(op_id=spec["op_id"], handler=spec["handler"]{passed})
""",
        'spec["changes_rights"]',
    ),
    "an unpacked loop spec dict that the loop pops a key of": (
        """
async def register():
    for spec in SPECS:
        spec.pop("summary", None)
        await register_typed_operation(**spec)
""",
        None,
    ),
    "an unpacked loop spec dict that the loop sets a key of": (
        """
async def register():
    for spec in SPECS:
        spec["summary"] = "new"
        await register_typed_operation(**spec)
""",
        None,
    ),
    "a record passed to a helper": (
        """
async def _one(op):
    await register_typed_operation(op_id=op.op_id, handler=op.handler{passed})


async def register():
    for op in OPS:
        await _one(op)
""",
        "op.changes_rights",
    ),
    "a record taken by index": (
        """
async def register():
    op = OPS[0]
    await register_typed_operation(op_id=op.op_id, handler=op.handler{passed})
""",
        "op.changes_rights",
    ),
    "a record of a with block": (
        """
async def register():
    with contextlib.nullcontext(OPS[0]) as op:
        await register_typed_operation(op_id=op.op_id, handler=op.handler{passed})
""",
        "op.changes_rights",
    ),
    "a record of a list comprehension": (
        """
async def register():
    await asyncio.gather(
        *[register_typed_operation(op_id=op.op_id, handler=op.handler{passed}) for op in OPS]
    )
""",
        "op.changes_rights",
    ),
    "a module record": (
        """
OP = _Op("zz.form", _handler, changes_rights=True)


async def register():
    await register_typed_operation(op_id=OP.op_id, handler=OP.handler{passed})
""",
        "OP.changes_rights",
    ),
}


@pytest.mark.parametrize(
    ("form", "passes_the_mark"),
    [
        (form, passes)
        for form in sorted(_RECORD_FORMS)
        for passes in (False, True)
        if passes or _RECORD_FORMS[form][1] is not None
    ],
)
def test_a_mark_read_from_a_record_matches_the_stored_row(
    form: str, passes_the_mark: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The start runs the made-up register function, and its row is compared with the code.

    A call that passes the record's mark gives no problem. A call that drops
    it stores no mark, so the row differs from the record.
    """
    function, mark = _RECORD_FORMS[form]
    passed = f", changes_rights={mark}" if passes_the_mark and mark is not None else ""
    name = f"zz_record_{len(form)}_{passes_the_mark}"
    path = tmp_path / f"{name}.py"
    path.write_text(_RECORDS_HEADER + function.format(passed=passed))
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    asyncio.run(module.register())
    tracked = _Tracked()
    rows = []
    for op_id, hard_to_undo, changes_rights in module.CALLS:
        rows.append(
            EndpointDescriptor(
                op_id=op_id,
                product="zz",
                version="1",
                impl_id="zz",
                safety_level="caution",
                hard_to_undo=hard_to_undo,
                changes_rights=changes_rights,
            )
        )
        tracked.owners[(("zz", "1", "zz"), op_id)].add("zz")
    found = _Definitions()
    _read_module("zz", module, tracked, found)
    lines, _ = _row_lines(rows, tracked, found)

    assert found.problems == []
    if passes_the_mark:
        assert lines == []
    else:
        assert lines == [
            f"zz.form (zz/1/zz): code (None, True, None, None{_N4}), "
            f"stored (None, False, None, None{_N4})"
        ]
