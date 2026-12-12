# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Only three places in the code set the platform admin fact on a login.

The platform admin fact counts for a person only: an agent, service or runner
login never holds it. The test reads the source of the package and finds each
place that sets ``platform_admin`` on an
:class:`~meho_backplane.auth.operator.Operator` to anything but ``False``:

* a keyword ``platform_admin=`` of ``Operator(...)``, also under another name
  of the class (the walker of ``test_in_code_logins_have_a_kind.py``);
* a key ``"platform_admin"`` in the ``update`` of ``model_copy(update=...)``.
  The update is read when it is a dict, a local name set to a dict (with its
  ``name["key"] = ...`` lines), or a call of a function of the same module
  that returns a dict. ``**`` in such a dict is read the same way.

An ``**`` of ``x.model_dump(...)`` in ``Operator(...)`` copies a login MEHO
built: it sets no fact of its own. Any other update or ``**`` the test cannot
read fails, because it could set the fact.

A copy that sets ``principal_kind`` (``model_copy(update=...)``, or
``Operator(**x.model_dump(...), principal_kind=...)``) keeps the fact of the
login it copies, so it counts as a place that sets the fact unless it sets
``platform_admin`` to ``False``.

A key that more than one branch, line or return can set counts with any
value that is not ``False``: a later ``False`` never hides it.

Each allowed place names why it sets the fact for a person only, the code
that checks it, and the test that runs the place: a machine kind gets no
fact and a person keeps it. That test proves the check; its words alone do
not. The test fails for a new place, for an allowed place whose check or
behaviour test is gone, and for an allowed place that no code needs. A
function that returns a dict on more than one branch counts when any of its
returns can set the fact.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.cross.test_in_code_logins_have_a_kind import (
    SRC,
    _is_operator,
    _operator_names,
)

_FACT: Final = "platform_admin"
#: A copy that sets this field makes another kind of login out of the one it copies.
_KIND: Final = "principal_kind"


@dataclass(frozen=True)
class Allowed:
    """One place that may set the fact, and the code that keeps it for a person."""

    #: Why the place sets the fact for a person only.
    reason: str
    #: The function that holds the check (the place's own function when it is the same).
    check_function: str
    #: The code of the check, as it stands in that function.
    check: str
    #: The test that runs the place and shows that a machine kind gets no fact
    #: and a person keeps it, as ``<file under tests/>::<test function>``.
    behaviour_test: str


#: (file under the package, function) -> the allowed place.
ALLOWED: Final[dict[tuple[str, str], Allowed]] = {
    ("auth/jwt.py", "_operator_from_claims"): Allowed(
        reason="sets the fact for a person only: the token reader drops it for a machine kind",
        check_function="_operator_from_claims",
        check="principal_kind not in MACHINE_PRINCIPAL_KINDS",
        behaviour_test=(
            "test_platform_admin_fact_counts_for_a_person_only.py"
            "::test_a_machine_login_with_the_claim_keeps_the_rights_of_its_role"
        ),
    ),
    ("operations/secondary_target_policy.py", "_requester_operator"): Allowed(
        reason="sets the fact for a person only: the stored requester is a person",
        check_function="_requester_operator",
        check="kind is PrincipalKind.USER",
        behaviour_test=(
            "test_platform_admin_fact_of_a_stored_login.py"
            "::test_a_stored_machine_requester_gets_no_platform_admin_fact"
        ),
    ),
    ("web_push/recipients.py", "_operator_of"): Allowed(
        reason=(
            "sets the fact for a person only: the stored login facts are written for a person only"
        ),
        check_function="login_facts_for",
        check="not is_human_principal(operator)",
        behaviour_test=(
            "test_platform_admin_fact_of_a_stored_login.py"
            "::test_a_machine_login_stores_no_push_recipient_with_the_fact"
        ),
    ),
}


@dataclass(frozen=True)
class FactPlace:
    """One place that sets the fact, or that the test cannot read."""

    file: str
    line: int
    function: str
    #: Why the place cannot be read, or ``None`` when it sets the fact.
    unreadable: str | None = None

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line} ({self.function})"


def _is_false(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


class _Module:
    """The functions of one module, and the function around each node."""

    def __init__(self, tree: ast.Module) -> None:
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.owner: dict[int, ast.FunctionDef | ast.AsyncFunctionDef | None] = {}
        self._fill(tree, None)

    def _fill(self, node: ast.AST, owner: ast.FunctionDef | ast.AsyncFunctionDef | None) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                self.functions.setdefault(child.name, child)
                self._fill(child, child)
            else:
                self.owner[id(child)] = owner
                self._fill(child, owner)

    def keys(
        self, node: ast.expr, scope: ast.AST, seen: frozenset[str] = frozenset()
    ) -> dict[str, ast.expr] | str:
        """The keys a dict expression can hold, with a value; or why it cannot be read."""
        if isinstance(node, ast.Dict):
            found: dict[str, ast.expr] = {}
            for key, value in zip(node.keys, node.values, strict=True):
                if key is None:
                    inner = self.keys(value, scope, seen)
                    if isinstance(inner, str):
                        return inner
                    found.update(inner)
                elif isinstance(key, ast.Constant) and isinstance(key.value, str):
                    found[key.value] = value
                else:
                    return f"a key that is not a plain text: {ast.unparse(key)}"
            return found
        if isinstance(node, ast.Name):
            return self._name_keys(node.id, scope, seen)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in self.functions
            and node.func.id not in seen
        ):
            return self._returned_keys(self.functions[node.func.id], seen | {node.func.id})
        return f"an update the test cannot read: {ast.unparse(node)}"

    def _name_keys(
        self, name: str, scope: ast.AST, seen: frozenset[str]
    ) -> dict[str, ast.expr] | str:
        found: dict[str, ast.expr] = {}
        bound = False
        for node in ast.walk(scope):
            if isinstance(node, ast.Assign | ast.AnnAssign):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if (
                        isinstance(target, ast.Name)
                        and target.id == name
                        and node.value is not None
                    ):
                        bound = True
                        inner = self.keys(node.value, scope, seen)
                        if isinstance(inner, str):
                            return inner
                        for key, value in inner.items():
                            _keep_a_possible_value(found, key, value)
                    elif (
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == name
                    ):
                        key = target.slice
                        if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
                            return f"a key that is not a plain text: {ast.unparse(target)}"
                        assert node.value is not None
                        _keep_a_possible_value(found, key.value, node.value)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == name
                and node.func.attr in {"update", "setdefault", "__setitem__"}
            ):
                return f"a dict changed by a call: {ast.unparse(node)}"
        if not bound:
            return f"a name the test cannot follow: {name}"
        return found

    def _returned_keys(
        self, function: ast.FunctionDef | ast.AsyncFunctionDef, seen: frozenset[str]
    ) -> dict[str, ast.expr] | str:
        found: dict[str, ast.expr] = {}
        returns = [n for n in ast.walk(function) if isinstance(n, ast.Return)]
        if not returns:
            return f"a function that returns no dict: {function.name}"
        for node in returns:
            if node.value is None:
                return f"a function that returns no dict: {function.name}"
            inner = self.keys(node.value, function, seen)
            if isinstance(inner, str):
                return inner
            for key, value in inner.items():
                _keep_a_possible_value(found, key, value)
        return found


def _keep_a_possible_value(found: dict[str, ast.expr], key: str, value: ast.expr) -> None:
    """Set *key* to *value* unless *found* holds a value for it that is not ``False``.

    Any branch, return or line that can set a key counts: a later one that
    sets ``False`` never hides it.
    """
    if key not in found or _is_false(found[key]):
        found[key] = value


def _sets_a_kind_and_keeps_the_fact(keys: dict[str, ast.expr]) -> bool:
    """True when a copy sets ``principal_kind`` and does not set the fact to ``False``."""
    return _KIND in keys and not (_FACT in keys and _is_false(keys[_FACT]))


def _function_name(module: _Module, node: ast.AST) -> str:
    owner = module.owner.get(id(node))
    return owner.name if owner is not None else "<module>"


def _places_of_call(
    rel: str, module: _Module, tree: ast.Module, call: ast.Call, names: set[str]
) -> list[FactPlace]:
    owner = module.owner.get(id(call))
    scope: ast.AST = owner if owner is not None else tree
    where = FactPlace(rel, call.lineno, _function_name(module, call))
    if _is_operator(call.func, names):
        places = []
        named = {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg}
        for keyword in call.keywords:
            if keyword.arg == _FACT and not _is_false(keyword.value):
                places.append(where)
            if keyword.arg is None:
                value = keyword.value
                if (
                    isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Attribute)
                    and value.func.attr == "model_dump"
                ):
                    # A copy of a login: it keeps the fact when it sets a kind.
                    if _sets_a_kind_and_keeps_the_fact(named):
                        places.append(where)
                    continue
                keys = module.keys(value, scope)
                if isinstance(keys, str):
                    places.append(FactPlace(rel, call.lineno, where.function, keys))
                elif _FACT in keys and not _is_false(keys[_FACT]):
                    places.append(where)
        return places
    if isinstance(call.func, ast.Attribute) and call.func.attr == "model_copy":
        update = next((k.value for k in call.keywords if k.arg == "update"), None)
        if update is None:
            return []
        keys = module.keys(update, scope)
        if isinstance(keys, str):
            return [FactPlace(rel, call.lineno, where.function, keys)]
        if _FACT in keys and not _is_false(keys[_FACT]):
            return [where]
        if _sets_a_kind_and_keeps_the_fact(keys):
            return [where]
    return []


def scan(src: Path = SRC) -> list[FactPlace]:
    """Every place under *src* that sets the fact, or that the test cannot read."""
    found: list[FactPlace] = []
    for path in sorted(src.rglob("*.py")):
        rel = path.relative_to(src).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = _operator_names(tree)
        module = _Module(tree)
        calls = sorted(
            (n for n in ast.walk(tree) if isinstance(n, ast.Call)),
            key=lambda n: (n.lineno, n.col_offset),
        )
        for call in calls:
            found.extend(_places_of_call(rel, module, tree, call, names))
    return found


def _function_source(rel: str, function: str, src: Path = SRC) -> str | None:
    path = src / rel
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == function:
            return ast.get_source_segment(text, node)
    return None


def test_only_the_allowed_places_set_the_platform_admin_fact() -> None:
    found = scan()
    unreadable = [f"{p.where}: {p.unreadable}" for p in found if p.unreadable]
    assert not unreadable, (
        "The test cannot read what these places set on a login. Write the update "
        "as a dict, so the test sees that it does not set platform_admin:\n" + "\n".join(unreadable)
    )
    new = [p.where for p in found if (p.file, p.function) not in ALLOWED]
    assert not new, (
        "The platform admin fact counts for a person only. These places set "
        "platform_admin on a login. Set it from the token reader of a person, or "
        "add the place to ALLOWED with the check that keeps it for a person:\n" + "\n".join(new)
    )
    used = {(p.file, p.function) for p in found}
    not_needed = sorted(f"{file} ({function})" for file, function in ALLOWED.keys() - used)
    assert not not_needed, (
        "These allowed places set no platform admin fact. Take them out of ALLOWED:\n"
        + "\n".join(not_needed)
    )


def test_each_allowed_place_keeps_its_check() -> None:
    missing = []
    for (file, function), allowed in ALLOWED.items():
        source = _function_source(file, allowed.check_function)
        if source is None or allowed.check not in source:
            missing.append(
                f"{file} ({function}): {allowed.check_function} has no {allowed.check!r}; "
                f"it {allowed.reason}"
            )
    assert not missing, "\n".join(missing)


_TESTS: Final = SRC.parents[1] / "tests"


def test_each_allowed_place_has_its_behaviour_test() -> None:
    """The check of a place is proven by a test that runs it, not by its words."""
    missing = []
    for (file, function), allowed in ALLOWED.items():
        test_file, _, test_name = allowed.behaviour_test.partition("::")
        path = _TESTS / test_file
        names = (
            {
                node.name
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
            }
            if path.is_file()
            else set()
        )
        if test_name not in names:
            missing.append(f"{file} ({function}): no test {allowed.behaviour_test}")
    assert not missing, "\n".join(missing)


_SETS_THE_FACT: Final[dict[str, str]] = {
    "keyword.py": (
        "from meho_backplane.auth.operator import Operator as _Op\n"
        "def build(kind):\n"
        "    return _Op(sub='x', principal_kind=kind, platform_admin=True)\n"
    ),
    "copy_dict.py": (
        "def widen(operator):\n    return operator.model_copy(update={'platform_admin': True})\n"
    ),
    "copy_name.py": (
        "def widen(operator):\n"
        "    update = {'web_session': False}\n"
        "    update['platform_admin'] = operator.approver\n"
        "    return operator.model_copy(update=update)\n"
    ),
    "copy_helper.py": (
        "def _wide():\n"
        "    base = {'approver': True}\n"
        "    return {**base, 'platform_admin': True}\n"
        "def widen(operator):\n"
        "    return operator.model_copy(update=_wide())\n"
    ),
    "copy_two_returns.py": (
        "def _facts(machine):\n"
        "    if machine:\n"
        "        return {'platform_admin': False}\n"
        "    return {'platform_admin': True}\n"
        "def widen(operator, machine):\n"
        "    return operator.model_copy(update=_facts(machine))\n"
    ),
    "copy_kind.py": (
        "def as_agent(operator, sub):\n"
        "    return operator.model_copy(update={'sub': sub, 'principal_kind': 'agent'})\n"
    ),
    "dump_kind.py": (
        "from meho_backplane.auth.operator import Operator\n"
        "def as_agent(operator):\n"
        "    return Operator(**operator.model_dump(), principal_kind='agent')\n"
    ),
    "branches_whole_dict.py": (
        "def widen(operator, person):\n"
        "    if person:\n"
        "        fields = {'platform_admin': True}\n"
        "    else:\n"
        "        fields = {'platform_admin': False}\n"
        "    return operator.model_copy(update=fields)\n"
    ),
    "branches_one_key.py": (
        "def widen(operator, person):\n"
        "    fields = {'approver': False}\n"
        "    if person:\n"
        "        fields['platform_admin'] = True\n"
        "    else:\n"
        "        fields['platform_admin'] = False\n"
        "    return operator.model_copy(update=fields)\n"
    ),
    "splat.py": (
        "from meho_backplane.auth.operator import Operator\n"
        "def build():\n"
        "    facts = {'platform_admin': True}\n"
        "    return Operator(sub='x', **facts)\n"
    ),
}

_CANNOT_BE_READ: Final[dict[str, str]] = {
    "copy_call.py": (
        "from somewhere import facts\n"
        "def widen(operator):\n"
        "    return operator.model_copy(update=facts())\n"
    ),
    "copy_changed.py": (
        "def widen(operator, extra):\n"
        "    update = {}\n"
        "    update.update(extra)\n"
        "    return operator.model_copy(update=update)\n"
    ),
}

_SETS_NO_FACT: Final[dict[str, str]] = {
    "false.py": (
        "def narrow(operator):\n"
        "    return operator.model_copy(update={'platform_admin': False, 'approver': False})\n"
    ),
    "dump.py": (
        "from meho_backplane.auth.operator import Operator\n"
        "def web(operator):\n"
        "    return Operator(**operator.model_dump(), web_session=True)\n"
    ),
    "kind_without_the_fact.py": (
        "def as_agent(operator, sub):\n"
        "    return operator.model_copy(\n"
        "        update={'sub': sub, 'principal_kind': 'agent', 'platform_admin': False}\n"
        "    )\n"
    ),
    "other.py": (
        "def due(item):\n"
        "    update = {'next_due_at': 1}\n"
        "    return item.model_copy(update=update)\n"
    ),
}


def test_the_scan_finds_each_way_to_set_the_fact(tmp_path: Path) -> None:
    for name, text in {**_SETS_THE_FACT, **_CANNOT_BE_READ, **_SETS_NO_FACT}.items():
        (tmp_path / name).write_text(text, encoding="utf-8")

    found = scan(tmp_path)

    assert {p.file for p in found if p.unreadable is None} == set(_SETS_THE_FACT)
    assert {p.file for p in found if p.unreadable} == set(_CANNOT_BE_READ)
    assert {(p.file, p.function) for p in found if p.file in ("keyword.py", "copy_helper.py")} == {
        ("keyword.py", "build"),
        ("copy_helper.py", "widen"),
    }
