# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The source keeps one way to get secret values back: a console value page.

This test reads the backplane source and fails when:

* a function other than the page function of the three console value
  pages sets the argument ``console_value_page``; in each of the three route
  files only the one named page function may set it: the top-level function
  itself, not another function with the same short name. Everywhere else the
  mark reaches a call only as a parameter that defaults to ``False``,
  passed on by name
  (``console_value_page=console_value_page``). A parameter with any other
  default, and any assignment to the name, is a problem. So is the mark
  kept on an object, in a mapping, in a context variable, as a field, or
  under another name. One more function may set it: the preview function of
  the Operations page, and only on its call of ``preview_operation``. A
  preview returns no value; with the mark it says what the call of that
  page does. In a preview the mark goes only to ``preview_dispatch`` and
  from there only to ``may_return_secret_values``;
* a function other than the one asker of a console value page asks that
  page for a value. The asker is the function that the audit row of the
  try is written around. The check goes by the name: every call of a name
  that ends in a page function name counts as a call of that page
  function, as a bare name (``_dispatch(...)``) or reached through
  anything (``page._dispatch(...)``). On the Vault page, asking is a call
  of the run function ``_dispatch`` with ``reveal_secret`` set to anything
  other than the constant ``False``, or with ``*`` or ``**`` arguments; on
  the other two pages it is any call. Such a call passes in two cases
  only. It is the approved call: it stands directly in the body of the
  top-level asker in its file, not in a function, a lambda or a generator
  nested there. Or the file itself proves that the bare name is another
  function: its one own top-level function, or an import from the module
  that defines that one. What the check cannot tell fails;
* the name of a page function stands for something other than a call, a
  function definition or an import that keeps the name: it gets another
  name, goes on as a value, or is a text;
* the function that puts values back (``reveal_hidden_values``) has more
  than one caller, or that caller is not ``_protect_secret_values``;
* any function other than ``_secret_view`` picks the ``"revealed"`` view,
  or ``_secret_view`` does not ask ``may_return_secret_values``.
"""

from __future__ import annotations

import ast
import functools
from pathlib import Path
from typing import Final

import pytest

_MARK: Final[str] = "console_value_page"
_SOURCE: Final[Path] = Path(__file__).resolve().parents[2] / "src" / "meho_backplane"
_PACKAGE: Final[str] = _SOURCE.name
_DISPATCHER: Final[str] = "operations/dispatcher.py"

#: The page function of each console value page: the only functions that may set the mark.
_PAGE_FUNCTIONS: Final[dict[str, str]] = {
    "ui/routes/operations/routes.py": "_try_reveal_call",  # the Operations page
    "ui/routes/vault/routes.py": "_dispatch",  # the Vault page
    "ui/routes/secret_values/routes.py": "_try_show",  # the value page of an approved request
}
_CONSOLE_VALUE_PAGES: Final[frozenset[str]] = frozenset(_PAGE_FUNCTIONS)
#: The preview function of the Operations page. It sends the preview of the
#: call that the page function sends, so it may set the mark on that preview.
_PREVIEW_FUNCTIONS: Final[dict[str, str]] = {"ui/routes/operations/routes.py": "_render_preview"}
_PREVIEW_CALL: Final[str] = "preview_operation"
#: Where the mark of a preview goes: in each function, only to this one call.
_PREVIEW_PATH: Final[dict[tuple[str, str], str]] = {
    ("operations/meta_tools.py", _PREVIEW_CALL): "preview_dispatch",
    ("operations/_request_preview.py", "preview_dispatch"): "may_return_secret_values",
}

_ASK: Final[str] = "reveal_secret"
_VAULT_PAGE: Final[str] = "ui/routes/vault/routes.py"
#: The run function of the Vault page. It also runs reads that ask for no value.
_VAULT_RUN: Final[str] = _PAGE_FUNCTIONS[_VAULT_PAGE]
#: The asker of each page function: the one function that may ask it for a
#: value, as (file, function). The audit row of the try is written around it.
_ASKERS: Final[dict[str, tuple[str, str]]] = {
    "_try_reveal_call": ("ui/routes/operations/routes.py", "_render_reveal_call"),
    _VAULT_RUN: ("ui/routes/vault/value_read.py", "_try_read"),
    "_try_show": ("ui/routes/secret_values/routes.py", "_show"),
}
#: The file of each page function, by the name of the function.
_PAGE_FILES: Final[dict[str, str]] = {name: file for file, name in _PAGE_FUNCTIONS.items()}


def _modules() -> list[tuple[str, ast.Module]]:
    return [
        (path.relative_to(_SOURCE).as_posix(), ast.parse(path.read_text(encoding="utf-8")))
        for path in sorted(_SOURCE.rglob("*.py"))
    ]


def _docstrings(tree: ast.AST) -> set[int]:
    """The ids of the docstring constants of *tree*: text for people, not a key."""
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                found.add(id(first.value))
    return found


def _passes_through(node: ast.keyword) -> bool:
    return isinstance(node.value, ast.Name) and node.value.id == _MARK


def _mark_parameter(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[bool, ast.expr | None]:
    """Whether *function* has a parameter named like the mark, and its default."""
    arguments = function.args
    positional = [*arguments.posonlyargs, *arguments.args]
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(arguments.defaults))
    pairs = list(zip(positional, [*defaults, *arguments.defaults], strict=True))
    pairs += list(zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True))
    for argument, default in pairs:
        if argument.arg == _MARK:
            return True, default
    return False, None


def _defaults_to_false(default: ast.expr | None) -> bool:
    return isinstance(default, ast.Constant) and default.value is False


def _passed_on(tree: ast.AST) -> set[int]:
    """The ids of the keywords that pass on a parameter that defaults to ``False``."""
    found: set[int] = set()
    for function in _functions(tree):
        has_mark, default = _mark_parameter(function)
        if not (has_mark and _defaults_to_false(default)):
            continue
        for node in ast.walk(function):
            if isinstance(node, ast.keyword) and node.arg == _MARK and _passes_through(node):
                found.add(id(node))
    return found


def _sets_true(node: ast.keyword) -> bool:
    return isinstance(node.value, ast.Constant) and node.value.value is True


def _top_level_function(
    tree: ast.Module, name: str
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    """The top-level function *name* of *tree*; ``None`` unless there is exactly one."""
    found = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name
    ]
    return found[0] if len(found) == 1 else None


#: Code in one of these runs later, when the function around it has returned.
_RUNS_LATER: Final = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.GeneratorExp)


def _directly_inside(tree: ast.Module, name: str | None) -> set[int]:
    """The ids of the nodes that stand directly in the body of the top-level function *name*.

    It is the function itself: a method or an inner function with the same
    short name is not it. Code in a function, a lambda or a generator nested
    in the body is not in it: that code can run after the function returned.
    """
    function = _top_level_function(tree, name) if name is not None else None
    found: set[int] = set()
    todo: list[ast.AST] = list(function.body) if function is not None else []
    while todo:
        node = todo.pop()
        if not isinstance(node, _RUNS_LATER):
            found.add(id(node))
            todo.extend(ast.iter_child_nodes(node))
    return found


def _preview_marks(relative: str, tree: ast.Module) -> set[int]:
    """The ids of the keywords of the preview call of the preview function of *relative*.

    It is a call of the bare name ``preview_operation`` that stands directly
    in the body of the top-level preview function.
    """
    inside = _directly_inside(tree, _PREVIEW_FUNCTIONS.get(relative))
    return {
        id(keyword)
        for call in ast.walk(tree)
        if isinstance(call, ast.Call)
        and id(call) in inside
        and isinstance(call.func, ast.Name)
        and call.func.id == _PREVIEW_CALL
        for keyword in call.keywords
    }


def _mark_problems(relative: str, tree: ast.Module) -> list[str]:
    problems: list[str] = []
    docstrings = _docstrings(tree)
    passed_on = _passed_on(tree)
    page_function = _directly_inside(tree, _PAGE_FUNCTIONS.get(relative))
    may_set = page_function | _preview_marks(relative, tree)
    fields: set[int] = set()
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.keyword) and node.arg == _MARK:
            page_sets_it = id(node) in may_set and _sets_true(node)
            if id(node) not in passed_on and not page_sets_it:
                problems.append(f"{relative}:{line}: sets the mark")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            has_mark, default = _mark_parameter(node)
            if has_mark and not _defaults_to_false(default):
                problems.append(f"{relative}:{line}: the mark does not default to False")
        elif (
            isinstance(node, ast.Name)
            and node.id == _MARK
            and isinstance(node.ctx, ast.Store)
            and id(node) not in fields
        ):
            problems.append(f"{relative}:{line}: assigns the mark")
        elif isinstance(node, ast.Attribute) and node.attr == _MARK:
            problems.append(f"{relative}:{line}: the mark on an object")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and _MARK in node.value:
            if id(node) not in docstrings:
                problems.append(f"{relative}:{line}: the mark as a key or a name")
        elif isinstance(node, ast.Name) and _MARK in node.id and node.id != _MARK:
            problems.append(f"{relative}:{line}: the mark under another name")
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                target = item.target if isinstance(item, ast.AnnAssign) else None
                if isinstance(target, ast.Name) and target.id == _MARK:
                    fields.add(id(target))
                    problems.append(f"{relative}:{item.lineno}: the mark as a field")
    return problems


def _functions(tree: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


def _calls(node: ast.AST, name: str) -> list[ast.Call]:
    return [
        call
        for call in ast.walk(node)
        if isinstance(call, ast.Call)
        and (
            (isinstance(call.func, ast.Name) and call.func.id == name)
            or (isinstance(call.func, ast.Attribute) and call.func.attr == name)
        )
    ]


def _module_name(relative: str) -> str:
    """The dotted name of the source file *relative*."""
    parts = relative.removesuffix(".py").split("/")
    return ".".join([_PACKAGE, *parts]).removesuffix(".__init__")


def _imported_from(relative: str, node: ast.ImportFrom) -> str:
    """The dotted name of the module that *node* imports from, in the file *relative*."""
    if not node.level:
        return node.module or ""
    package = [_PACKAGE, *relative.split("/")[:-1]]
    package = package[: len(package) - node.level + 1]
    return ".".join([*package, *([node.module] if node.module else [])])


@functools.cache
def _carriers(tree: ast.Module) -> dict[str, list[ast.AST]]:
    """Each node of *tree* that carries a page function name, by that name.

    It is every place of the name: a use, a definition, an import, a
    parameter, a text. A star import carries every name: it can bring any.
    The answer is kept for each tree, as the check reads a tree more than once.
    """
    found: dict[str, list[ast.AST]] = {name: [] for name in _PAGE_FILES}
    for node in ast.walk(tree):
        if isinstance(node, ast.alias) and node.name == "*":
            carried = set(_PAGE_FILES)
        else:
            carried = {
                value
                for _, field in ast.iter_fields(node)
                for value in (field if isinstance(field, list) else [field])
                if isinstance(value, str) and value in _PAGE_FILES
            }
        for name in carried:
            found[name].append(node)
    return found


def _import_sources(relative: str, tree: ast.Module) -> dict[int, str]:
    """The module that each ``from ... import`` name of *tree* comes from, by the id of the name."""
    return {
        id(alias): _imported_from(relative, node)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }


def _givers(carriers: list[ast.AST]) -> list[ast.AST]:
    """The places among *carriers* that give the name a meaning: all but its uses."""
    return [
        node
        for node in carriers
        if not isinstance(node, ast.Attribute)
        and not (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load))
    ]


def _scopes_seen_from(node: ast.AST, parents: dict[int, ast.AST]) -> list[int]:
    """The ids of the scopes whose names *node* sees, innermost first, the module last.

    The scopes are each function around *node*, then the module. A function
    counts only for code in its body: its defaults and decorators run in the
    scope around it. A class body is no scope here: Python does not look in
    it for the names of the functions in it.
    """
    seen: list[int] = []
    child, parent = node, parents.get(id(node))
    while parent is not None:
        if (
            isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(statement is child for statement in parent.body)
        ) or (isinstance(parent, ast.Lambda) and parent.body is child):
            seen.append(id(parent))
        child, parent = parent, parents.get(id(parent))
    seen.append(id(child))
    return seen


def _is_another_function(
    relative: str,
    tree: ast.Module,
    name: str,
    carriers: list[ast.AST],
    others: frozenset[tuple[str, str]],
) -> bool:
    """True when the file *relative* itself proves that the bare *name* is not the page function.

    The proof: the file is not the file of the page function, and each place
    that gives the name a meaning there is the file's one own top-level
    function, or an import from a module in *others*. Any other such place,
    and no such place at all, is no proof.
    """
    if relative == _PAGE_FILES[name]:
        return False
    own = _top_level_function(tree, name)
    sources = _import_sources(relative, tree)
    givers = _givers(carriers)
    return bool(givers) and all(
        node is own or (sources.get(id(node)), name) in others for node in givers
    )


def _other_functions(modules: list[tuple[str, ast.Module]]) -> frozenset[tuple[str, str]]:
    """(module, name) for each module with its own top-level function named like a page function."""
    return frozenset(
        (_module_name(relative), name)
        for relative, tree in modules
        for name, carriers in _carriers(tree).items()
        if _is_another_function(relative, tree, name, carriers, frozenset())
    )


def _keeps_the_name(node: ast.AST, name: str) -> bool:
    """True when *node* is a function definition, or an import that keeps *name*."""
    if isinstance(node, ast.alias):
        return node.name == "*" or (node.name == name and node.asname in (None, name))
    return isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))


def _open_uses(
    relative: str, tree: ast.Module, others: frozenset[tuple[str, str]]
) -> list[tuple[str, ast.AST, ast.Call | None]]:
    """Each place of a page function name in *tree* that the check must judge.

    It is (page function, node, its call). The check goes by the name: a
    called name that ends in a page function name counts as that page
    function, reached through anything. Left out is only a bare name that
    the file proves to be another function (:func:`_is_another_function`),
    where a giver of that proof is seen: in the function of the name, in a
    function around it, or at the module level. A name with no giver in
    sight cannot be resolved, so the check judges it.
    The call is ``None`` when the name stands for something other than a
    call, a function definition or an import that keeps the name.
    """
    uses: list[tuple[str, ast.AST, ast.Call | None]] = []
    if not any(_carriers(tree).values()):
        return uses
    calls = {id(call.func): call for call in ast.walk(tree) if isinstance(call, ast.Call)}
    parents = {id(child): node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for name, carriers in _carriers(tree).items():
        another = _is_another_function(relative, tree, name, carriers, others)
        # A proof counts only where the name is seen: in the scope of a giver.
        proven = {_scopes_seen_from(giver, parents)[0] for giver in _givers(carriers)}
        for node in carriers:
            if (
                isinstance(node, ast.Name)
                and another
                and proven.intersection(_scopes_seen_from(node, parents))
            ):
                continue
            if isinstance(node, (ast.Name, ast.Attribute)) and id(node) in calls:
                uses.append((name, node, calls[id(node)]))
            elif not _keeps_the_name(node, name):
                uses.append((name, node, None))
    return uses


def _asks_for_a_value(call: ast.Call) -> bool:
    """True when *call* can carry ``reveal_secret`` other than the constant ``False``."""
    if any(isinstance(argument, ast.Starred) for argument in call.args):
        # ``*arguments``: the check cannot see what is passed.
        return True
    for keyword in call.keywords:
        if keyword.arg is None:
            # ``**mapping``: the mapping can hold the keyword.
            return True
        if keyword.arg == _ASK and not _defaults_to_false(keyword.value):
            return True
    return False


def _value_asks(
    relative: str, tree: ast.Module, others: frozenset[tuple[str, str]]
) -> list[tuple[str, int, bool]]:
    """Each ask for a value in *tree*: (page function, line, whether it is the approved call)."""
    asks: list[tuple[str, int, bool]] = []
    for page_function, _, call in _open_uses(relative, tree, others):
        # The Vault run function also runs reads that ask for no value.
        if call is None or (page_function == _VAULT_RUN and not _asks_for_a_value(call)):
            continue
        asker_file, asker = _ASKERS[page_function]
        approved = relative == asker_file and id(call) in _directly_inside(tree, asker)
        asks.append((page_function, call.lineno, approved))
    return asks


#: The rule that a problem of the ask check names.
_NAME_RULE: Final[str] = (
    "a call of this name passes only when this file has its own top-level function "
    "with the name, or imports the name from the module that defines that one"
)
_NOT_A_CALL: Final[str] = (
    "for something other than a call, a function definition or an import that keeps "
    "the name; the check goes by this name, so nothing else may carry it"
)


def _value_ask_problems(
    relative: str, tree: ast.Module, others: frozenset[tuple[str, str]]
) -> list[str]:
    problems: list[tuple[int, str]] = []
    for page_function, node, call in _open_uses(relative, tree, others):
        if call is None:
            line = getattr(node, "lineno", 0)
            problems.append((line, f"uses the name {page_function} {_NOT_A_CALL}"))
    for page_function, line, approved in _value_asks(relative, tree, others):
        if not approved:
            asker_file, asker = _ASKERS[page_function]
            problems.append(
                (
                    line,
                    f"asks {page_function} for a value; only {asker} in {asker_file} may, "
                    f"directly in its own body; {_NAME_RULE}",
                )
            )
    return [f"{relative}:{line}: {problem}" for line, problem in sorted(problems)]


def _vault_run_parameter_problems(tree: ast.Module) -> list[str]:
    """Problems of the ``reveal_secret`` parameter of the Vault page's run function.

    The parameter is keyword-only and defaults to ``False``, so a call asks
    for a value only by the keyword that :func:`_asks_for_a_value` reads.
    """
    function = _top_level_function(tree, _VAULT_RUN)
    if function is None:
        return [f"{_VAULT_PAGE}:0: not exactly one top-level function {_VAULT_RUN}"]
    arguments = function.args
    keyword_only = dict(
        zip((a.arg for a in arguments.kwonlyargs), arguments.kw_defaults, strict=True)
    )
    if _ASK in keyword_only and _defaults_to_false(keyword_only[_ASK]):
        return []
    return [
        f"{_VAULT_PAGE}:{function.lineno}: {_ASK} of {_VAULT_RUN} "
        "is not keyword-only with the default False"
    ]


def test_only_the_three_console_value_pages_set_the_mark() -> None:
    problems: list[str] = []
    setters: set[str] = set()
    for relative, tree in _modules():
        problems.extend(_mark_problems(relative, tree))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == _MARK and not _passes_through(node):
                setters.add(relative)

    assert problems == []
    assert setters == _CONSOLE_VALUE_PAGES


def test_the_mark_check_finds_a_setter_a_field_and_a_context_variable() -> None:
    """The check itself fails on each way the mark could leave the call."""
    source = (
        "import contextvars\n"
        "class Caller:\n"
        "    console_value_page: bool = False\n"
        "def run(op):\n"
        "    dispatch(console_value_page=True)\n"
        "    op.console_value_page = True\n"
        "    op.model_copy(update={'console_value_page': True})\n"
        "    contextvars.ContextVar('console_value_page')\n"
        "    kept_console_value_page = True\n"
    )

    problems = _mark_problems("operations/other.py", ast.parse(source))

    assert sorted(problem.split(": ", 1)[1] for problem in problems) == sorted(
        [
            "the mark as a field",
            "sets the mark",
            "the mark on an object",
            "the mark as a key or a name",
            "the mark as a key or a name",
            "the mark under another name",
        ]
    )


def test_the_mark_check_finds_a_mark_set_outside_the_page_function() -> None:
    """In a route file of a value page, only its page function may set the mark."""
    vault = _SOURCE / "ui" / "routes" / "vault" / "routes.py"
    source = vault.read_text(encoding="utf-8") + (
        "\nasync def _render_versions(operator, arguments):\n"
        "    return await call_operation(operator, arguments, console_value_page=True)\n"
    )

    problems = _mark_problems("ui/routes/vault/routes.py", ast.parse(source))

    assert [problem.split(": ", 1)[1] for problem in problems] == ["sets the mark"]


def test_the_mark_check_finds_a_mark_set_in_another_function_named_like_the_page_function() -> None:
    """The page function is the top-level function itself, not a method with its short name."""
    vault = _SOURCE / "ui" / "routes" / "vault" / "routes.py"
    source = vault.read_text(encoding="utf-8") + (
        "\nclass OtherPage:\n"
        "    async def _dispatch(self, operator, arguments):\n"
        "        return await call_operation(operator, arguments, console_value_page=True)\n"
    )

    problems = _mark_problems("ui/routes/vault/routes.py", ast.parse(source))

    assert [problem.split(": ", 1)[1] for problem in problems] == ["sets the mark"]


def test_the_preview_function_sets_the_mark_only_on_its_preview_call() -> None:
    """On the Operations page the preview function may set the mark, on the preview alone."""
    page = "ui/routes/operations/routes.py"
    preview = "async def _render_preview(operator, arguments):\n    return await {call}\n"
    on_the_preview = preview.format(
        call="preview_operation(operator, arguments, console_value_page=True)"
    )
    on_a_call = preview.format(call="call_operation(operator, arguments, console_value_page=True)")
    through_a_name = preview.format(
        call="tools.preview_operation(operator, arguments, console_value_page=True)"
    )

    assert _mark_problems(page, ast.parse(on_the_preview)) == []
    for source, where in [
        (on_a_call, page),
        (through_a_name, page),
        (on_the_preview, "ui/routes/vault/routes.py"),
        (on_the_preview.replace("_render_preview", "_render_other"), page),
    ]:
        problems = _mark_problems(where, ast.parse(source))
        assert [problem.split(": ", 1)[1] for problem in problems] == ["sets the mark"]


def test_the_mark_of_a_preview_goes_only_to_the_question() -> None:
    """A preview passes the mark on to ``may_return_secret_values`` and to nothing else."""
    trees = dict(_modules())
    for (relative, name), receiver in _PREVIEW_PATH.items():
        function = _top_level_function(trees[relative], name)
        assert function is not None, f"{relative}: not exactly one top-level function {name}"
        has_mark, default = _mark_parameter(function)
        assert has_mark and _defaults_to_false(default), f"{relative}:{name}"
        receivers = [
            call.func.id if isinstance(call.func, ast.Name) else ast.unparse(call.func)
            for call in ast.walk(function)
            if isinstance(call, ast.Call) and any(keyword.arg == _MARK for keyword in call.keywords)
        ]
        assert receivers == [receiver], f"{relative}:{name}"
        # The name is read in that one keyword and nowhere else in the function.
        reads = [
            node for node in ast.walk(function) if isinstance(node, ast.Name) and node.id == _MARK
        ]
        assert len(reads) == 1, f"{relative}:{name}"


@pytest.mark.parametrize(
    "nested",
    [
        "    async def later():\n        return await {call}\n    return later\n",
        "    return lambda: {call}\n",
    ],
)
def test_the_mark_check_finds_a_mark_set_in_code_nested_in_the_page_function(nested: str) -> None:
    """Only code that stands directly in the body of the page function may set the mark."""
    call = "call_operation(operator, arguments, console_value_page=True)"
    source = "async def _dispatch(operator, arguments):\n" + nested.format(call=call)

    problems = _mark_problems("ui/routes/vault/routes.py", ast.parse(source))

    assert [problem.split(": ", 1)[1] for problem in problems] == ["sets the mark"]


def test_the_mark_check_finds_a_mark_set_in_a_local_name() -> None:
    source = (
        "def run():\n"
        "    console_value_page = True\n"
        "    dispatch(console_value_page=console_value_page)\n"
    )

    problems = _mark_problems("operations/other.py", ast.parse(source))

    assert sorted(problem.split(": ", 1)[1] for problem in problems) == [
        "assigns the mark",
        "sets the mark",
    ]


@pytest.mark.parametrize(
    "parameter",
    [
        "*, console_value_page=True",
        "console_value_page=True",
        "*, console_value_page",
        "*, console_value_page=None",
    ],
)
def test_the_mark_check_finds_a_parameter_that_does_not_default_to_false(
    parameter: str,
) -> None:
    source = f"def run({parameter}):\n    dispatch(console_value_page=console_value_page)\n"

    problems = _mark_problems("operations/other.py", ast.parse(source))

    assert sorted(problem.split(": ", 1)[1] for problem in problems) == [
        "sets the mark",
        "the mark does not default to False",
    ]


def test_the_mark_check_lets_a_parameter_that_defaults_to_false_pass_on() -> None:
    source = (
        "async def run(op, *, console_value_page: bool = False):\n"
        "    await dispatch(op, console_value_page=console_value_page)\n"
    )

    assert _mark_problems("operations/other.py", ast.parse(source)) == []


def test_the_function_that_puts_values_back_has_one_caller() -> None:
    callers: list[str] = []
    for relative, tree in _modules():
        for function in _functions(tree):
            if function.name == "reveal_hidden_values":
                continue
            if _calls(function, "reveal_hidden_values"):
                callers.append(f"{relative}:{function.name}")

    assert callers == [f"{_DISPATCHER}:_protect_secret_values"]


def test_one_place_picks_the_revealed_view_and_it_asks_the_function() -> None:
    pickers: list[str] = []
    for relative, tree in _modules():
        docstrings = _docstrings(tree)
        # A comparison (``secret_view == "revealed"``) reads the view; it does not pick it.
        read = {
            id(side)
            for compare in ast.walk(tree)
            if isinstance(compare, ast.Compare)
            for side in (compare.left, *compare.comparators)
        }
        for function in _functions(tree):
            for node in ast.walk(function):
                if (
                    isinstance(node, ast.Constant)
                    and node.value == "revealed"
                    and id(node) not in docstrings
                    and id(node) not in read
                ):
                    pickers.append(f"{relative}:{function.name}")

    assert pickers == [f"{_DISPATCHER}:_secret_view"]
    (view,) = [
        function
        for relative, tree in _modules()
        if relative == _DISPATCHER
        for function in _functions(tree)
        if function.name == "_secret_view"
    ]
    assert _calls(view, "may_return_secret_values")


def test_only_the_asker_of_each_console_value_page_asks_for_a_value() -> None:
    modules = _modules()
    others = _other_functions(modules)
    problems: list[str] = []
    asked: set[str] = set()
    for relative, tree in modules:
        problems.extend(_value_ask_problems(relative, tree, others))
        asked.update(
            page_function
            for page_function, _, approved in _value_asks(relative, tree, others)
            if approved
        )
        if relative == _VAULT_PAGE:
            problems.extend(_vault_run_parameter_problems(tree))
    _carriers.cache_clear()  # frees the parsed files of the whole source

    assert problems == []
    assert asked == set(_ASKERS)


_VAULT_ROUTES: Final[str] = "meho_backplane.ui.routes.vault.routes"
_IMPORT_RUN: Final[str] = f"from {_VAULT_ROUTES} import _dispatch\n"


def _copy_with(relative: str, added: str) -> tuple[ast.Module, int]:
    """A test copy of the source file *relative* with *added* at its end, and the first new line."""
    source = (_SOURCE / relative).read_text(encoding="utf-8")
    return ast.parse(source + added), len(source.splitlines()) + 1


def _ask_problems(relative: str, tree: ast.Module, *others: tuple[str, ast.Module]) -> list[str]:
    """The problems of *tree* as the file *relative*, read together with *others*."""
    return _value_ask_problems(relative, tree, _other_functions([(relative, tree), *others]))


def _asks(relative: str, line: int, page_function: str = _VAULT_RUN) -> str:
    """The problem of a call in *relative* at *line* that asks *page_function* for a value."""
    asker_file, asker = _ASKERS[page_function]
    return (
        f"{relative}:{line}: asks {page_function} for a value; only {asker} in {asker_file} "
        f"may, directly in its own body; {_NAME_RULE}"
    )


def _not_a_call(relative: str, line: int, page_function: str) -> str:
    """The problem of the name *page_function* in *relative* at *line* that is no call."""
    return f"{relative}:{line}: uses the name {page_function} {_NOT_A_CALL}"


@pytest.mark.parametrize(
    "relative",
    [
        "ui/routes/connectors/credential_plan.py",  # another module that imports the run function
        "ui/routes/vault/routes.py",  # the file of the run function
        "ui/routes/vault/value_read.py",  # the file of the asker: a second function
    ],
)
def test_the_ask_check_finds_a_second_function_that_asks_the_vault_page(relative: str) -> None:
    tree, first = _copy_with(
        relative,
        "async def _read_again(operator, connector_id, mount, path):\n"
        "    return await _dispatch(\n"
        "        operator, connector_id, 'vault.kv.read', '', mount, path, reveal_secret=True\n"
        "    )\n",
    )

    assert _ask_problems(relative, tree) == [_asks(relative, first + 1)]


@pytest.mark.parametrize(
    "argument",
    [
        "reveal_secret=flag",  # a variable
        "reveal_secret=not hidden",
        "reveal_secret=None",
        "reveal_secret=1",
        "reveal_secret='False'",
        "**options",  # a mapping can hold the keyword
        "*options",  # the check cannot see what is passed
    ],
)
def test_the_ask_check_finds_an_ask_that_is_not_the_constant_false(argument: str) -> None:
    source = _IMPORT_RUN + (
        "async def _read(operator, connector_id, flag, hidden, options):\n"
        f"    return await _dispatch(operator, connector_id, 'op', '', '', '', {argument})\n"
    )

    problems = _ask_problems("ui/routes/other.py", ast.parse(source))

    assert problems == [_asks("ui/routes/other.py", 3)]


def test_the_ask_check_finds_an_ask_from_a_function_named_like_the_asker_in_another_file() -> None:
    source = _IMPORT_RUN + (
        "async def _try_read(operator):\n"
        "    await _dispatch(operator, 'c', 'op', '', '', '', reveal_secret=True)\n"
    )

    problems = _ask_problems("ui/routes/other.py", ast.parse(source))

    assert problems == [_asks("ui/routes/other.py", 3)]


@pytest.mark.parametrize("page_function", sorted(_ASKERS))
@pytest.mark.parametrize(
    "holder",
    [
        "class OtherPage:",  # a method with the short name of the asker
        "def _other_page():",  # an inner function with the short name of the asker
    ],
)
def test_the_ask_check_finds_an_ask_from_another_function_with_the_short_name_of_the_asker(
    holder: str, page_function: str
) -> None:
    asker_file, asker = _ASKERS[page_function]
    tree, first = _copy_with(
        asker_file,
        f"{holder}\n"
        f"    async def {asker}(*arguments):\n"
        f"        return await {page_function}(*arguments, reveal_secret=True)\n",
    )

    assert _ask_problems(asker_file, tree) == [_asks(asker_file, first + 2, page_function)]


def test_the_ask_check_takes_no_asker_that_is_defined_twice() -> None:
    relative = "ui/routes/vault/value_read.py"
    asker = (
        "async def _try_read(operator):\n    return await _dispatch(operator, reveal_secret=True)\n"
    )

    once = _ask_problems(relative, ast.parse(_IMPORT_RUN + asker))
    twice = _ask_problems(relative, ast.parse(_IMPORT_RUN + asker + asker))

    assert once == []
    assert [problem.split(":")[1] for problem in twice] == ["3", "5"]


@pytest.mark.parametrize(
    ("added", "line"),
    [
        ("show = _try_show\n", 0),
        ("show: object = _try_show\n", 0),
        ("shows = {'show': _try_show}\n", 0),
        ("show = partial(_try_show)\n", 0),
        ("show = getattr(_try_show, '__call__')\n", 0),
        ("show = getattr(page, '_try_show')\n", 0),  # the name as a text
        ("_try_show = other\n", 0),  # the name gets another meaning
        ("from .routes import _try_show as show\n", 0),  # an import that changes the name
        ("def _keep():\n    show = _try_show\n    return show\n", 1),  # a local name
        ("def _keep(show=_try_show):\n    return show\n", 0),
        ("def _keep():\n    return _try_show\n", 1),
    ],
)
def test_the_ask_check_finds_a_page_function_that_gets_another_name(added: str, line: int) -> None:
    """The second function calls the page under the other name; the check fails the name."""
    relative = "ui/routes/secret_values/routes.py"
    tree, first = _copy_with(
        relative,
        added + "async def _again(*arguments):\n    return await show(*arguments)\n",
    )

    assert _ask_problems(relative, tree) == [_not_a_call(relative, first + line, "_try_show")]


def test_the_ask_check_finds_another_name_for_a_page_function_in_the_asker_too() -> None:
    relative = "ui/routes/secret_values/routes.py"
    source = (
        "async def _try_show(request):\n"
        "    return None\n"
        "async def _show(request):\n"
        "    show = _try_show\n"
        "    return await show(request)\n"
    )

    assert _ask_problems(relative, ast.parse(source)) == [_not_a_call(relative, 4, "_try_show")]


def test_the_ask_check_finds_another_name_for_a_page_function_of_an_imported_module() -> None:
    source = (
        "import meho_backplane.ui.routes.vault.routes as page\n"
        "run = page._dispatch\n"
        "async def _read(operator):\n"
        "    return await run(operator, reveal_secret=True)\n"
    )

    assert _ask_problems("ui/routes/other.py", ast.parse(source)) == [
        _not_a_call("ui/routes/other.py", 2, "_dispatch")
    ]


@pytest.mark.parametrize(
    ("relative", "imports", "callee"),
    [
        ("ui/routes/other.py", f"from {_VAULT_ROUTES} import _dispatch", "_dispatch"),
        ("ui/routes/other.py", f"import {_VAULT_ROUTES} as vault_routes", "vault_routes._dispatch"),
        (
            "ui/routes/other.py",
            "from meho_backplane.ui.routes.vault import routes",
            "routes._dispatch",
        ),
        ("ui/routes/other.py", f"import {_VAULT_ROUTES}", f"{_VAULT_ROUTES}._dispatch"),
        ("ui/routes/vault/other.py", "from . import routes as page", "page._dispatch"),
        ("ui/routes/vault/__init__.py", "from .routes import _dispatch", "_dispatch"),
        ("ui/routes/operations/other.py", "from ..vault.routes import _dispatch", "_dispatch"),
        # A module that was assigned to another name.
        (
            "ui/routes/other.py",
            f"import {_VAULT_ROUTES} as routes\npage = routes",
            "page._dispatch",
        ),
        # A module that a third module imported and passes on.
        ("ui/routes/other.py", "from .middle import page", "page._dispatch"),
        # The name comes from a third module that does not define it.
        ("ui/routes/other.py", "from .middle import _dispatch", "_dispatch"),
        ("ui/routes/other.py", "from .middle import *", "_dispatch"),
        # Nothing in the file says what the name is.
        ("ui/routes/other.py", "", "_dispatch"),
        ("ui/routes/other.py", "", "client._dispatch"),
        ("ui/routes/other.py", "", "pages['vault']._dispatch"),
        ("ui/routes/other.py", "", "load_page()._dispatch"),
    ],
)
def test_the_ask_check_finds_an_ask_by_the_name_of_the_run_function(
    relative: str, imports: str, callee: str
) -> None:
    """A call of the name asks the Vault page, whatever the name is reached through."""
    source = (
        f"{imports}\n"
        "async def _read(operator):\n"
        f"    await {callee}(operator, 'c', 'op', '', '', '', reveal_secret=True)\n"
    )
    middle = ast.parse(f"from {_VAULT_ROUTES} import _dispatch\nimport {_VAULT_ROUTES} as page\n")

    problems = _ask_problems(relative, ast.parse(source), ("ui/routes/middle.py", middle))

    assert problems == [_asks(relative, len(source.splitlines()))]


def test_the_ask_check_finds_an_ask_where_one_name_stands_for_two_modules() -> None:
    """An import of the status page in one function proves nothing for a call in another."""
    source = (
        f"import {_VAULT_ROUTES} as page\n"
        "async def _status(operator):\n"
        "    from meho_backplane.ui.routes.vault import status as page\n"
        "    return await page._dispatch(operator, 'c', 'op')\n"
        "async def _read(*arguments):\n"
        "    return await page._dispatch(*arguments, reveal_secret=True)\n"
    )

    assert _ask_problems("ui/routes/other.py", ast.parse(source)) == [
        _asks("ui/routes/other.py", 6)
    ]


@pytest.mark.parametrize(
    "imports",
    [
        f"from {_VAULT_ROUTES} import _dispatch as run_vault",
        "from .middle import _dispatch as run_vault",
        "from .vault.routes import _dispatch as run_vault",
    ],
)
def test_the_ask_check_finds_an_import_that_gives_the_run_function_another_name(
    imports: str,
) -> None:
    """A call of the other name is not a call by the name, so the check fails the import."""
    source = (
        f"{imports}\n"
        "async def _read(operator):\n"
        "    await run_vault(operator, 'c', 'op', '', '', '', reveal_secret=True)\n"
    )
    middle = ast.parse(f"from {_VAULT_ROUTES} import _dispatch\n")

    problems = _ask_problems(
        "ui/routes/other.py", ast.parse(source), ("ui/routes/middle.py", middle)
    )

    assert problems == [_not_a_call("ui/routes/other.py", 1, "_dispatch")]


@pytest.mark.parametrize(
    ("page_function", "nested"),
    [
        # A callback that the asker returns runs after the asker.
        (name, nested)
        for name in sorted(_ASKERS)
        for nested in [
            "    async def later():\n        return await {call}\n    return later\n",
            "    return lambda: {call}\n",
            "    return (await {call} for _ in range(1))\n",
        ]
    ],
)
def test_the_ask_check_finds_an_ask_in_code_nested_in_the_asker(
    page_function: str, nested: str
) -> None:
    asker_file, asker = _ASKERS[page_function]
    call = f"{page_function}(*arguments, reveal_secret=True)"
    source = (
        f"from {_module_name(_PAGE_FILES[page_function])} import {page_function}\n"
        f"async def {asker}(*arguments):\n" + nested.format(call=call)
    )
    line = next(n for n, text in enumerate(source.splitlines(), 1) if call in text)

    assert _ask_problems(asker_file, ast.parse(source)) == [_asks(asker_file, line, page_function)]


@pytest.mark.parametrize("page_function", sorted(_ASKERS))
def test_the_ask_check_lets_the_approved_call_pass(page_function: str) -> None:
    """The approved call stands directly in the body of the top-level asker, in its file."""
    asker_file, asker = _ASKERS[page_function]
    source = (
        f"from {_module_name(_PAGE_FILES[page_function])} import {page_function}\n"
        f"async def {asker}(*arguments):\n"
        "    with scope():\n"
        f"        answer = await {page_function}(*arguments, reveal_secret=True)\n"
        "    return answer\n"
    )
    tree = ast.parse(source)

    assert _ask_problems(asker_file, tree) == []
    assert _value_asks(asker_file, tree, frozenset()) == [(page_function, 4, True)]


@pytest.mark.parametrize("page_function", sorted(_ASKERS))
def test_the_ask_check_lets_the_approved_call_of_the_real_source_pass(page_function: str) -> None:
    asker_file, _ = _ASKERS[page_function]
    tree, _ = _copy_with(asker_file, "")

    assert _ask_problems(asker_file, tree) == []
    assert [ask[0] for ask in _value_asks(asker_file, tree, frozenset()) if ask[2]] == [
        page_function
    ]


@pytest.mark.parametrize(
    ("relative", "call"),
    [
        # The audit routes have their own ``_dispatch``: it runs an audit query.
        ("api/v1/audit.py", "_dispatch(filters, **{'operator': operator})"),
        # The Vault status page has its own ``_dispatch`` too.
        ("ui/routes/vault/status.py", "_dispatch(operator, 'c', 'op', **filters)"),
    ],
)
def test_the_ask_check_lets_another_function_with_the_name_of_the_run_function_pass(
    relative: str, call: str
) -> None:
    """The file defines its own top-level function with the name: that is the proof."""
    tree, _ = _copy_with(
        relative, f"async def _again(filters, operator):\n    return await {call}\n"
    )

    assert _ask_problems(relative, tree) == []


_ASK_BY_AN_IMPORTED_NAME: Final[str] = (
    "from .middle import _dispatch\n"
    "async def _read(filters):\n"
    "    return await _dispatch(filters, reveal_secret=True)\n"
)


def test_the_ask_check_lets_a_name_pass_that_is_imported_from_the_module_that_defines_it() -> None:
    middle = ast.parse(
        "async def _dispatch(filters, *, reveal_secret=False):\n    return filters\n"
    )

    problems = _ask_problems(
        "ui/routes/other.py", ast.parse(_ASK_BY_AN_IMPORTED_NAME), ("ui/routes/middle.py", middle)
    )

    assert problems == []


def test_the_ask_check_takes_an_import_as_proof_only_where_the_call_sees_it() -> None:
    """An import in one function is no proof for a call in another function."""
    middle = ast.parse(
        "async def _dispatch(filters, *, reveal_secret=False):\n    return filters\n"
    )
    source = (
        "async def _load(filters):\n"
        "    from .middle import _dispatch\n"
        "    return await _dispatch(filters, reveal_secret=True)\n"
        "async def _read(filters, **options):\n"
        "    return await _dispatch(filters, **options)\n"
    )

    problems = _ask_problems(
        "ui/routes/other.py", ast.parse(source), ("ui/routes/middle.py", middle)
    )

    assert problems == [_asks("ui/routes/other.py", 5)]


@pytest.mark.parametrize(
    "middle",
    [
        f"from {_VAULT_ROUTES} import _dispatch\n",  # it passes the run function on
        "from .far import _dispatch\n",  # it passes on a name from one more module
        "class Page:\n    async def _dispatch(self):\n        return None\n",  # only a method
        "",
    ],
)
def test_the_ask_check_takes_no_import_as_proof_from_a_module_that_does_not_define_the_name(
    middle: str,
) -> None:
    problems = _ask_problems(
        "ui/routes/other.py",
        ast.parse(_ASK_BY_AN_IMPORTED_NAME),
        ("ui/routes/middle.py", ast.parse(middle)),
    )

    assert problems == [_asks("ui/routes/other.py", 3)]


@pytest.mark.parametrize(
    "added",
    [
        f"from {_VAULT_ROUTES} import _dispatch\n",  # the run function comes in under the name too
        f"from {_VAULT_ROUTES} import *\n",  # a star import can bring the name
        "_dispatch = other\n",
        "def _keep(_dispatch):\n    return None\n",  # a parameter with the name
        "async def _dispatch(filters):\n    return filters\n",  # a second function with the name
    ],
)
def test_the_ask_check_takes_no_own_function_as_proof_when_the_name_has_a_second_meaning(
    added: str,
) -> None:
    source = (
        "async def _dispatch(filters, *, reveal_secret=False):\n"
        "    return filters\n"
        f"{added}"
        "async def _read(filters):\n"
        "    return await _dispatch(filters, reveal_secret=True)\n"
    )
    relative = "ui/routes/other.py"

    problems = _ask_problems(relative, ast.parse(source))

    assert _asks(relative, len(source.splitlines())) in problems


def test_the_ask_check_goes_by_the_name_also_where_a_class_has_a_method_with_it() -> None:
    """Only the bare name of the file's own top-level function is proven to be another function."""
    source = (
        "async def _dispatch(filters, *, reveal_secret=False):\n"
        "    return filters\n"
        "class Page:\n"
        "    async def _try_show(self, **options):\n"
        "        return options\n"
        "    async def read(self, client, options):\n"
        "        await _dispatch(options, reveal_secret=True)\n"
        "        await client._dispatch(options)\n"
        "        await self._try_show(**options)\n"
        "        await client._dispatch(reveal_secret=True)\n"
        "        await client._try_reveal_call()\n"
        "        return self._try_show\n"
    )
    relative = "ui/routes/other.py"

    assert _ask_problems(relative, ast.parse(source)) == [
        _asks(relative, 9, "_try_show"),
        _asks(relative, 10),
        _asks(relative, 11, "_try_reveal_call"),
        _not_a_call(relative, 12, "_try_show"),
    ]


def test_the_ask_check_lets_a_vault_read_without_a_value_pass() -> None:
    source = _IMPORT_RUN + (
        "async def _versions(operator):\n"
        "    await _dispatch(operator, 'c', 'op', '', '', '')\n"
        "    await _dispatch(operator, 'c', 'op', '', '', '', reveal_secret=False)\n"
    )

    assert _ask_problems("ui/routes/other.py", ast.parse(source)) == []


@pytest.mark.parametrize(
    "parameters",
    [
        "operator, reveal_secret=False",  # a call can set it by position
        "operator, *, reveal_secret=True",
        "operator, *, reveal_secret",
        "operator, *, reveal_secret=None",
        "operator",
        "operator, **options",
    ],
)
def test_the_ask_check_finds_a_run_function_parameter_that_is_not_keyword_only_false(
    parameters: str,
) -> None:
    source = f"async def _dispatch({parameters}):\n    return {{}}\n"

    assert _vault_run_parameter_problems(ast.parse(source)) == [
        "ui/routes/vault/routes.py:1: reveal_secret of _dispatch "
        "is not keyword-only with the default False"
    ]


@pytest.mark.parametrize(
    "source",
    [
        "async def _run(operator):\n    return {}\n",
        # A method with the short name is not the run function.
        "class Page:\n    async def _dispatch(self, *, reveal_secret=False):\n        return {}\n",
        "async def _dispatch(operator, *, reveal_secret=False):\n    return {}\n" * 2,
    ],
)
def test_the_ask_check_finds_a_vault_page_without_its_one_run_function(source: str) -> None:
    problems = _vault_run_parameter_problems(ast.parse(source))

    assert problems == ["ui/routes/vault/routes.py:0: not exactly one top-level function _dispatch"]


@pytest.mark.parametrize(
    ("page_function", "relative"),
    [
        ("_try_reveal_call", "ui/routes/operations/routes.py"),  # its own file: a second function
        ("_try_reveal_call", "ui/routes/vault/routes.py"),
        ("_try_show", "ui/routes/secret_values/routes.py"),  # its own file: a second function
        ("_try_show", "ui/routes/vault/routes.py"),
    ],
)
def test_the_ask_check_finds_a_second_caller_of_the_page_function_of_the_other_pages(
    page_function: str, relative: str
) -> None:
    home = _module_name({name: file for file, name in _PAGE_FUNCTIONS.items()}[page_function])
    tree, first = _copy_with(
        relative,
        f"from {home} import {page_function}\n"
        "async def _again(request, session, operator, form, attempt):\n"
        f"    return await {page_function}(request, session, operator, form, attempt)\n",
    )

    assert _ask_problems(relative, tree) == [_asks(relative, first + 2, page_function)]
