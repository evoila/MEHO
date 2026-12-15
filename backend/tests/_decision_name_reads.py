# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Find the places where a module reads a name to decide.

The policy model (``docs/decisions/2026-11-29-policy-model.md``, decision
1, "The double check") says: nothing is guessed from a name or an HTTP
verb. :func:`name_reads` reads the source of one module with :mod:`ast`
and returns every place that breaks one of the five rules below. A comment
or a docstring is not code, so it never counts.

It finds a read that stands in the module itself. It does not follow a
call into another module, and it knows an op id by its name: ``op_id``, a
name that ends in ``_op_id``, a value read under such a key
(``row["op_id"]``, ``row.get("op_id")``, ``getattr(row, "op_id")``), or a
name that was set from one. A name that was set from a regex function
(``find = re.search``) is a regex function in the same way.

A name counts where Python binds it. An import under another name
(``from fnmatch import fnmatchcase as matches``) and a name that was set
from an op id or from a regex function count in the function that holds
them, and in the functions inside it. A parameter or a local name with the
same name hides them. The names of the lists and of the matchers themselves
count everywhere.

Python reads some parts of a function, a class and a comprehension with the
names around it: the default values, the decorators and the annotations of
a function, the bases of a class, and the first iterable of a comprehension.
The scanner reads them the same way. A default value sets its parameter:
with an op id as the default value, the parameter is an op id.

Each read carries its expression (:attr:`NameRead.code`), so an allowed
case can name the one expression it is for. The expression is the
comparison around the read. With no comparison it is the call around the
read, and with no call it is the read alone. ``and``, ``or``,
``if ... else``, a comprehension and a lambda end the search. An import is
one line for each imported name. Each read also carries the place of its
expression (:attr:`NameRead.place`), so a second use of the same expression
in one function is a place of its own.

``tests/test_decisions_read_no_names.py`` runs it over the modules that
decide "run, wait or refuse".
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Final

from meho_backplane import delete_names
from meho_backplane.broadcast import events
from tests import _write_words
from tests._source_reads import ScopeReader

#: The op id is matched against a pattern, or a part of it is cut out.
NAME_PATTERN: Final = "name-pattern"
#: An HTTP verb is read: from an op id (``GET:``) or from the stored method.
HTTP_VERB: Final = "http-verb"
#: A list of names is imported or read.
NAME_LIST: Final = "name-list"
#: A function that guesses a class from an op id is imported or read.
GUESSED_CLASS: Final = "guessed-class"
#: The old mark ``hard_to_undo`` is read.
HARD_TO_UNDO: Final = "hard-to-undo"

#: What each rule forbids, in the words of the failure message.
RULE_TEXT: Final[dict[str, str]] = {
    NAME_PATTERN: (
        "a decision matches no op id against a pattern, a name start, a name "
        "ending or another part of the name"
    ),
    HTTP_VERB: "a decision reads no HTTP verb, from an op id or from the stored method",
    NAME_LIST: "a decision imports and reads no list of names",
    GUESSED_CLASS: (
        "a decision does not read resolve_op_class, classify_op or "
        "resolve_operation_op_class: they guess a class from the name of an operation"
    ),
    HARD_TO_UNDO: "a decision does not read hard_to_undo",
}

ALL_RULES: Final[frozenset[str]] = frozenset(RULE_TEXT)

#: Modules that hold lists of names: the delete names, and the write words
#: that only tests read.
NAME_LIST_MODULES: Final[frozenset[str]] = frozenset(
    module.__name__.rpartition(".")[2] for module in (delete_names, _write_words)
)

#: The lists of names, and the functions that read an op id with them: every
#: public name of the delete names module and of the write words module, and
#: the lists of name endings that the class guess uses.
NAME_LIST_NAMES: Final[frozenset[str]] = (
    frozenset(delete_names.__all__)
    | frozenset(_write_words.__all__)
    | frozenset(name for name in vars(events) if name.endswith("_SUFFIXES"))
)

#: The functions that guess a class from an op id.
GUESSING_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        events.classify_op.__name__,
        events.resolve_op_class.__name__,
        events.resolve_operation_op_class.__name__,
    }
)

_HTTP_VERBS: Final[tuple[str, ...]] = (
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
)
_VERB_AT_START: Final[re.Pattern[str]] = re.compile(rf"(?:{'|'.join(_HTTP_VERBS)}):")
#: A whole op id of an imported operation: a verb, a colon and a path, with
#: no pattern sign in it.
_WHOLE_VERB_OP_ID: Final[re.Pattern[str]] = re.compile(
    rf"(?:{'|'.join(_HTTP_VERBS)}):/[^*?\[\]\s]*"
)
_METHOD_FIELDS: Final[frozenset[str]] = frozenset({"method", "http_method"})

_OP_ID_NAME: Final[re.Pattern[str]] = re.compile(r"(?:\w*_)?op_id|operation_id")
_GLOB_MODULE: Final = "fnmatch"
_GLOB_CALLS: Final[frozenset[str]] = frozenset({"fnmatch", "fnmatchcase"})
_GLOB_NAMES: Final[frozenset[str]] = _GLOB_CALLS | {_GLOB_MODULE}
_REGEX_MODULE: Final = "re"
_NAME_PART_CALLS: Final[frozenset[str]] = frozenset(
    {
        "endswith",
        "find",
        "index",
        "partition",
        "removeprefix",
        "removesuffix",
        "rfind",
        "rindex",
        "rpartition",
        "rsplit",
        "split",
        "startswith",
    }
)
_REGEX_CALLS: Final[frozenset[str]] = frozenset(
    {"findall", "finditer", "fullmatch", "match", "search", "split", "sub", "subn"}
)
_SAME_TEXT_CALLS: Final[frozenset[str]] = frozenset(
    {"casefold", "lower", "lstrip", "rstrip", "strip", "upper"}
)
#: What a name of a scope can stand for.
_OP_ID: Final = "op-id"
_LIST: Final = "list"
_GUESS: Final = "guess"
_GLOB: Final = "glob"
_REGEX: Final = "regex"
_KINDS: Final = (_OP_ID, _LIST, _GUESS, _GLOB, _REGEX)

_Function = ast.FunctionDef | ast.AsyncFunctionDef
_COMPREHENSIONS: Final = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
#: The nodes that have names of their own.
_SCOPES: Final = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Lambda,
    *_COMPREHENSIONS,
)
#: The nodes that bind the name in their field ``name``.
_NAMED: Final = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.ExceptHandler,
    ast.MatchAs,
    ast.MatchStar,
)


@dataclass(frozen=True)
class NameRead:
    """One place where a module reads a name."""

    module: str
    line: int
    function: str
    rule: str
    what: str
    #: The expression of the read, as :func:`ast.unparse` writes it.
    code: str
    #: The line and the column where the expression starts.
    place: tuple[int, int]

    def message(self) -> str:
        """Return the failure line: the module, the line and the rule it breaks."""
        return (
            f"{self.module}:{self.line} in {self.function}: {self.what}, in "
            f"`{self.code}`. Rule {self.rule!r}: {RULE_TEXT[self.rule]}."
        )


def _called_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _is_text(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _is_op_id_key(node: ast.expr) -> bool:
    """Return whether *node* is the text of a key that holds an op id, such as ``"op_id"``."""
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and bool(_OP_ID_NAME.fullmatch(node.value))
    )


def _whole_op_id_keys(key: ast.expr) -> list[ast.expr]:
    """Return the texts in the lookup key *key* that are a whole op id with a verb."""
    parts = key.elts if isinstance(key, ast.Tuple) else [key]
    return [
        part
        for part in parts
        if isinstance(part, ast.Constant)
        and isinstance(part.value, str)
        and _WHOLE_VERB_OP_ID.fullmatch(part.value)
    ]


def _own_nodes(parts: Iterable[ast.AST]) -> Iterator[ast.AST]:
    """Yield *parts* and the nodes in them, without the nodes of a scope inside them."""
    todo = list(parts)
    while todo:
        node = todo.pop()
        yield node
        if not isinstance(node, _SCOPES):
            todo.extend(ast.iter_child_nodes(node))


def _local_name(alias: ast.alias, node: ast.Import | ast.ImportFrom) -> str:
    if alias.asname:
        return alias.asname
    return alias.name if isinstance(node, ast.ImportFrom) else alias.name.split(".")[0]


def _split(scope: ast.AST) -> tuple[list[ast.AST], list[ast.AST]]:
    """Return the parts of *scope* that Python reads with the names around it, and its own parts.

    The first list holds the default values, the decorators and the
    annotations of a function, the bases of a class, and the first iterable
    of a comprehension.
    """
    if isinstance(scope, _Function):
        returns = [scope.returns] if scope.returns else []
        return [*scope.decorator_list, scope.args, *returns], [*scope.type_params, *scope.body]
    if isinstance(scope, ast.Lambda):
        return [scope.args], [scope.body]
    if isinstance(scope, ast.ClassDef):
        outside = [*scope.decorator_list, *scope.bases, *scope.keywords]
        return outside, [*scope.type_params, *scope.body]
    assert isinstance(scope, _COMPREHENSIONS)
    first, *others = scope.generators
    results = [scope.key, scope.value] if isinstance(scope, ast.DictComp) else [scope.elt]
    return [first.iter], [first.target, *first.ifs, *others, *results]


def _parameters(scope: ast.AST) -> list[ast.arg]:
    """Return the parameters of the function or the lambda *scope*."""
    if not isinstance(scope, _Function | ast.Lambda):
        return []
    args = scope.args
    extra = [arg for arg in (args.vararg, args.kwarg) if arg is not None]
    return [*args.posonlyargs, *args.args, *args.kwonlyargs, *extra]


def _defaults(scope: ast.AST) -> Iterator[tuple[str, ast.expr]]:
    """Yield each parameter of *scope* that has a default value, with that value."""
    if not isinstance(scope, _Function | ast.Lambda):
        return
    args = scope.args
    positional = [*args.posonlyargs, *args.args]
    last = positional[len(positional) - len(args.defaults) :]
    yield from ((arg.arg, value) for arg, value in zip(last, args.defaults, strict=True))
    for arg, default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
        if default is not None:
            yield arg.arg, default


def _bound_names(scope: ast.AST) -> set[str]:
    """Return the names that *scope* binds itself: they hide the same names around it."""
    bound = {arg.arg for arg in _parameters(scope)}
    for node in _own_nodes(_split(scope)[1]):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            bound.add(node.id)
        elif isinstance(node, _NAMED) and node.name:
            bound.add(node.name)
        elif isinstance(node, ast.Import | ast.ImportFrom):
            bound.update(_local_name(alias, node) for alias in node.names)
    return bound


def _import_kind(node: ast.Import | ast.ImportFrom, alias: ast.alias) -> str | None:
    """Return what the name that *alias* imports stands for, or ``None``."""
    if isinstance(node, ast.Import):
        if NAME_LIST_MODULES.intersection(alias.name.split(".")):
            return _LIST
        return _GLOB if alias.name == _GLOB_MODULE else None
    if alias.name in GUESSING_FUNCTIONS:
        return _GUESS
    from_name_list = bool(NAME_LIST_MODULES.intersection((node.module or "").split(".")))
    if from_name_list or alias.name in NAME_LIST_MODULES | NAME_LIST_NAMES:
        return _LIST
    if node.module == _GLOB_MODULE:
        return _GLOB
    if node.module == _REGEX_MODULE and alias.name in _REGEX_CALLS:
        return _REGEX
    return None


@dataclass
class _Known:
    """What the names of one Python scope stand for."""

    names: dict[str, set[str]]
    of_class: bool = False


# ast.NodeVisitor is named too, so the linter knows the visit_ methods.
class _Scanner(ScopeReader, ast.NodeVisitor):
    def __init__(self, module: str, rules: frozenset[str]) -> None:
        super().__init__()
        self.reads: list[NameRead] = []
        self._module = module
        self._rules = rules
        self._lookup_keys: set[int] = set()
        self._known: list[_Known] = [_Known({kind: set() for kind in _KINDS})]

    def _names(self, kind: str) -> set[str]:
        return self._known[-1].names[kind]

    def _learn_imports(self, parts: list[ast.AST]) -> None:
        """Learn the imports in *parts* before the code is read: Python binds them for all of it."""
        for node in _own_nodes(parts):
            if isinstance(node, ast.Import | ast.ImportFrom):
                for alias in node.names:
                    kind = _import_kind(node, alias)
                    if kind is not None:
                        self._names(kind).add(_local_name(alias, node))

    def _set_to(self, value: ast.expr) -> str | None:
        """Return what a name stands for after it is set to *value*, or ``None``.

        An op id and a regex function are followed. A list of names, a
        matcher and a guessing function are not: the read that sets the
        name is a read of its own.
        """
        if self._is_op_id(value):
            return _OP_ID
        if isinstance(value, ast.Name) and value.id in self._names(_REGEX):
            return _REGEX
        if isinstance(value, ast.Attribute) and value.attr in _REGEX_CALLS:
            return _REGEX
        return None

    def read_scope(self, node: ast.AST) -> None:
        """Read the scope *node*.

        First the parts that Python reads with the names around it. Then
        its own parts with its own names: the names it binds hide the ones
        around it, and a default value sets its parameter.
        """
        outside, own = _split(node)
        for part in outside:
            self.visit(part)
        set_by_default = [(name, self._set_to(value)) for name, value in _defaults(node)]
        around = next(known for known in reversed(self._known) if not known.of_class)
        bound = _bound_names(node)
        names = {kind: around.names[kind] - bound for kind in _KINDS}
        for name, kind in set_by_default:
            if kind is not None:
                names[kind].add(name)
        self._known.append(_Known(names, isinstance(node, ast.ClassDef)))
        self._learn_imports(own)
        for part in own:
            self.visit(part)
        self._known.pop()

    def visit_Module(self, node: ast.Module) -> None:
        self._learn_imports(list(node.body))
        self.generic_visit(node)

    def _add(self, node: ast.AST, rule: str, what: str, code: str | None = None) -> None:
        """Add a read at *node*. With *code*, *node* is the expression of the read itself."""
        if rule not in self._rules:
            return
        expression = self.expression() if code is None else node
        self.reads.append(
            NameRead(
                self._module,
                getattr(node, "lineno", 0),
                self.function(),
                rule,
                what,
                ast.unparse(expression) if code is None else code,
                (getattr(expression, "lineno", 0), getattr(expression, "col_offset", 0)),
            )
        )

    def _is_op_id(self, node: ast.expr) -> bool:
        """Return whether *node* is an op id, also after ``str()``, ``or`` or ``.strip()``."""
        if isinstance(node, ast.Name):
            return bool(_OP_ID_NAME.fullmatch(node.id)) or node.id in self._names(_OP_ID)
        if isinstance(node, ast.Attribute):
            return bool(_OP_ID_NAME.fullmatch(node.attr))
        if isinstance(node, ast.BoolOp):
            return any(self._is_op_id(value) for value in node.values)
        if isinstance(node, ast.IfExp):
            return self._is_op_id(node.body) or self._is_op_id(node.orelse)
        if isinstance(node, ast.Subscript):
            return self._is_op_id(node.value) or _is_op_id_key(node.slice)
        if isinstance(node, ast.Call):
            return self._is_op_id_call(node)
        return False

    def _is_op_id_call(self, node: ast.Call) -> bool:
        func = node.func
        if isinstance(func, ast.Name):
            if func.id == "str" and node.args:
                return self._is_op_id(node.args[0])
            return func.id == "getattr" and len(node.args) > 1 and _is_op_id_key(node.args[1])
        if isinstance(func, ast.Attribute):
            if func.attr in _SAME_TEXT_CALLS:
                return self._is_op_id(func.value)
            return func.attr == "get" and bool(node.args) and _is_op_id_key(node.args[0])
        return False

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self.read_scope(node)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self.read_scope(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self.read_scope(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self.read_scope(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self.read_scope(node)

    def visit_Expr(self, node: ast.Expr) -> None:
        if not _is_text(node.value):
            self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if _import_kind(node, alias) == _LIST:
                code = ast.unparse(ast.Import(names=[alias]))
                self._add(node, NAME_LIST, f"imports the name list module {alias.name}", code)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            kind = _import_kind(node, alias)
            code = ast.unparse(ast.ImportFrom(module=node.module, names=[alias], level=node.level))
            if kind == _GUESS:
                self._add(node, GUESSED_CLASS, f"imports {alias.name}", code)
            elif kind == _LIST:
                self._add(node, NAME_LIST, f"imports {alias.name} from {node.module}", code)

    def _remember(self, target: ast.expr, value: ast.expr | None) -> None:
        kind = None if value is None else self._set_to(value)
        if kind is not None and isinstance(target, ast.Name):
            self._names(kind).add(target.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._remember(target, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._remember(node.target, node.value)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if not isinstance(node.ctx, ast.Load):
            return
        if node.id in NAME_LIST_NAMES or node.id in self._names(_LIST):
            self._add(node, NAME_LIST, f"reads the name list {node.id}")
        elif node.id in GUESSING_FUNCTIONS or node.id in self._names(_GUESS):
            self._add(node, GUESSED_CLASS, f"reads {node.id}")
        elif self._is_glob_name(node.id) and not self._is_glob_attribute(self.path[-2]):
            self._add(node, NAME_PATTERN, f"reads the pattern matcher {node.id}")
        elif node.id == "hard_to_undo":
            self._add(node, HARD_TO_UNDO, "reads hard_to_undo")

    def _is_glob_name(self, name: str) -> bool:
        return name in _GLOB_NAMES or name in self._names(_GLOB)

    @staticmethod
    def _is_glob_attribute(node: ast.AST) -> bool:
        return isinstance(node, ast.Attribute) and node.attr in _GLOB_CALLS

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, ast.Load):
            if node.attr in GUESSING_FUNCTIONS:
                self._add(node, GUESSED_CLASS, f"reads {node.attr}")
            elif node.attr in _GLOB_CALLS:
                self._add(node, NAME_PATTERN, f"reads the pattern matcher {node.attr}")
            elif node.attr == "hard_to_undo":
                self._add(node, HARD_TO_UNDO, "reads the field hard_to_undo")
            elif node.attr in _METHOD_FIELDS:
                self._add(node, HTTP_VERB, f"reads the HTTP verb field .{node.attr}")
            elif node.attr in NAME_LIST_NAMES:
                self._add(node, NAME_LIST, f"reads the name list {node.attr}")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if not isinstance(node.value, str) or id(node) in self._lookup_keys:
            return
        if _VERB_AT_START.match(node.value):
            self._add(node, HTTP_VERB, f"the text {node.value!r} starts with an HTTP verb")
        elif node.value in _HTTP_VERBS:
            self._add(node, HTTP_VERB, f"the text {node.value!r} is an HTTP verb")
        elif node.value == "hard_to_undo":
            self._add(node, HARD_TO_UNDO, "reads hard_to_undo by its name")

    def _reads_op_id_text(self, node: ast.Call) -> bool:
        """Return whether a text method such as ``.endswith()`` is called on an op id."""
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr not in _NAME_PART_CALLS:
            return False
        if isinstance(func.value, ast.Name) and func.value.id == "str" and node.args:
            return self._is_op_id(node.args[0])
        return self._is_op_id(func.value)

    def _is_regex_call(self, node: ast.Call) -> bool:
        func = node.func
        if isinstance(func, ast.Name):
            return func.id in self._names(_REGEX)
        return isinstance(func, ast.Attribute) and func.attr in _REGEX_CALLS

    def visit_Call(self, node: ast.Call) -> None:
        called = _called_name(node.func)
        values = [*node.args, *(keyword.value for keyword in node.keywords)]
        if self._reads_op_id_text(node):
            self._add(node, NAME_PATTERN, f"calls .{called}() on an op id")
        elif self._is_regex_call(node) and any(self._is_op_id(value) for value in values):
            self._add(node, NAME_PATTERN, f"calls {called}() with an op id")
        if isinstance(node.func, ast.Attribute) and called == "get" and node.args:
            self._lookup_keys.update(id(key) for key in _whole_op_id_keys(node.args[0]))
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        left = node.left
        for operator, right in zip(node.ops, node.comparators, strict=True):
            inside = isinstance(operator, ast.In | ast.NotIn)
            if inside and _is_text(left) and self._is_op_id(right):
                self._add(node, NAME_PATTERN, "looks for a text inside an op id")
            left = right
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.slice, ast.Slice) and self._is_op_id(node.value):
            self._add(node, NAME_PATTERN, "cuts a part out of an op id")
        self._lookup_keys.update(id(key) for key in _whole_op_id_keys(node.slice))
        self.generic_visit(node)


def name_reads(source: str, module: str, rules: frozenset[str] = ALL_RULES) -> tuple[NameRead, ...]:
    """Return every place in *source* that breaks one of *rules*, in line order.

    *module* is the path the failure message names. A source that Python
    cannot parse raises :class:`SyntaxError`: an unread module must never
    look like a clean one.
    """
    scanner = _Scanner(module, rules)
    scanner.visit(ast.parse(source, filename=module))
    return tuple(sorted(scanner.reads, key=lambda read: (read.line, read.rule, read.what)))
