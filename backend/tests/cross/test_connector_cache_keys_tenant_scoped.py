# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every connector cache is keyed with the tenant.

A connector object lives for the whole process and serves every tenant. A
dict it keeps (logins, tokens, clients, connections, locks) is shared by all
tenants. A key without the tenant lets two same-named targets of two
tenants share one entry, so one tenant gets the other's login.

The test reads the source of every connector module. For each class, it
finds the dicts that ``__init__`` makes and every read or write of them
(``self._x[key]``, ``.get``, ``.pop``, ``.setdefault``). The key must come
from the tenant-unique key helpers of
:mod:`meho_backplane.connectors._shared.cache_key`, or name ``tenant_id``.
A key may come there in steps: through a local name, a function of the same
module that returns such a key, a parameter typed with that function's
return type when it is a key type the module names itself (``type PoolKey =
...``), or a loop over the keys the dict already holds. A value read from a
dict is not a key, even when the dict was read with a tenant key.

A dict that holds no data shared across tenants, or lives for one call
only, goes on :data:`EXEMPT` with the reason. An entry there that the test
no longer finds fails, so the list stays short.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable
from functools import cache
from pathlib import Path
from typing import Final, NamedTuple

import meho_backplane.connectors

CONNECTORS_DIR: Final[Path] = Path(meho_backplane.connectors.__file__).parent

#: The functions that build a tenant-unique key.
KEY_HELPERS: Final[frozenset[str]] = frozenset(
    {"target_cache_key", "target_secret_cache_key", "credential_cache_key", "target_entry_keys"}
)

#: ``(path in the connectors package, Class.attribute)`` -> why the key needs no tenant.
EXEMPT: Final[dict[tuple[str, str], str]] = {
    ("pfsense/connector.py", "PfSenseConnector._config_write_locks"): (
        "A lock per pfSense host, so two writes to one box never overlap. It "
        "holds no data; two tenants that name one host wait for each other."
    ),
    ("pfsense/redaction.py", "_Scan.open_names"): "Made for one scan of one text.",
    ("hetzner_robot/_topology.py", "_Snapshot.nodes"): "Made for one topology read.",
    ("hetzner_robot/_topology.py", "_Snapshot.edges"): "Made for one topology read.",
    ("inventory/adapter_kit.py", "InventoryBuilder.omitted_items"): "Made for one inventory.",
    ("inventory/contracts.py", "IdentityIndex._position"): "Made for one inventory.",
    ("inventory/contracts.py", "IdentityIndex._parent"): "Made for one inventory.",
    ("inventory/contracts.py", "IdentityIndex._holder"): "Made for one inventory.",
    ("inventory/contracts.py", "IdentityIndex._linked_by"): "Made for one inventory.",
}

_MAPPING_METHODS: Final[frozenset[str]] = frozenset({"get", "pop", "setdefault"})
_VALUE_METHODS: Final[frozenset[str]] = _MAPPING_METHODS | {"values", "items"}
_COPY_CALLS: Final[frozenset[str]] = frozenset({"list", "tuple", "set", "sorted"})
_DICT_CALLS: Final[frozenset[str]] = frozenset({"dict", "OrderedDict", "defaultdict"})

_Function = ast.FunctionDef | ast.AsyncFunctionDef


class Unscoped(NamedTuple):
    """One read or write of a cache whose key does not name the tenant."""

    path: str
    cache: str
    line: int
    key: str

    def sentence(self) -> str:
        return (
            f"{self.path}:{self.line}: {self.cache}[{self.key}] has no tenant in its key. "
            "Build the key with target_cache_key, target_secret_cache_key or "
            "credential_cache_key, or put the cache on EXEMPT with the reason."
        )


def _call_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            return node.func.attr
    return None


def _self_attr(node: ast.AST) -> str | None:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.attr if node.value.id == "self" else None
    return None


def _cache_attrs(cls: ast.ClassDef) -> set[str]:
    """The attributes ``__init__`` sets to a new dict."""
    found: set[str] = set()
    for init in cls.body:
        if not isinstance(init, _Function) or init.name != "__init__":
            continue
        for node in ast.walk(init):
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            else:
                continue
            if isinstance(value, ast.Dict) or _call_name(value) in _DICT_CALLS:
                found.update(name for t in targets if (name := _self_attr(t)) is not None)
    return found


class _Module:
    """The tenant-key functions and key types of one module."""

    def __init__(self, tree: ast.Module) -> None:
        self.functions: dict[str, list[_Function]] = {}
        for node in ast.walk(tree):
            if isinstance(node, _Function):
                self.functions.setdefault(node.name, []).append(node)
        self.key_functions: set[str] = set(KEY_HELPERS)
        self.key_types: set[str] = set()
        aliases = _type_aliases(tree)
        changed = True
        while changed:
            changed = False
            for name, functions in self.functions.items():
                if name not in self.key_functions and any(map(self._returns_a_key, functions)):
                    self.key_functions.add(name)
                    changed = True
        #: The return types of the key functions that the module names itself.
        #: ``str`` or ``dict[str, Any]`` is no key type: a host name is a ``str`` too.
        self.key_types = {
            function.returns.id
            for name in self.key_functions & set(self.functions)
            for function in self.functions[name]
            if isinstance(function.returns, ast.Name) and function.returns.id in aliases
        }

    def _returns_a_key(self, function: _Function) -> bool:
        returns = [n.value for n in ast.walk(function) if isinstance(n, ast.Return) and n.value]
        names = self.key_names(function)
        return bool(returns) and all(self.has_tenant(value, names) for value in returns)

    def has_tenant(self, expr: ast.AST, names: set[str]) -> bool:
        """True when *expr* is built from a tenant key, ``tenant_id`` or a name in *names*."""
        for node in _walk_keys(expr):
            if _call_name(node) in self.key_functions:
                return True
            if isinstance(node, ast.Attribute) and node.attr == "tenant_id":
                return True
            if isinstance(node, ast.Name) and node.id in names:
                return True
        return False

    def key_names(self, function: _Function, caches: Iterable[str] = ()) -> set[str]:
        """The local names of *function* that hold a tenant key."""
        args = function.args
        names = {
            arg.arg
            for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)
            if arg.annotation is not None and ast.unparse(arg.annotation) in self.key_types
        }
        own = set(caches)
        changed = True
        while changed:
            changed = False
            for node in ast.walk(function):
                for target, value in _bindings(node):
                    if not isinstance(target, ast.Name) or target.id in names:
                        continue
                    if self.has_tenant(value, names) or _reads_own_keys(value, node, own):
                        names.add(target.id)
                        changed = True
        return names


def _type_aliases(tree: ast.Module) -> set[str]:
    """The type names the module sets at its top.

    ``type X = ...``, ``X: TypeAlias = ...`` and ``X = tuple[...]``.
    """
    found: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.TypeAlias) and isinstance(node.name, ast.Name):
            found.add(node.name.id)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and ast.unparse(node.annotation) in {"TypeAlias", "typing.TypeAlias"}
        ):
            found.add(node.target.id)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Subscript):
            found.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return found


def _reads_a_value(node: ast.AST) -> bool:
    """True for a read of a stored value: ``self._x[k]``, ``.get(k)``, ``.values()``."""
    if isinstance(node, ast.Subscript):
        return _self_attr(node.value) is not None
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _VALUE_METHODS
        and _self_attr(node.func.value) is not None
    )


def _walk_keys(expr: ast.AST) -> Iterable[ast.AST]:
    """Like :func:`ast.walk`, but not into a read of a stored value: it gives a value, not a key."""
    todo = [expr]
    while todo:
        node = todo.pop()
        if _reads_a_value(node):
            continue
        yield node
        todo.extend(ast.iter_child_nodes(node))


def _bindings(node: ast.AST) -> list[tuple[ast.expr, ast.expr]]:
    if isinstance(node, ast.Assign):
        return [(target, node.value) for target in node.targets]
    if isinstance(node, ast.AnnAssign | ast.NamedExpr) and node.value is not None:
        return [(node.target, node.value)]
    if isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
        return [(node.target, node.iter)]
    return []


def _reads_own_keys(value: ast.expr, node: ast.AST, caches: set[str]) -> bool:
    """True for a loop over the keys a cache already holds (``for key in self._x``)."""
    if not isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
        return False
    while isinstance(value, ast.Call) and _call_name(value) in _COPY_CALLS and len(value.args) == 1:
        value = value.args[0]
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute):
        if value.func.attr != "keys" or value.args:
            return False
        value = value.func.value
    return _self_attr(value) in caches


def _cache_uses(function: _Function, caches: set[str]) -> list[tuple[str, ast.expr, int]]:
    """``(attribute, key, line)`` for every read or write of a cache in *function*."""
    uses: list[tuple[str, ast.expr, int]] = []
    for node in ast.walk(function):
        if isinstance(node, ast.Subscript):
            holder, key = node.value, node.slice
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _MAPPING_METHODS
            and node.args
        ):
            holder, key = node.func.value, node.args[0]
        else:
            continue
        attr = _self_attr(holder)
        if attr in caches:
            uses.append((attr, key, node.lineno))
    return uses


def unscoped_cache_uses(source: str, path: str) -> list[Unscoped]:
    """Every read or write of a cache in *source* whose key does not name the tenant."""
    tree = ast.parse(source)
    module = _Module(tree)
    found: list[Unscoped] = []
    for cls in (node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)):
        caches = _cache_attrs(cls)
        if not caches:
            continue
        for function in cls.body:
            if not isinstance(function, _Function) or function.name == "__init__":
                continue
            names = module.key_names(function, caches)
            for attr, key, line in _cache_uses(function, caches):
                if not module.has_tenant(key, names):
                    found.append(Unscoped(path, f"{cls.name}.{attr}", line, ast.unparse(key)))
    return found


@cache
def _tree_findings() -> tuple[Unscoped, ...]:
    found: list[Unscoped] = []
    for file in sorted(CONNECTORS_DIR.rglob("*.py")):
        path = file.relative_to(CONNECTORS_DIR).as_posix()
        found += unscoped_cache_uses(file.read_text(encoding="utf-8"), path)
    return tuple(found)


# --- The connectors of the tree ----------------------------------------------


def test_every_connector_cache_key_names_the_tenant() -> None:
    problems = [f.sentence() for f in _tree_findings() if (f.path, f.cache) not in EXEMPT]
    assert problems == []


def test_each_exempt_cache_is_still_there() -> None:
    """An entry on EXEMPT that the test no longer finds is gone; take it off the list."""
    found = {(f.path, f.cache) for f in _tree_findings()}
    assert sorted(set(EXEMPT) - found) == []


def test_the_check_reads_the_caches_of_the_tree() -> None:
    """Not empty: the check finds the known caches and their tenant keys."""
    source = (CONNECTORS_DIR / "adapters" / "ssh.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    ssh = next(
        n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "SshConnector"
    )
    assert "_connections" in _cache_attrs(ssh)
    assert unscoped_cache_uses(source, "adapters/ssh.py") == []


# --- The test fails on a cache keyed without the tenant ----------------------

_DUMMY = """
from meho_backplane.connectors._shared.cache_key import credential_cache_key, target_cache_key

type DummyKey = tuple[str, str]


def _key(target) -> DummyKey:
    return target_cache_key(target)


class DummyConnector:
    def __init__(self) -> None:
        self._tokens: dict[str, str] = {}
        self._clients = dict()
        self._sessions = {}

    def token(self, target) -> str | None:
        return self._tokens.get(target.name)

    def store(self, target, token: str) -> None:
        self._tokens[f"{target.host}:{target.port}"] = token

    def client(self, target):
        key = credential_cache_key(target)
        return self._clients.setdefault(key, object())

    def session(self, target):
        return self._sessions.get(_key(target))

    def by_key(self, key: DummyKey):
        return self._sessions.pop(key, None)

    def by_tenant(self, target):
        return self._sessions[(str(target.tenant_id), target.name)]

    def forget(self, target) -> None:
        for key in [k for k in self._sessions if k[:2] == target_cache_key(target)]:
            del self._sessions[key]

    def forget_all(self) -> None:
        for key in list(self._sessions.keys()):
            del self._sessions[key]
"""


def test_a_dummy_cache_keyed_by_name_or_host_fails() -> None:
    found = unscoped_cache_uses(_DUMMY, "dummy/connector.py")
    assert [(f.cache, f.key) for f in found] == [
        ("DummyConnector._tokens", "target.name"),
        ("DummyConnector._tokens", "f'{target.host}:{target.port}'"),
    ]
    assert (
        found[0]
        .sentence()
        .startswith(
            "dummy/connector.py:18: DummyConnector._tokens[target.name] has no tenant in its key."
        )
    )


def test_a_tenant_key_in_steps_passes() -> None:
    """A local name, a key function, a typed parameter, ``tenant_id`` and own keys all pass."""
    found = unscoped_cache_uses(_DUMMY, "dummy/connector.py")
    assert {f.cache for f in found} == {"DummyConnector._tokens"}


def test_a_dict_made_outside_init_is_not_a_cache() -> None:
    source = (
        "class Reader:\n"
        "    def read(self, rows):\n"
        "        seen = {}\n"
        "        for row in rows:\n"
        "            seen[row.name] = row\n"
        "        return seen\n"
    )
    assert unscoped_cache_uses(source, "x.py") == []


def test_a_module_with_no_class_has_no_findings() -> None:
    assert unscoped_cache_uses("", "empty.py") == []
    assert unscoped_cache_uses("CACHE = {}\n", "plain.py") == []


_LEAKS = """
from meho_backplane.connectors._shared.cache_key import target_cache_key


def _label(target) -> str:
    return f"{target.tenant_id}:{target.name}"


class LeakyConnector:
    def __init__(self) -> None:
        self._sessions = {}
        self._tokens = {}

    def by_host(self, host: str):
        return self._tokens[host]

    def by_stored_value(self, target):
        session = self._sessions.get(target_cache_key(target))
        return self._tokens[session.host]

    def by_stored_values(self) -> None:
        for session in self._sessions.values():
            self._tokens.pop(session.host, None)
"""


def test_a_plain_type_a_stored_value_or_a_values_loop_is_no_tenant_key() -> None:
    """``host: str`` is no key, even when a key function of the module returns ``str``.

    A value read from a cache with a tenant key, and a value of a ``.values()``
    loop, are stored values, not keys.
    """
    found = unscoped_cache_uses(_LEAKS, "leaky/connector.py")
    assert [(f.cache, f.key) for f in found] == [
        ("LeakyConnector._tokens", "host"),
        ("LeakyConnector._tokens", "session.host"),
        ("LeakyConnector._tokens", "session.host"),
    ]
