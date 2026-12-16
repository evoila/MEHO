# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every module of ``policy/`` is used by the running app.

The guard starts at ``meho_backplane/main.py`` and at the modules that the
app loads by name at the start (every connector package, see
``connectors/registry.py``, and every module of ``mcp/tools/`` and
``mcp/resources/``, see ``mcp/registry.py``). It follows every import of
``meho_backplane`` code, also an import inside a function. Each module of
``src/meho_backplane/policy/`` must be found on that walk. A module that
only tests or other unused modules import is dead code, and the guard fails.

The old policy evaluator (``evaluate``, ``approve``, ``floors`` and
``shadow``) was such a group: the modules imported each other, and no other
code imported them.
"""

from __future__ import annotations

import ast
from pathlib import Path

import meho_backplane

_SRC = Path(meho_backplane.__file__).resolve().parent
_PACKAGE = meho_backplane.__name__


def _file_of(dotted: str) -> Path | None:
    """The file of the module or package *dotted*, or ``None`` for a name in a module."""
    parts = dotted.split(".")[1:]
    for path in (_SRC.joinpath(*parts).with_suffix(".py"), _SRC.joinpath(*parts, "__init__.py")):
        if path.is_file():
            return path
    return None


def _imported_files(source: str, package: list[str]) -> set[Path]:
    """The ``meho_backplane`` files that *source*, a module of *package*, imports.

    A package counts too: an import of ``a.b.c`` runs ``a/b/__init__.py``.
    """
    names: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                kept = package[: len(package) - node.level + 1]
                base = ".".join([*kept, node.module] if node.module else kept)
            else:
                base = node.module or ""
            names.append(base)
            names.extend(f"{base}.{alias.name}" for alias in node.names)
    found: set[Path] = set()
    for name in names:
        bits = name.split(".")
        if bits[0] != _PACKAGE:
            continue
        for end in range(2, len(bits) + 1):
            file = _file_of(".".join(bits[:end]))
            if file is not None:
                found.add(file)
    return found


def _loaded_by_name() -> list[Path]:
    """The modules that the app loads by name at the start, not with an import line."""
    connectors = sorted(_SRC.glob("connectors/*/__init__.py"))
    mcp = sorted(path for part in ("tools", "resources") for path in _SRC.glob(f"mcp/{part}/*.py"))
    return [*connectors, *mcp]


def _used_by_the_app() -> set[Path]:
    waiting = [_SRC / "main.py", *_loaded_by_name()]
    seen = set(waiting)
    while waiting:
        path = waiting.pop()
        package = list(path.relative_to(_SRC.parent).with_suffix("").parts[:-1])
        for file in _imported_files(path.read_text(encoding="utf-8"), package):
            if file not in seen:
                seen.add(file)
                waiting.append(file)
    return seen


def test_every_policy_module_is_used_by_the_app() -> None:
    used = _used_by_the_app()
    unused = sorted(
        path.name for path in (_SRC / "policy").glob("*.py") if path.resolve() not in used
    )
    assert unused == [], (
        f"policy modules that the app never imports: {unused}. "
        "Remove them, or import them from the code that needs them."
    )


def test_the_walk_starts_at_the_modules_loaded_by_name() -> None:
    """A connector package and an MCP tool module count, though no import line names them."""
    used = _used_by_the_app()
    assert set(_loaded_by_name()) <= used
    assert _SRC / "connectors" / "policy" / "__init__.py" in used
    assert any(path.parent == _SRC / "mcp" / "tools" for path in used)


def test_the_walk_finds_a_relative_import_inside_a_function() -> None:
    """A late, relative import counts, as the old evaluator used one."""
    source = "def late():\n    from .limits import agent_limit\n"
    found = _imported_files(source, [_PACKAGE, "policy"])
    assert found == {_SRC / "policy" / "__init__.py", _SRC / "policy" / "limits.py"}
