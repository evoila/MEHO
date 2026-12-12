# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read the source of one module and know where each node stands.

The guard tests that read source with :mod:`ast` share this reader
(``tests/_decision_name_reads.py`` and ``tests/_tenant_role_reads.py``).
:class:`ScopeReader` walks one module. At every node it knows:

* the function the node is in (:meth:`ScopeReader.function`): the names of
  the classes and functions around it, joined with a dot, or
  :data:`MODULE_SCOPE` for code that is in no function;
* the nodes around it, from the module down to the node itself
  (:attr:`ScopeReader.path`);
* the expression the node is part of (:meth:`ScopeReader.expression`).

A docstring is text, not code, so its words are never a read: :mod:`ast`
gives a comment no node at all, and a text gives no name node.
"""

from __future__ import annotations

import ast
from typing import Final

#: The scope name of code that is in no function.
MODULE_SCOPE: Final = "<module>"

#: Where the search for the expression of a read ends.
_EXPRESSION_ENDS: Final = (
    ast.BoolOp,
    ast.IfExp,
    ast.Lambda,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)


class ScopeReader(ast.NodeVisitor):
    """Walk one module; a subclass adds the ``visit_`` methods for what it looks for."""

    def __init__(self) -> None:
        #: The nodes around the node that is being read, the node itself last.
        self.path: list[ast.AST] = []
        self._scope: list[str] = []

    def visit(self, node: ast.AST) -> None:
        self.path.append(node)
        try:
            super().visit(node)
        finally:
            self.path.pop()

    def function(self) -> str:
        """Return the function that is being read, or :data:`MODULE_SCOPE`."""
        return ".".join(self._scope) or MODULE_SCOPE

    def expression(self) -> ast.AST:
        """Return the expression of the node that is being read.

        It is the comparison around the node. With no comparison it is the
        call around the node, and with no call it is the node alone.
        ``and``, ``or``, ``if ... else``, a comprehension and a lambda end
        the search.
        """
        around: list[ast.expr] = []
        for node in reversed(self.path):
            if isinstance(node, ast.keyword):
                continue
            if isinstance(node, _EXPRESSION_ENDS) or not isinstance(node, ast.expr):
                break
            around.append(node)
        comparisons = [node for node in around if isinstance(node, ast.Compare)]
        calls = [node for node in around if isinstance(node, ast.Call)]
        if comparisons:
            return comparisons[-1]
        if calls:
            return calls[0]
        return around[0] if around else self.path[-1]

    def read_scope(self, node: ast.AST) -> None:
        """Read the inside of the function or the class *node*."""
        self.generic_visit(node)

    def _visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        self._scope.append(node.name)
        self.read_scope(node)
        self._scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_scope(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_scope(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._visit_scope(node)
