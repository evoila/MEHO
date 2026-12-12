# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Find the places where a module reads the role group of a login.

A role check reads the role of a caller through the one helper
:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`: a
platform admin counts as the highest role in every tenant.
:func:`role_reads` reads the source of one module with :mod:`ast` and
returns every place that reads the raw field instead: ``x.tenant_role`` and
``getattr(x, "tenant_role")``. A comment or a docstring is not code, so it
never counts. A place that sets the field (``tenant_role=...`` in a call,
the field of a class) is not a read.

Each read carries its expression (:attr:`RoleRead.code`), so an allowed
case can name the one expression it is for:

* the comparison around the read (``x.tenant_role is TenantRole.READ_ONLY``);
* with no comparison, ``name=value`` when the read is a named argument
  (``role=x.tenant_role.value``);
* the call, when the read is another argument of it
  (``role_at_least(x.tenant_role, floor)``);
* in every other place the read itself, with the fields read from it
  (``x.tenant_role.value``).

``tests/cross/test_role_checks_read_the_helper.py`` runs it over every module of
``backend/src``.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Final

from tests._source_reads import ScopeReader

#: The field that holds the role group of a login in its tenant.
FIELD: Final = "tenant_role"


@dataclass(frozen=True)
class RoleRead:
    """One place where a module reads the role group."""

    module: str
    line: int
    function: str
    #: The expression of the read, as :func:`ast.unparse` writes it.
    code: str

    def message(self) -> str:
        """Return the failure line: the module, the line and the expression."""
        return f"{self.module}:{self.line} in {self.function}: `{self.code}`"


# ast.NodeVisitor is named too, so the linter knows the visit_ methods.
class _Scanner(ScopeReader, ast.NodeVisitor):
    def __init__(self, module: str) -> None:
        super().__init__()
        self.reads: list[RoleRead] = []
        self._module = module

    def _code(self) -> str:
        """Return the expression of the read that is being visited (see the module text)."""
        around = self.expression()
        if isinstance(around, ast.Compare):
            return ast.unparse(around)
        # The read with the fields read from it: ``x.tenant_role.value``.
        at = len(self.path) - 1
        while at > 0 and isinstance(self.path[at - 1], ast.Attribute):
            at -= 1
        read, user = self.path[at], self.path[at - 1] if at else None
        if isinstance(user, ast.keyword):
            return f"{user.arg}={ast.unparse(read)}"
        if isinstance(user, ast.Call):
            return ast.unparse(user)
        return ast.unparse(read)

    def _add(self, node: ast.AST) -> None:
        line = getattr(node, "lineno", 0)
        self.reads.append(RoleRead(self._module, line, self.function(), self._code()))

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == FIELD and isinstance(node.ctx, ast.Load):
            self._add(node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        by_name = isinstance(node.func, ast.Name) and node.func.id == "getattr"
        if by_name and len(node.args) > 1:
            name = node.args[1]
            if isinstance(name, ast.Constant) and name.value == FIELD:
                self._add(node)
        self.generic_visit(node)


def role_reads(source: str, module: str) -> tuple[RoleRead, ...]:
    """Return every read of the role group in *source*, in line order.

    *module* is the path the failure message names. A source that Python
    cannot parse raises :class:`SyntaxError`: an unread module must never
    look like a clean one.
    """
    scanner = _Scanner(module)
    scanner.visit(ast.parse(source, filename=module))
    return tuple(sorted(scanner.reads, key=lambda read: (read.line, read.code)))
