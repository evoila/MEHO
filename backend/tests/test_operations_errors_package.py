# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the layout of :mod:`meho_backplane.operations._errors`.

The result builders live in one module per group. The package re-exports
them, so callers keep importing from ``operations._errors``. These tests
check that the re-export is whole and that a builder still fails closed
on bad input after the move.
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

from meho_backplane.operations import _errors

_PACKAGE = Path(_errors.__file__).parent
_MODULES = sorted(p.stem for p in _PACKAGE.glob("*.py") if p.stem != "__init__")


def test_the_package_has_the_ten_group_modules() -> None:
    assert _MODULES == [
        "approval",
        "common",
        "connector",
        "connector_auth",
        "lookup",
        "policy",
        "status",
        "tls",
        "upstream_http",
        "vault_access",
    ]


@pytest.mark.parametrize("name", _errors.__all__)
def test_each_public_name_is_the_object_of_its_group_module(name: str) -> None:
    value = getattr(_errors, name)
    owners = [
        module
        for module in _MODULES
        if getattr(importlib.import_module(f"{_errors.__name__}.{module}"), name, None) is value
    ]
    assert owners, f"{name} is not defined in any group module"


def test_each_name_is_defined_in_one_module_only() -> None:
    seen: dict[str, str] = {}
    for module in _MODULES:
        tree = ast.parse((_PACKAGE / f"{module}.py").read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names = [node.name]
            elif isinstance(node, ast.Assign):
                names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                names = [node.target.id]
            else:
                continue
            for name in names:
                assert name not in seen, f"{name} is in {seen.get(name)} and {module}"
                seen[name] = module


def test_only_common_and_upstream_http_are_shared_between_groups() -> None:
    """Groups import from ``common`` and ``upstream_http`` only, so there is no import loop."""
    shared = {"common", "upstream_http"}
    for module in _MODULES:
        tree = ast.parse((_PACKAGE / f"{module}.py").read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith(
                f"{_errors.__name__}."
            ):
                target = node.module.rsplit(".", 1)[1]
                assert target in shared, f"{module} imports {target}"
                assert not (module == "common" and target == "upstream_http")


@pytest.mark.parametrize("op_id", ["", "x" * 10_000, "vault.kv.get\x00"])
def test_a_builder_still_returns_a_structured_error_on_odd_input(op_id: str) -> None:
    result = _errors.result_unknown_op(op_id, known_op_count=0, duration_ms=0.0)
    assert result.status == "error"
    assert result.extras["error_code"] == "unknown_op"
    assert result.error.startswith("unknown_op:")


def test_a_made_up_secret_stays_out_of_a_connector_error() -> None:
    secret = "made-up-secret-7f3a9c"
    result = _errors.result_connector_error(
        "vault.kv.get", RuntimeError(f"login failed password={secret}"), 1.0
    )
    assert result.status == "error"
    assert result.extras["error_code"] == "connector_error"
    assert secret not in repr(result.model_dump())
