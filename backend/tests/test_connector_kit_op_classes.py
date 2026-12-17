# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A connector package declares classes and marks through the kit alone (#8163).

From kit 1.18 the kit has ``declare_op_classes`` and
``declare_per_call_approval``. Covered here:

* a made-up package that imports MEHO only through the kit declares one
  operation of each credential class and one with the per-call mark,
  registers its operations, and each one gets the class and the mark it
  declared;
* the import check of the connector template passes on that package, and
  still flags a direct import of ``meho_backplane.op_classes``;
* the kit names are the core functions, so no behaviour changes: a
  disagreeing class, a mark with half a connector and a class a connector
  may not declare are refused, and a mark for one connector does not hold
  for another.

All names are made up.
"""

from __future__ import annotations

import importlib.util
import sys
import textwrap
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any, Literal, cast
from unittest.mock import AsyncMock

import meho_connector_kit as kit
import pytest
from sqlalchemy import select

from meho_backplane import op_classes
from meho_backplane.broadcast.events import classify_op
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor

_REPO = Path(__file__).resolve().parents[2]
_IMPORT_CHECK = _REPO / "templates" / "connector-package" / "tests" / "test_kit_imports.py"
_PACKAGE = "meho_backplane.connectors.kitmarks_pkg"

#: op id -> the class the package declares for it.
_CLASSES = {
    "kitmarks.token.show": "credential_read",
    "kitmarks.token.issue": "credential_mint",
    "kitmarks.user.set_password": "credential_write",
    "kitmarks.guest.read_file": "credential_use",
}
_PER_CALL_OP = "kitmarks.group.add_member"
_Credential = Literal["none", "read", "mint", "write", "use"]

#: The made-up package: kit imports only.
_PACKAGE_SOURCE = """
from meho_connector_kit import declare_op_classes, declare_per_call_approval

declare_op_classes(
    credential_read=("kitmarks.token.show",),
    credential_mint=("kitmarks.token.issue",),
    credential_write=("kitmarks.user.set_password",),
    credential_use=("kitmarks.guest.read_file",),
)
declare_per_call_approval(("kitmarks.group.add_member",))
declare_op_classes(
    credential_write=("POST:/v1/users",), product="kitmarks", impl_id="kitmarks-api"
)
declare_per_call_approval(
    ("POST:/v1/users/{id}/groups",), product="kitmarks", impl_id="kitmarks-api"
)
"""


@pytest.fixture(autouse=True)
def _fresh_marks(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Each test starts with no class and no mark declared, and leaves none."""
    monkeypatch.setattr(op_classes, "_DECLARED", {})
    monkeypatch.setattr(op_classes, "_PER_CALL_APPROVAL", set())
    monkeypatch.setattr(op_classes, "_CONNECTOR_DECLARED", {})
    monkeypatch.setattr(op_classes, "_CONNECTOR_PER_CALL", set())
    monkeypatch.setattr(op_classes, "_UNSCOPED_GENERIC", set())
    yield
    sys.modules.pop(_PACKAGE, None)


def _import_check() -> ModuleType:
    """The import check of the connector template, loaded from its file."""
    spec = importlib.util.spec_from_file_location("_template_kit_imports", _IMPORT_CHECK)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_package(tmp_path: Path) -> None:
    """Import the made-up package the way MEHO imports a connector folder."""
    path = tmp_path / "kitmarks_pkg" / "__init__.py"
    path.parent.mkdir(exist_ok=True)
    path.write_text(textwrap.dedent(_PACKAGE_SOURCE), encoding="utf-8")
    spec = importlib.util.spec_from_file_location(_PACKAGE, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[_PACKAGE] = module
    spec.loader.exec_module(module)


async def _handler(operator: kit.Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {}


def test_the_kit_names_are_the_core_functions() -> None:
    assert {"declare_op_classes", "declare_per_call_approval"} <= set(kit.__all__)
    assert kit.declare_op_classes is op_classes.declare_op_classes
    assert kit.declare_per_call_approval is op_classes.declare_per_call_approval


def test_the_kit_leaves_out_the_marks_no_package_uses() -> None:
    for name in (
        "declare_no_secret_value",
        "declare_credential_capable",
        "declare_credential_capable_match",
        "declare_credential_check",
    ):
        assert name not in kit.__all__, name


def test_the_import_check_passes_on_the_package_and_flags_the_core_module() -> None:
    check = _import_check()
    parts = tuple(_PACKAGE.split("."))

    assert check.violations(_PACKAGE_SOURCE, parts, is_package=True) == []
    assert check.violations(
        "from meho_backplane.op_classes import declare_op_classes", parts, is_package=True
    ) == ["meho_backplane.op_classes.declare_op_classes"]
    assert check.violations("import meho_backplane.op_classes", parts, is_package=True) == [
        "meho_backplane.op_classes"
    ]


@pytest.mark.asyncio
async def test_a_kit_only_package_registers_with_the_classes_and_the_mark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    _load_package(tmp_path)
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    ops = {op_id: op_class.removeprefix("credential_") for op_id, op_class in _CLASSES.items()}
    ops[_PER_CALL_OP] = "none"
    for op_id, credential in ops.items():
        await kit.register_typed_operation(
            product="kitmarks",
            version="1.x",
            impl_id="kitmarks",
            op_id=op_id,
            handler=_handler,
            summary="A made-up operation.",
            description="An operation of a made-up product.",
            parameter_schema={"type": "object", "properties": {}},
            when_to_use=None,
            safety_level="caution",
            requires_approval=True,
            credential=cast(_Credential, credential),
            embedding_service=embedding,
        )

    async with get_sessionmaker()() as session:
        stored = set(
            (
                await session.execute(
                    select(EndpointDescriptor.op_id).where(EndpointDescriptor.product == "kitmarks")
                )
            ).scalars()
        )
    assert stored == set(ops)
    for op_id, op_class in _CLASSES.items():
        assert classify_op(op_id) == op_class, op_id
        assert not op_classes.needs_per_call_approval(op_id, "kitmarks", "kitmarks"), op_id
    assert op_classes.needs_per_call_approval(_PER_CALL_OP, "kitmarks", "kitmarks")


def test_a_mark_for_one_connector_holds_for_that_connector_only(tmp_path: Path) -> None:
    _load_package(tmp_path)

    assert (
        op_classes.declared_connector_op_class("kitmarks", "kitmarks-api", "POST:/v1/users")
        == "credential_write"
    )
    assert op_classes.declared_connector_op_class("kitmarks", "other-api", "POST:/v1/users") is None
    assert op_classes.needs_per_call_approval(
        "POST:/v1/users/{userId}/groups", "kitmarks", "kitmarks-api"
    )
    assert not op_classes.needs_per_call_approval(
        "POST:/v1/users/{userId}/groups", "kitmarks", "other-api"
    )
    assert op_classes.unscoped_generic_marks() == ()


def test_loading_the_package_twice_changes_nothing(tmp_path: Path) -> None:
    _load_package(tmp_path)
    sys.modules.pop(_PACKAGE)

    _load_package(tmp_path)

    assert {op: op_classes.declared_op_class(op) for op in _CLASSES} == _CLASSES


def test_a_disagreeing_class_is_refused() -> None:
    kit.declare_op_classes(credential_read=("kitmarks.token.show",))

    with pytest.raises(ValueError, match="already declared as 'credential_read'"):
        kit.declare_op_classes(write=("kitmarks.token.show",))
    assert op_classes.declared_op_class("kitmarks.token.show") == "credential_read"


@pytest.mark.parametrize(
    ("product", "impl_id"), [("kitmarks", None), (None, "kitmarks-api"), ("", "kitmarks-api")]
)
def test_a_mark_with_half_a_connector_is_refused(product: str | None, impl_id: str | None) -> None:
    with pytest.raises(ValueError, match="both product and impl_id"):
        kit.declare_per_call_approval(("POST:/v1/users",), product=product, impl_id=impl_id)
    with pytest.raises(ValueError, match="both product and impl_id"):
        kit.declare_op_classes(write=("POST:/v1/users",), product=product, impl_id=impl_id)
    assert not op_classes.needs_per_call_approval("POST:/v1/users")


def test_a_connector_mark_needs_a_generic_op_id_and_an_allowed_class() -> None:
    with pytest.raises(ValueError, match="not a generic operation"):
        kit.declare_per_call_approval(
            ("kitmarks.group.add_member",), product="kitmarks", impl_id="kitmarks-api"
        )
    with pytest.raises(ValueError, match="cannot be declared for one connector"):
        kit.declare_op_classes(
            credential_use=("POST:/v1/login",), product="kitmarks", impl_id="kitmarks-api"
        )
    with pytest.raises(ValueError, match="not an HTTP method"):
        kit.declare_op_classes(
            write=("FETCH:/v1/users",), product="kitmarks", impl_id="kitmarks-api"
        )
    assert op_classes.connector_op_class_marks() == {}


def test_no_declaration_means_no_class_and_no_mark() -> None:
    kit.declare_op_classes()
    kit.declare_per_call_approval(())

    assert op_classes.declared_op_class("kitmarks.token.show") is None
    assert not op_classes.needs_per_call_approval(_PER_CALL_OP)
