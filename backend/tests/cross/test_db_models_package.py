# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Guard for the :mod:`meho_backplane.db.models` package layout.

The models live in one submodule per domain. The package imports every
submodule and re-exports what each one lists in ``__all__``, so callers
keep writing ``from meho_backplane.db.models import AuditLog``. These
checks keep that true:

* every model and enum a domain module defines is in its ``__all__``, so
  the package exports it (a forgotten entry fails here, not at a caller);
* no name is listed by two domain modules;
* a domain module imports only from ``_base``, never from another domain,
  so the import order of the submodules never matters;
* every model of this package lives in a domain module, not in
  ``__init__`` or ``_base``;
* the private names that older callers import still resolve.
"""

from __future__ import annotations

import ast
import enum
import importlib
import pkgutil
import types
from pathlib import Path

import pytest
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from meho_backplane.db import models
from meho_backplane.db.models import Base

PACKAGE_DIR = Path(models.__file__).parent
DOMAIN_MODULES = sorted(
    info.name for info in pkgutil.iter_modules([str(PACKAGE_DIR)]) if info.name != "_base"
)

#: Private names that older callers import from the package. They stay
#: importable from :mod:`meho_backplane.db.models`.
LEGACY_PRIVATE_NAMES = (
    "_AGENT_RUN_IN_FLIGHT_POLICIES",
    "_AGENT_RUN_STATUSES",
    "_AGENT_RUN_TRIGGERS",
    "_CHECK_DASHBOARD_NOTIFY_MIN_STATES",
    "_CHECK_DASHBOARD_NO_ANSWER_STATES",
    "_CHECK_DASHBOARD_ROLLUP_STATES",
    "_GRAPH_HISTORY_CHANGE_KINDS",
    "_OPERATION_RUN_ORIGINS",
    "_OPERATION_RUN_STATUSES",
    "_PORTABLE_ARRAY",
    "_PortableVector384",
    "_SCHEDULED_TRIGGER_IN_FLIGHT_POLICIES",
    "_SCHEDULED_TRIGGER_KINDS",
    "_SCHEDULED_TRIGGER_STATUSES",
    "_SENSOR_CADENCE_FIELDS_CHECK",
    "_SENSOR_CADENCE_KINDS",
    "_SENSOR_LAST_STATES",
    "_SENSOR_PENDING_STATES",
    "_SENSOR_SEVERITIES",
    "_SENSOR_STATUSES",
    "_stamp_audit_sandbox_mode",
)


def _unlisted_classes(module: types.ModuleType, base: type) -> list[str]:
    """Public models and enums defined in ``module`` but missing from its ``__all__``."""
    listed = set(getattr(module, "__all__", ()))
    missing = []
    for name, value in vars(module).items():
        if name.startswith("_") or not isinstance(value, type):
            continue
        if value.__module__ != module.__name__:
            continue
        if (issubclass(value, base) or issubclass(value, enum.Enum)) and name not in listed:
            missing.append(name)
    return sorted(missing)


def _is_sibling(parts: list[str]) -> bool:
    return parts[:3] == ["meho_backplane", "db", "models"] and parts[3:] not in ([], ["_base"])


def _sibling_imports(path: Path) -> list[str]:
    """Domain modules that ``path`` imports, other than ``_base``.

    Covers ``from ... import``, plain ``import``, and relative imports
    (``from .tenancy import X`` or ``from . import tenancy``).
    """
    tree = ast.parse(path.read_text())
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level > 0:
            # Every domain module sits directly in the package, so a
            # relative import names a sibling unless it is ``_base``.
            targets = [node.module] if node.module else [a.name for a in node.names]
            found.extend(f".{t}" for t in targets if t.split(".")[0] != "_base")
        elif isinstance(node, ast.ImportFrom) and node.module:
            if _is_sibling(node.module.split(".")):
                found.append(node.module)
        elif isinstance(node, ast.Import):
            found.extend(a.name for a in node.names if _is_sibling(a.name.split(".")))
    return found


def test_package_has_domain_modules() -> None:
    # An empty list would make every check below pass on nothing.
    assert len(DOMAIN_MODULES) >= 12


@pytest.mark.parametrize("name", DOMAIN_MODULES)
def test_domain_module_lists_every_model_and_enum(name: str) -> None:
    module = importlib.import_module(f"meho_backplane.db.models.{name}")
    assert _unlisted_classes(module, Base) == []


def test_unlisted_model_is_reported() -> None:
    # Bad case: a model left out of ``__all__`` must show up. A separate
    # declarative base keeps the test table out of Base.metadata.
    class _OtherBase(DeclarativeBase):
        pass

    module = types.ModuleType("fake_domain")
    module.__all__ = ["Listed"]  # type: ignore[attr-defined]

    class Listed(_OtherBase):
        __tablename__ = "fake_listed"
        id: Mapped[int] = mapped_column(primary_key=True)

    class Forgotten(_OtherBase):
        __tablename__ = "fake_forgotten"
        id: Mapped[int] = mapped_column(primary_key=True)

    class ForgottenKind(enum.StrEnum):
        A = "a"

    for cls in (Listed, Forgotten, ForgottenKind):
        cls.__module__ = module.__name__
        setattr(module, cls.__name__, cls)

    assert _unlisted_classes(module, _OtherBase) == ["Forgotten", "ForgottenKind"]


def test_no_name_is_listed_twice() -> None:
    seen: dict[str, str] = {}
    twice = []
    for name in ["_base", *DOMAIN_MODULES]:
        module = importlib.import_module(f"meho_backplane.db.models.{name}")
        for exported in module.__all__:
            if exported in seen:
                twice.append(f"{exported} in {seen[exported]} and {name}")
            seen[exported] = name
    assert twice == []
    assert sorted(models.__all__) == sorted(seen)


@pytest.mark.parametrize("name", DOMAIN_MODULES)
def test_domain_module_imports_only_base(name: str) -> None:
    assert _sibling_imports(PACKAGE_DIR / f"{name}.py") == []


def test_sibling_import_is_reported(tmp_path: Path) -> None:
    # Bad case: one domain module importing another must show up.
    path = tmp_path / "fake.py"
    path.write_text(
        "from meho_backplane.db.models._base import Base\n"
        "from meho_backplane.db.models.tenancy import Tenant\n"
    )
    assert _sibling_imports(path) == ["meho_backplane.db.models.tenancy"]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import meho_backplane.db.models.tenancy\n", ["meho_backplane.db.models.tenancy"]),
        ("from .tenancy import Tenant\n", [".tenancy"]),
        ("from . import tenancy\n", [".tenancy"]),
        ("from ._base import Base\n", []),
        ("from . import _base\n", []),
        ("import meho_backplane.db.models._base\n", []),
    ],
)
def test_other_import_forms_are_checked(tmp_path: Path, source: str, expected: list[str]) -> None:
    # Bad case: plain and relative imports of a sibling must show up too;
    # imports of ``_base`` stay allowed in every form.
    path = tmp_path / "fake.py"
    path.write_text(source)
    assert _sibling_imports(path) == expected


def test_package_models_live_in_domain_modules() -> None:
    # Other packages may put their own tables on Base (new files over hot
    # shared tables). Inside this package, a model belongs to a domain
    # module, never to ``__init__`` or ``_base``.
    domains = {f"meho_backplane.db.models.{name}" for name in DOMAIN_MODULES}
    package_owners = {
        mapper.class_.__table__.name: mapper.class_.__module__
        for mapper in Base.registry.mappers
        if mapper.class_.__module__.startswith("meho_backplane.db.models")
    }
    assert len(package_owners) >= 75
    assert sorted(t for t, mod in package_owners.items() if mod not in domains) == []


@pytest.mark.parametrize("name", LEGACY_PRIVATE_NAMES)
def test_legacy_private_name_still_imports(name: str) -> None:
    assert hasattr(models, name)
