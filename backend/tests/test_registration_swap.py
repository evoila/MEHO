# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The swap of the registration helpers ends with the real helpers in every loaded module.

``tests/_registration_swap.py`` binds a temporary function for each of
``register_typed_operation`` and ``register_composite_operation`` in every
loaded module, for a test that reads what the registrars register; each
temporary function calls the stand-in the test gives. A module that is
loaded for the first time while the swap is on takes the temporary
functions at its import. These tests load such a module and check that it
holds the real helpers when the swap is over.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import meho_backplane.operations.typed_register as typed_register
from tests._registration_swap import registration_helpers_swapped
from tests.cross.test_topology_populator_and_rule_guards import _collect_registered_ops

_LATE_MODULE = "made_up_module_loaded_during_the_swap"

#: A module as a connector writes one: it binds both helpers at its import,
#: under their names and, as the connector kit does, under another name.
_LATE_MODULE_TEXT = (
    "from meho_backplane.operations.typed_register import (\n"
    "    register_composite_operation,\n"
    "    register_typed_operation,\n"
    ")\n"
    "from meho_backplane.operations.typed_register import (\n"
    "    register_composite_operation as _register_composite_operation,\n"
    "    register_typed_operation as _register_typed_operation,\n"
    ")\n"
    "\n"
    "\n"
    "async def register(*, embedding_service):\n"
    "    await register_typed_operation(\n"
    "        product='made-up',\n"
    "        version='1.x',\n"
    "        impl_id='made-up',\n"
    "        op_id='made_up.thing.list',\n"
    "        handler=None,\n"
    "        summary='A made-up read.',\n"
    "        description='A made-up read.',\n"
    "        parameter_schema={'type': 'object'},\n"
    "        when_to_use=None,\n"
    "    )\n"
)


#: The helper each stand-in was called for, by the name of the function bound in its place.
_CALLED: list[str] = []


async def _typed_stand_in(*args: Any, **kwargs: Any) -> None:
    _CALLED.append("typed")


async def _composite_stand_in(*args: Any, **kwargs: Any) -> None:
    _CALLED.append("composite")


@pytest.fixture
def late_module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """The name of a module that no test has loaded yet; it is unloaded after the test."""
    (tmp_path / f"{_LATE_MODULE}.py").write_text(_LATE_MODULE_TEXT, encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    # ``setitem`` with the module of before would keep it; there is none, so
    # the entry the test adds is taken out again after the test.
    assert _LATE_MODULE not in sys.modules
    monkeypatch.setitem(sys.modules, _LATE_MODULE, ModuleType(_LATE_MODULE))
    del sys.modules[_LATE_MODULE]
    return _LATE_MODULE


def _real_helpers() -> tuple[Any, Any]:
    return typed_register.register_typed_operation, typed_register.register_composite_operation


def _assert_holds(module: ModuleType, typed: Any, composite: Any) -> None:
    """*module* holds *typed* and *composite* under both names of each helper."""
    assert module.register_typed_operation is typed
    assert module._register_typed_operation is typed
    assert module.register_composite_operation is composite
    assert module._register_composite_operation is composite


def _standing_in(module: ModuleType, real_typed: Any, real_composite: Any) -> None:
    """Under both names, *module* holds a temporary function of each helper, not the helper."""
    for name, helper in (
        ("register_typed_operation", real_typed),
        ("register_composite_operation", real_composite),
    ):
        temporary = getattr(module, name)
        assert temporary is not helper
        assert temporary.__name__ == name
        assert getattr(module, "_" + name) is temporary


def test_a_module_loaded_during_the_swap_holds_the_real_helpers_after_it(
    late_module: str,
) -> None:
    real_typed, real_composite = _real_helpers()

    with registration_helpers_swapped(_typed_stand_in, _composite_stand_in):
        module = importlib.import_module(late_module)
        _standing_in(module, real_typed, real_composite)

    _assert_holds(module, real_typed, real_composite)


def test_one_stand_in_for_both_helpers_gives_each_name_its_own_helper_back(
    late_module: str,
) -> None:
    """The same stand-in for both helpers; each name holds its own real helper after the swap."""
    real_typed, real_composite = _real_helpers()

    with registration_helpers_swapped(_typed_stand_in, _typed_stand_in):
        module = importlib.import_module(late_module)
        _standing_in(module, real_typed, real_composite)
        assert module.register_typed_operation is not module.register_composite_operation

    _assert_holds(module, real_typed, real_composite)
    assert _real_helpers() == (real_typed, real_composite)


async def test_each_temporary_function_calls_the_stand_in_of_its_helper(late_module: str) -> None:
    _CALLED.clear()

    with registration_helpers_swapped(_typed_stand_in, _composite_stand_in):
        module = importlib.import_module(late_module)
        await module._register_typed_operation()
        await module._register_composite_operation()

    assert _CALLED == ["typed", "composite"]


def test_a_module_loaded_ahead_of_the_swap_holds_the_stand_ins_only_during_it() -> None:
    real_typed, real_composite = _real_helpers()

    with registration_helpers_swapped(_typed_stand_in, _composite_stand_in):
        assert typed_register.register_typed_operation is not real_typed
        assert typed_register.register_composite_operation is not real_composite

    assert _real_helpers() == (real_typed, real_composite)


def test_a_module_loaded_ahead_of_the_swap_gets_its_other_names_back(late_module: str) -> None:
    """A module that binds the helpers under another name, loaded ahead of the swap."""
    real_typed, real_composite = _real_helpers()
    module = importlib.import_module(late_module)

    with registration_helpers_swapped(_typed_stand_in, _composite_stand_in):
        _standing_in(module, real_typed, real_composite)

    _assert_holds(module, real_typed, real_composite)


def _fail_during_the_swap(late_module: str) -> None:
    with registration_helpers_swapped(_typed_stand_in, _composite_stand_in):
        importlib.import_module(late_module)
        raise RuntimeError("a registrar failed")


def test_the_real_helpers_are_back_after_an_error_during_the_swap(late_module: str) -> None:
    real_typed, real_composite = _real_helpers()

    with pytest.raises(RuntimeError, match="a registrar failed"):
        _fail_during_the_swap(late_module)

    module = sys.modules[late_module]
    _assert_holds(module, real_typed, real_composite)
    assert _real_helpers() == (real_typed, real_composite)


def _helper_places() -> dict[tuple[str, str], Any]:
    """Every name in every loaded module that holds a real helper: (module, name) -> the helper."""
    real = _real_helpers()
    return {
        (module_name, name): value
        for module_name, module in list(sys.modules.items())
        for name, value in list((getattr(module, "__dict__", None) or {}).items())
        if any(value is helper for helper in real)
    }


def test_every_name_that_held_a_helper_holds_it_again_after_the_swap(late_module: str) -> None:
    """Each place of a helper in a loaded module holds a temporary function, then the helper."""
    real_typed, real_composite = _real_helpers()
    ahead = _helper_places()
    assert ahead, "the loaded modules hold the helpers under some name"

    with registration_helpers_swapped(_typed_stand_in, _composite_stand_in):
        module = importlib.import_module(late_module)
        # The temporary function of each helper: the swap binds it in typed_register too.
        temporary = {
            helper: getattr(typed_register, helper.__name__) for helper in set(ahead.values())
        }
        assert len(set(temporary.values())) == 2, temporary
        for (module_name, name), helper in ahead.items():
            held = getattr(sys.modules[module_name], name)
            assert held is temporary[helper], (module_name, name, held)
            assert held is not helper, (module_name, name)

    for (module_name, name), helper in ahead.items():
        assert getattr(sys.modules[module_name], name) is helper, (module_name, name)
    _assert_holds(module, real_typed, real_composite)


def test_a_registrar_that_loads_a_module_leaves_it_with_the_real_helpers(
    late_module: str,
) -> None:
    """Through a real reader of the registrars: its capture gets the op, the module the helper."""
    real_typed, real_composite = _real_helpers()

    async def _registrar(*, embedding_service: Any) -> None:
        await importlib.import_module(late_module).register(embedding_service=embedding_service)

    captured = _collect_registered_ops(registrars=[_registrar])

    assert [op.op_id for op in captured] == ["made_up.thing.list"]
    module = sys.modules[late_module]
    assert module.register_typed_operation is real_typed
    assert module.register_composite_operation is real_composite
