# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Run the registrars against stand-ins of the two registration helpers.

A test that reads what the registrars register, without a database, puts a
stand-in in the place of ``register_typed_operation`` and
``register_composite_operation``. Connector modules bind the helpers at
their import and inside the registrar, so the swap covers every loaded
module.

A registrar can load a module for the first time while the swap is on. That
module takes the stand-in at its import, under any name (the connector kit
binds ``register_typed_operation`` as ``_register_typed_operation``). A
stand-in that stays bound would make that module register nothing for the
rest of the test process.

So each helper gets its own temporary function for the time of the swap,
also when both helpers call the same stand-in. At the end, every name in
every loaded module that holds one of the two temporary functions gets the
real helper that function stands for, whatever the name is.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

import meho_backplane.operations.typed_register as typed_register

#: The two registration helpers, by the name a module binds them under.
_HELPER_NAMES = ("register_typed_operation", "register_composite_operation")


@contextmanager
def registration_helpers_swapped(
    typed_stand_in: Callable[..., Any], composite_stand_in: Callable[..., Any]
) -> Iterator[None]:
    """Bind a temporary function per helper in every loaded module; at the end, the real ones."""
    real = {name: getattr(typed_register, name) for name in _HELPER_NAMES}
    calls = {
        "register_typed_operation": typed_stand_in,
        "register_composite_operation": composite_stand_in,
    }
    temporary = {name: _standing_in_for(name, calls[name]) for name in _HELPER_NAMES}
    _bind(list(sys.modules.values()), {real[name]: temporary[name] for name in _HELPER_NAMES})
    try:
        yield
    finally:
        _bind(list(sys.modules.values()), {temporary[name]: real[name] for name in _HELPER_NAMES})


def _standing_in_for(helper_name: str, stand_in: Callable[..., Any]) -> Callable[..., Any]:
    """A new function, named *helper_name*, that calls *stand_in*; one per helper and swap."""

    def temporary(*args: Any, **kwargs: Any) -> Any:
        return stand_in(*args, **kwargs)

    temporary.__name__ = temporary.__qualname__ = helper_name
    return temporary


def _bind(modules: Iterable[Any], swaps: Mapping[Any, Any]) -> None:
    """In *modules*, bind each name that holds a key of *swaps* to its value."""
    for module in modules:
        names = getattr(module, "__dict__", None)
        if not isinstance(names, dict):
            continue
        for name, current in list(names.items()):
            for old, new in swaps.items():
                if current is old:
                    setattr(module, name, new)
