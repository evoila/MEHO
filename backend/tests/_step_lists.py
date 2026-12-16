# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A test that needs its own step lists puts the lists of before back.

The step lists of the multi-step operations
(:mod:`meho_backplane.operations.governed_subops`) are kept for the whole
test process. A built-in operation declares its list one time, at import or
in its registrar. In a test process, a later run of the registrars only
copies the stored rows, so it does not declare the lists again. A test that
clears the lists and leaves them empty takes them away from every test that
runs after it in the same process.

The copy of the stored rows (``typed_register._TYPED_OP_SNAPSHOT``) and the
step lists belong together. A run of the registrars that makes the copy also
declares the built-in lists. When that run happens inside a test with its own
step lists, the lists it declared go away at the end of the test. So the
helpers here also put the earlier copy back. When there was none, they leave
none. The next run of the registrars then fits the lists again: with no copy
it runs the registrars, and they declare their lists.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from meho_backplane.operations import governed_subops, typed_register
from meho_backplane.operations.governed_subops import (
    GovernedSubopSurface,
    register_governed_subops,
    reset_governed_subop_registry,
)


@contextmanager
def own_step_lists() -> Iterator[None]:
    """Start with no step list; at the end, put back the lists that were there before.

    The copy of the stored rows goes back to the one of before too (see
    the module text).
    """
    # The lists go back into the register of the start. A test can swap in
    # its own register (declare_steps); that swap is put back after this
    # block ends, and then the register of the start is the one in use.
    register = governed_subops._REGISTRY
    before = {op_id: dict(lists) for op_id, lists in register.items()}
    rows_copy = typed_register._TYPED_OP_SNAPSHOT
    reset_governed_subop_registry()
    try:
        yield
    finally:
        register.clear()
        register.update(before)
        typed_register._TYPED_OP_SNAPSHOT = rows_copy


class _OwnRegister(dict[str, dict[str, GovernedSubopSurface]]):
    """The step lists of one test: a copy of the register, put back after the test."""


def declare_steps(
    monkeypatch: pytest.MonkeyPatch,
    composite_op_id: str,
    connector_id: str,
    sub_op_ids: tuple[str, ...],
) -> None:
    """Declare a step list with the registration function a connector calls, for one test.

    The first call of a test gives it its own copy of the register;
    *monkeypatch* puts the old register back after the test, and with it
    the copy of the stored rows of that moment (see the module text).
    """
    if not isinstance(governed_subops._REGISTRY, _OwnRegister):
        own = _OwnRegister({op: dict(lists) for op, lists in governed_subops._REGISTRY.items()})
        monkeypatch.setattr(governed_subops, "_REGISTRY", own)
        monkeypatch.setattr(typed_register, "_TYPED_OP_SNAPSHOT", typed_register._TYPED_OP_SNAPSHOT)
    register_governed_subops(
        composite_op_id=composite_op_id, connector_id=connector_id, sub_op_ids=sub_op_ids
    )
