# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A test with its own step lists leaves the copy of the stored rows as it found it.

In a test process, the first run of the registrars keeps a copy of the rows
it stored, and a later run only copies those rows. The built-in step lists
are declared by the registrars, so they come only with a run that makes the
copy. ``tests/_step_lists.py`` gives a test its own step lists and puts the
lists of before back. It puts the copy of before back too. So after a test
that ran the registrars inside its own step lists, the next run of the
registrars declares the built-in lists again.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from meho_backplane.connectors.inventory.source_register import SOURCE_ADAPTERS
from meho_backplane.operations import governed_subops, typed_register
from meho_backplane.operations.governed_subops import (
    governed_subops_for,
    register_governed_subops,
)
from meho_backplane.operations.typed_register import run_typed_op_registrars
from meho_backplane.settings import get_settings
from tests._kb_embedding_stub import fake_embedding_service
from tests._step_lists import declare_steps, own_step_lists

#: A built-in operation whose registrar declares its step list.
_BUILT_IN = SOURCE_ADAPTERS[0].op_id

_OWN = "x.composite.own"


def _a_row_copy(name: str) -> typed_register._TypedOpSnapshot:
    """A made-up copy of stored rows, as a run of the registrars keeps one."""
    return ((name,), [], [], frozenset(), frozenset())


@pytest.fixture(autouse=True)
def _a_fresh_test_process(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No copy of stored rows and no step list, as in a test process that just started."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setattr(typed_register, "_TYPED_OP_SNAPSHOT", None)
    monkeypatch.setattr(governed_subops, "_REGISTRY", {})
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def test_the_next_run_of_the_registrars_declares_the_built_in_lists_again() -> None:
    """The first run of the registrars is inside a test with its own step lists."""
    with own_step_lists():
        await run_typed_op_registrars(embedding_service=fake_embedding_service())
        assert governed_subops_for(_BUILT_IN)

    assert governed_subops_for(_BUILT_IN) == ()
    assert typed_register._TYPED_OP_SNAPSHOT is None

    await run_typed_op_registrars(embedding_service=fake_embedding_service())

    assert governed_subops_for(_BUILT_IN)
    assert typed_register._TYPED_OP_SNAPSHOT is not None


def test_own_step_lists_leave_no_row_copy_that_was_made_inside() -> None:
    with own_step_lists():
        typed_register._TYPED_OP_SNAPSHOT = _a_row_copy("made.inside")

    assert typed_register._TYPED_OP_SNAPSHOT is None


def test_own_step_lists_keep_the_row_copy_of_before() -> None:
    before = _a_row_copy("made.before")
    typed_register._TYPED_OP_SNAPSHOT = before

    with own_step_lists():
        assert typed_register._TYPED_OP_SNAPSHOT is before

    assert typed_register._TYPED_OP_SNAPSHOT is before


def test_own_step_lists_put_the_row_copy_of_before_back() -> None:
    """Inside, a run with another set of registrars makes a new copy."""
    before = _a_row_copy("made.before")
    typed_register._TYPED_OP_SNAPSHOT = before

    with own_step_lists():
        typed_register._TYPED_OP_SNAPSHOT = _a_row_copy("made.inside")

    assert typed_register._TYPED_OP_SNAPSHOT is before


def test_own_step_lists_put_the_row_copy_back_after_a_dropped_copy() -> None:
    before = _a_row_copy("made.before")
    typed_register._TYPED_OP_SNAPSHOT = before

    with own_step_lists():
        typed_register.clear_typed_op_snapshot()

    assert typed_register._TYPED_OP_SNAPSHOT is before


def _fail_inside_own_step_lists() -> None:
    """Make a row copy and raise inside ``own_step_lists``, as a test that fails does."""
    with own_step_lists():
        typed_register._TYPED_OP_SNAPSHOT = _a_row_copy("made.inside")
        raise RuntimeError("the test failed")


def test_own_step_lists_leave_no_row_copy_after_an_error() -> None:
    with pytest.raises(RuntimeError, match="the test failed"):
        _fail_inside_own_step_lists()

    assert typed_register._TYPED_OP_SNAPSHOT is None


def test_declare_steps_leaves_no_row_copy_that_was_made_after_it() -> None:
    """The built-in list of a run of the registrars goes into the test's own register."""
    with pytest.MonkeyPatch.context() as one_test:
        declare_steps(one_test, _OWN, "x-1.0", ("POST:/a",))
        typed_register._TYPED_OP_SNAPSHOT = _a_row_copy("made.inside")
        register_governed_subops(
            composite_op_id=_BUILT_IN, connector_id="x-1.0", sub_op_ids=("GET:/b",)
        )

    assert typed_register._TYPED_OP_SNAPSHOT is None
    assert governed_subops_for(_BUILT_IN) == ()
    assert governed_subops_for(_OWN) == ()


def test_declare_steps_keeps_the_row_copy_of_before() -> None:
    before = _a_row_copy("made.before")
    typed_register._TYPED_OP_SNAPSHOT = before

    with pytest.MonkeyPatch.context() as one_test:
        declare_steps(one_test, _OWN, "x-1.0", ("POST:/a",))
        declare_steps(one_test, _OWN, "x-1.0", ("POST:/a", "POST:/c"))
        typed_register._TYPED_OP_SNAPSHOT = _a_row_copy("made.inside")

    assert typed_register._TYPED_OP_SNAPSHOT is before


def test_declare_steps_keeps_a_row_copy_that_was_made_ahead_of_it() -> None:
    """A run of the registrars ahead of the first call declared its lists in the kept register."""
    with pytest.MonkeyPatch.context() as one_test:
        made_ahead = _a_row_copy("made.ahead")
        typed_register._TYPED_OP_SNAPSHOT = made_ahead
        register_governed_subops(
            composite_op_id=_BUILT_IN, connector_id="x-1.0", sub_op_ids=("GET:/b",)
        )
        declare_steps(one_test, _OWN, "x-1.0", ("POST:/a",))

    assert typed_register._TYPED_OP_SNAPSHOT is made_ahead
    assert governed_subops_for(_BUILT_IN)
    assert governed_subops_for(_OWN) == ()


def test_own_step_lists_around_declare_steps_put_the_lists_of_before_back() -> None:
    """A test fixture gives the test its own step lists, and the test declares one step.

    The monkeypatch of the test is put back after the fixture ends, as in
    pytest. The lists of before are in the register again, and the copy of
    the stored rows of before is kept. So a later run of the registrars that
    only copies the rows finds the built-in lists.
    """
    before = _a_row_copy("made.before")
    typed_register._TYPED_OP_SNAPSHOT = before
    register_governed_subops(
        composite_op_id=_BUILT_IN, connector_id="x-1.0", sub_op_ids=("GET:/b",)
    )
    built_in_lists = governed_subops_for(_BUILT_IN)

    with pytest.MonkeyPatch.context() as one_test, own_step_lists():
        declare_steps(one_test, _OWN, "x-1.0", ("POST:/a",))

    assert governed_subops_for(_BUILT_IN) == built_in_lists
    assert governed_subops_for(_OWN) == ()
    assert typed_register._TYPED_OP_SNAPSHOT is before
