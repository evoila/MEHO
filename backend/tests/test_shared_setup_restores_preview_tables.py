# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The shared test set-up puts every table of the preview module back after each test.

``operations/_preview.py`` keeps its registrations in module-level tables:
the preview builders, the set of marks (``_BLAST_RADIUS_PREVIEWS``), the
permission pre-checks and more. They are kept for the whole test process.
The autouse fixture ``_isolate_global_registries`` (``tests/conftest.py``)
saves every one of them before a test and puts it back after. So a test
that sets a mark, or adds or removes an entry, and does not clean up,
changes nothing for the tests that run after it.

Each test here drives the fixture by hand, so it sees the tables after the
fixture's own teardown.
"""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

import pytest

from meho_backplane.operations import _preview
from tests import conftest

_MADE_UP_OP = "made_up.shared_setup.op"


def _table_names() -> list[str]:
    """Every module-level dict, set and list of the preview module."""
    return sorted(
        name
        for name, value in vars(_preview).items()
        if isinstance(value, dict | set | list) and not name.startswith("__")
    )


def _drive_the_fixture() -> Generator[None]:
    """The generator of the autouse fixture: ``next`` saves, the next ``next`` puts back."""
    return conftest.isolate_global_registries()


def _copy_of(value: Any) -> Any:
    """A copy of a table, with the tables inside it copied too."""
    if isinstance(value, dict):
        return {key: _copy_of(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_copy_of(item) for item in value]
    if isinstance(value, set):
        return set(value)
    return value


def _add_made_up_entry(table: Any) -> None:
    if isinstance(table, dict):
        table[_MADE_UP_OP] = object()
    elif isinstance(table, set):
        table.add(_MADE_UP_OP)
    else:
        table.append(_MADE_UP_OP)


def _holds_made_up_entry(table: Any) -> bool:
    return _MADE_UP_OP in table


@pytest.mark.parametrize("name", _table_names())
def test_an_entry_a_test_adds_and_leaves_is_gone_after_the_test(name: str) -> None:
    table = getattr(_preview, name)
    assert not _holds_made_up_entry(table), "a test that ran earlier left its entry"
    before = _copy_of(table)
    fixture = _drive_the_fixture()
    next(fixture)

    _add_made_up_entry(table)
    assert _holds_made_up_entry(table)

    with pytest.raises(StopIteration):
        next(fixture)

    assert not _holds_made_up_entry(table)
    assert table == before
    assert getattr(_preview, name) is table


@pytest.mark.parametrize("name", _table_names())
def test_a_table_a_test_empties_is_full_again_after_the_test(name: str) -> None:
    table = getattr(_preview, name)
    assert not _holds_made_up_entry(table), "a test that ran earlier left its entry"
    # The table holds one entry at least, also when no connector filled it.
    _add_made_up_entry(table)
    before = _copy_of(table)
    fixture = _drive_the_fixture()
    next(fixture)

    table.clear()

    with pytest.raises(StopIteration):
        next(fixture)

    assert table == before
    assert _holds_made_up_entry(table)


def test_a_mark_a_test_sets_and_leaves_is_gone_after_the_test() -> None:
    """The registration call a connector uses, with the mark, and no clean-up."""

    async def _builder(ctx: _preview.PreviewContext) -> dict[str, Any] | None:
        return None

    assert not _preview.has_blast_radius_preview(_MADE_UP_OP)
    marks_before = set(_preview._BLAST_RADIUS_PREVIEWS)
    builders_before = dict(_preview._PREVIEW_BUILDERS)
    fixture = _drive_the_fixture()
    next(fixture)

    _preview.register_preview_builder(_MADE_UP_OP, _builder, blast_radius=True)
    assert _preview.has_blast_radius_preview(_MADE_UP_OP)

    with pytest.raises(StopIteration):
        next(fixture)

    assert not _preview.has_blast_radius_preview(_MADE_UP_OP)
    assert not _preview.has_preview_builder(_MADE_UP_OP)
    assert set(_preview._BLAST_RADIUS_PREVIEWS) == marks_before
    assert dict(_preview._PREVIEW_BUILDERS) == builders_before


def test_a_change_inside_a_nested_table_is_put_back() -> None:
    """``_CARD_PARAM_ECHOES`` holds one dict for each operation."""

    def _echo(ctx: _preview.PreviewContext) -> Any:
        return None

    assert _MADE_UP_OP not in _preview._CARD_PARAM_ECHOES
    _preview.register_card_param_echo(_MADE_UP_OP, "kept", _echo)
    fixture = _drive_the_fixture()
    next(fixture)

    _preview.register_card_param_echo(_MADE_UP_OP, "added", _echo)
    del _preview._CARD_PARAM_ECHOES[_MADE_UP_OP]["kept"]

    with pytest.raises(StopIteration):
        next(fixture)

    assert _preview._CARD_PARAM_ECHOES[_MADE_UP_OP] == {"kept": _echo}


def test_a_name_a_test_binds_to_another_table_holds_the_old_table_again() -> None:
    marks = _preview._BLAST_RADIUS_PREVIEWS
    assert _MADE_UP_OP not in marks
    before = set(marks)
    fixture = _drive_the_fixture()
    next(fixture)

    _preview._BLAST_RADIUS_PREVIEWS = {_MADE_UP_OP}

    with pytest.raises(StopIteration):
        next(fixture)

    assert _preview._BLAST_RADIUS_PREVIEWS is marks
    assert marks == before


def test_the_tables_are_put_back_after_a_test_that_fails() -> None:
    assert _MADE_UP_OP not in _preview._BLAST_RADIUS_PREVIEWS
    marks_before = set(_preview._BLAST_RADIUS_PREVIEWS)
    fixture = _drive_the_fixture()
    next(fixture)

    _preview._BLAST_RADIUS_PREVIEWS.add(_MADE_UP_OP)

    # pytest throws the error of a failed test into the fixture.
    with pytest.raises(RuntimeError, match="the test failed"):
        fixture.throw(RuntimeError("the test failed"))

    assert set(_preview._BLAST_RADIUS_PREVIEWS) == marks_before
