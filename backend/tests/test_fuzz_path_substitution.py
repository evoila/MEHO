# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Fuzz the path parameters of an ingested operation with traversal input.

:func:`_substitute_path` puts caller values into an operation's path
template, such as ``/api/items/{id}``. An approval and the audit row name the
operation, so the path MEHO sends must stay inside that template. The tests
feed generated values built from ``..``, ``.``, slashes, backslashes, percent
codes (once and twice encoded), ``?``, ``#``, control characters and other
text, and check that every value is either refused or lands inside the
template:

* after the server decodes the path once, no part between slashes is ``.``
  or ``..`` (the HTTP client drops a ``.`` part, so the path loses a part);
* the fixed text before and after the value is still there;
* the value cannot start a query (``?``) or a fragment (``#``);
* only printable ASCII goes out, so no space or control character reaches
  the request line.
"""

from __future__ import annotations

from urllib.parse import unquote

import pytest
from hypothesis import given
from hypothesis import strategies as st

from meho_backplane.operations._branches import _substitute_path
from meho_backplane.operations._rfc6570 import RFC6570_PATH_OPERATORS

from ._fuzz_settings import FUZZ

_PIECES = st.sampled_from(
    [
        ".",
        "..",
        "/",
        "\\",
        "%2e",
        "%2E",
        "%2f",
        "%2F",
        "%5c",
        "%25",
        "%252e",
        "%252f",
        "?",
        "#",
        "&",
        ";",
        "=",
        "+",
        ":",
        "@",
        " ",
        "\t",
        "\n",
        "\x00",
        "a",
        "b1",
        "\uff0e",
        "\u2025",
        "%c0%ae",
        "%e2%80%a5",
    ]
)
_VALUES = st.lists(st.one_of(_PIECES, st.text(max_size=6)), max_size=24).map("".join)

# Every operator: the reserved forms ``+`` and ``#`` keep ``/`` and the other
# structural characters literal, the rest encode them.
_OPERATORS = st.sampled_from(["", *RFC6570_PATH_OPERATORS])

_HEAD = "/api/v1/items/"
_TAIL = "/details"


def _segments_after_one_decode(path: str) -> list[str]:
    return unquote(path).split("/")


@FUZZ
@given(value=_VALUES, operator=_OPERATORS)
def test_a_value_is_refused_or_stays_inside_the_template(value: str, operator: str) -> None:
    template = _HEAD + "{" + operator + "id}" + _TAIL
    try:
        path = _substitute_path(template, {"id": value})
    except ValueError as exc:
        assert "'..'" in str(exc)
        assert {".", ".."} & set(_segments_after_one_decode(value))
        return
    assert {".", ".."}.isdisjoint(_segments_after_one_decode(path))
    assert path.startswith(_HEAD)
    assert path.endswith(_TAIL)
    assert "?" not in path
    assert "#" not in path
    assert all(" " < char < "\x7f" for char in path), path


@FUZZ
@given(value=_VALUES, operator=st.sampled_from(["", ".", "/", ";", "?", "&"]))
def test_a_plain_value_is_one_path_part_and_reads_back_unchanged(value: str, operator: str) -> None:
    template = _HEAD + "{" + operator + "id}" + _TAIL
    try:
        path = _substitute_path(template, {"id": value})
    except ValueError:
        return
    assert path.count("/") == (_HEAD + _TAIL).count("/")
    assert unquote(path[len(_HEAD) : -len(_TAIL)]) == value


@FUZZ
@given(
    before=st.lists(st.sampled_from(["a", "b", "x.y", "..a", "a.."]), max_size=3),
    after=st.lists(st.sampled_from(["a", "b", "x.y", "..a", "a.."]), max_size=3),
    dots=st.sampled_from(["..", "%2e%2e", "%2E%2e", ".%2e", "%2e."]),
    operator=_OPERATORS,
)
def test_a_parent_directory_part_anywhere_in_the_value_is_refused(
    before: list[str], after: list[str], dots: str, operator: str
) -> None:
    value = "/".join([*before, dots, *after])
    with pytest.raises(ValueError, match=r"'\.\.'"):
        _substitute_path(_HEAD + "{" + operator + "id}", {"id": value})


@FUZZ
@given(value=st.one_of(st.integers(), st.floats(allow_nan=True), st.booleans(), st.none()))
def test_a_value_that_is_not_text_is_written_as_its_text(value: object) -> None:
    path = _substitute_path(_HEAD + "{id}", {"id": value})
    assert unquote(path[len(_HEAD) :]) == str(value)


def test_a_missing_value_is_refused() -> None:
    with pytest.raises(KeyError):
        _substitute_path(_HEAD + "{id}", {"other": "x"})
