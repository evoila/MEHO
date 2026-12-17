# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Fuzz :func:`ps_single_quote` with generated text.

PowerShell reads five characters as a single quote: ``'`` and the curly
quotes U+2018, U+2019, U+201A and U+201B. A value that can close the quoted
string early can run its own commands in the script MEHO sends to a Windows
server. The tests read the quoted text back the way PowerShell does and check
that the string ends exactly at the last character, whatever the value holds,
and that the value comes back unchanged.
"""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from meho_backplane.connectors._shared.pwsh import ps_single_quote

from ._fuzz_settings import FUZZ

_QUOTES = "'\u2018\u2019\u201a\u201b"

# Text that leans on what could break out of a quoted string: every quote
# PowerShell knows, the double quotes (which are not special in a
# single-quoted string), the characters that start expansion or end a
# statement, line ends and other control characters, plus any other text.
_RISKY = st.sampled_from(
    [
        *_QUOTES,
        '"',
        "\u201c",
        "\u201d",
        "$",
        "`",
        ";",
        "|",
        "&",
        "(",
        ")",
        "{",
        "}",
        "\n",
        "\r",
        "\x00",
        "\x1b",
        "\u2028",
        "\u0085",
        "#",
        "<#",
        "#>",
    ]
)
_VALUES = st.lists(st.one_of(_RISKY, st.text(max_size=8)), max_size=40).map("".join)


def _read_back(literal: str) -> tuple[str, int]:
    """Read *literal* as PowerShell reads a single-quoted string.

    Returns the text inside and the index just after the closing quote. Two
    quote characters in a row are one quote of text; a lone one ends the
    string. Raises :class:`AssertionError` when the string never closes.
    """
    assert literal[0] in _QUOTES
    text: list[str] = []
    i = 1
    while i < len(literal):
        char = literal[i]
        if char in _QUOTES:
            if i + 1 < len(literal) and literal[i + 1] in _QUOTES:
                text.append(char)
                i += 2
                continue
            return "".join(text), i + 1
        text.append(char)
        i += 1
    raise AssertionError(f"quoted string never closes: {literal!r}")


@FUZZ
@given(_VALUES)
def test_a_value_never_closes_the_quoted_string_early(value: str) -> None:
    literal = ps_single_quote(value)
    text, end = _read_back(literal)
    assert end == len(literal)
    assert text == value


@FUZZ
@given(st.text(alphabet=_QUOTES, min_size=1, max_size=30))
def test_a_value_made_only_of_quotes_comes_back_unchanged(value: str) -> None:
    literal = ps_single_quote(value)
    assert len(literal) == 2 * len(value) + 2
    assert _read_back(literal) == (value, len(literal))


@FUZZ
@given(
    st.one_of(
        st.none(),
        st.booleans(),
        st.integers(),
        st.floats(allow_nan=True),
        st.binary(max_size=8),
        st.lists(st.text(max_size=4), max_size=3),
        st.dictionaries(st.text(max_size=4), st.text(max_size=4), max_size=2),
    )
)
def test_a_value_that_is_not_text_is_refused(value: object) -> None:
    with pytest.raises(TypeError):
        ps_single_quote(value)  # type: ignore[arg-type]


def test_the_empty_value_is_an_empty_string() -> None:
    assert ps_single_quote("") == "''"
