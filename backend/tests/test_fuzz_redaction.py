# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Fuzz the default redaction policy with generated secrets in any text.

Every connector answer goes through :func:`redact` with the default policy
before an agent, a stored result or an audit row sees it. The tests make up
secrets of each shape the default policy knows -- vendor tokens, a JWT, a
``Bearer`` token, a labelled password, an ``Authorization`` header, the user
part of a URL and a PEM private key -- put them inside generated text
(any Unicode, control characters, quotes, line ends), place that text at
some depth in an answer, and check that:

* neither the secret nor its last 12 characters is left anywhere in the
  answer after redaction;
* the result is the same for two tenants (the default rules belong to no
  tenant);
* running redaction again changes nothing;
* any answer keeps its shape: the same keys, the same list lengths, and
  every value that is not text unchanged.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from hypothesis import assume, given
from hypothesis import strategies as st

from meho_backplane.redaction.engine import redact
from meho_backplane.redaction.resolver import get_default_policy

from ._fuzz_settings import FUZZ

_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_UPPER_DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_B64URL = _ALNUM + "-_"
_B64 = _ALNUM + "+/"


def _chars(alphabet: str, low: int, high: int) -> st.SearchStrategy[str]:
    return st.text(alphabet=alphabet, min_size=low, max_size=high)


#: Each strategy gives ``(text to plant, the secret inside it)``.
_SECRETS: list[st.SearchStrategy[tuple[str, str]]] = [
    _chars(_ALNUM, 24, 40).map(lambda body: (f"ghp_{body}",) * 2),
    st.tuples(_chars(_ALNUM, 22, 22), _chars(_ALNUM, 59, 59)).map(
        lambda parts: (f"github_pat_{parts[0]}_{parts[1]}",) * 2
    ),
    _chars(_B64URL, 24, 40).map(lambda body: (f"glpat-{body}",) * 2),
    _chars(_UPPER_DIGITS, 16, 16).map(lambda body: (f"AKIA{body}",) * 2),
    _chars(_ALNUM, 24, 40).map(lambda body: (f"sk_live_{body}",) * 2),
    st.tuples(_chars("0123456789", 8, 14), _chars(_ALNUM, 18, 26)).map(
        lambda parts: (f"xoxb-{parts[0]}-{parts[1]}",) * 2
    ),
    st.tuples(*(_chars(_B64URL, 16, 40) for _ in range(3))).map(
        lambda parts: (f"eyJ{parts[0]}.{parts[1]}.{parts[2]}",) * 2
    ),
    _chars(_B64 + "=._~", 16, 60).map(lambda token: (f"Bearer {token}", token)),
    st.tuples(
        st.sampled_from(["password", "PASSWORD", "api_key", "client_secret", "DB_PW", "token"]),
        st.sampled_from(["=", ": ", " = ", ":"]),
        _chars(_ALNUM + "!$%&()+,-./;<>?@[]^_{|}", 12, 40),
    ).map(lambda parts: (f"{parts[0]}{parts[1]}{parts[2]}", parts[2])),
    st.tuples(
        st.sampled_from(["Basic", "Bearer", "Digest", "Negotiate"]), _chars(_B64, 16, 60)
    ).map(lambda parts: (f"Authorization: {parts[0]} {parts[1]}", parts[1])),
    st.tuples(_chars("abcdefgh", 3, 8), _chars(_ALNUM, 16, 32)).map(
        lambda parts: (f"https://{parts[0]}:{parts[1]}@host.example/path", parts[1])
    ),
    st.tuples(
        st.sampled_from(["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "]),
        st.lists(_chars(_B64, 64, 64), min_size=1, max_size=4),
    ).map(
        lambda parts: (
            f"-----BEGIN {parts[0]}PRIVATE KEY-----\n"
            + "\n".join(parts[1])
            + f"\n-----END {parts[0]}PRIVATE KEY-----",
            parts[1][-1],
        )
    ),
]

#: A character that ends a word, so the planted text starts and ends where a
#: real one would: after a space, a quote, a bracket, a line end.
_EDGES = st.sampled_from(
    [" ", "\n", "\r\n", "\t", '"', "'", "(", ")", "[", "]", ",", ";", "<", ">"]
)
_FILLER = st.text(max_size=30)


def _wrap(text: str) -> Callable[[Any], Any]:
    """The places an answer can hold a text: alone, in a map, in rows, deep down."""
    return lambda pick: [
        text,
        {"message": text},
        ["first row", text, "last row"],
        {"items": [{"name": "vm-1", "notes": [text]}], "count": 1},
        [{"line": text, "level": "info"}],
    ][pick]


@st.composite
def _planted(draw: st.DrawFn) -> tuple[Any, str]:
    text, secret = draw(st.one_of(*_SECRETS))
    before, after = draw(_FILLER), draw(_FILLER)
    tail = secret[-12:]
    assume(tail not in before and tail not in after)
    full = before + draw(_EDGES) + text + draw(_EDGES) + after
    payload = _wrap(full)(draw(st.integers(min_value=0, max_value=4)))
    return payload, secret


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


@FUZZ
@given(_planted())
def test_a_planted_secret_leaves_no_trace(planted: tuple[Any, str]) -> None:
    payload, secret = planted
    result = redact(payload, get_default_policy())
    out = _dump(result.redacted)
    assert secret not in out
    assert secret[-12:] not in out
    assert result.manifest


@FUZZ
@given(_planted())
def test_two_tenants_get_the_same_redaction(planted: tuple[Any, str]) -> None:
    payload, _secret = planted
    policy = get_default_policy()
    first = redact(payload, policy, tenant="tenant-a", connector_id="vmware", op="vm.list")
    second = redact(payload, policy, tenant="tenant-b", connector_id="vmware", op="vm.list")
    assert first == second


@FUZZ
@given(_planted())
def test_redacting_twice_changes_nothing(planted: tuple[Any, str]) -> None:
    payload, _secret = planted
    policy = get_default_policy()
    once = redact(payload, policy).redacted
    assert redact(once, policy).redacted == once


_JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=40),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=8), children, max_size=4)
    ),
    max_leaves=25,
)


def _assert_same_shape(before: Any, after: Any) -> None:
    if isinstance(before, dict):
        assert isinstance(after, dict)
        assert list(after) == list(before)
        for key in before:
            _assert_same_shape(before[key], after[key])
    elif isinstance(before, list):
        assert isinstance(after, list)
        assert len(after) == len(before)
        for old, new in zip(before, after, strict=True):
            _assert_same_shape(old, new)
    elif isinstance(before, str):
        assert isinstance(after, str)
    else:
        assert after == before
        assert type(after) is type(before)


@FUZZ
@given(_JSON)
def test_any_answer_keeps_its_shape(payload: Any) -> None:
    _assert_same_shape(payload, redact(payload, get_default_policy()).redacted)
