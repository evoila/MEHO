# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the shared URL path check (``connectors/_shared/url_safety.py``).

Every unsafe value must be refused with the same fixed message, and the
message must never hold the value, because the value may be a secret.
"""

from __future__ import annotations

import logging
import traceback
from collections.abc import Callable

import pytest

from meho_backplane.connectors._shared.url_safety import (
    MAX_SEGMENT_LENGTH,
    UnsafePathSegmentError,
    vendor_path,
    vendor_segment,
)
from meho_backplane.own_message import ConnectorOwnMessage

# A made-up secret. It must never show up in an error, its repr, its
# traceback or the logs.
_FAKE_SECRET = "made-up-secret-Value-7731"

_FIXED_MESSAGE = "a URL path part is not safe to send to the vendor"


# -- values that pass ---------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("vm-123", "vm-123"),
        ("datastore1", "datastore1"),
        ("a.b", "a.b"),
        ("...", "..."),
        (".hidden", ".hidden"),
        ("x..y", "x..y"),
        ("under_score~tilde", "under_score~tilde"),
        # Characters that are legal in a path part are encoded, so they stay
        # inside it.
        ("ns:name", "ns%3Aname"),
        ("a;b=c", "a%3Bb%3Dc"),
        ("...;x", "...%3Bx"),
        ("a..;", "a..%3B"),
        ("user@realm", "user%40realm"),
        ("a+b&c", "a%2Bb%26c"),
    ],
)
def test_safe_value_passes_and_is_encoded(value: str, expected: str) -> None:
    assert vendor_segment(value) == expected


def test_vendor_path_joins_parts_with_a_leading_slash() -> None:
    assert vendor_path("api", "vms", "vm-123") == "/api/vms/vm-123"


def test_vendor_path_with_one_part() -> None:
    assert vendor_path("health") == "/health"


def test_vendor_path_encodes_each_part() -> None:
    assert vendor_path("api", "ns:name") == "/api/ns%3Aname"


# -- values that are refused --------------------------------------------------


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        # Wrong type.
        (None, "wrong_type"),
        (b"vm-1", "wrong_type"),
        (bytearray(b"vm-1"), "wrong_type"),
        (123, "wrong_type"),
        (1.5, "wrong_type"),
        (True, "wrong_type"),
        (["vm-1"], "wrong_type"),
        ({"id": "vm-1"}, "wrong_type"),
        (object(), "wrong_type"),
        # Empty and dot parts.
        ("", "empty"),
        (".", "dot_segment"),
        ("..", "dot_segment"),
        # Dot and empty parts hidden behind a ``;`` part (matrix parameter).
        ("..;", "dot_segment"),
        ("..;jsessionid=1", "dot_segment"),
        (".;", "dot_segment"),
        (".;x=1", "dot_segment"),
        (";", "empty"),
        (";foo", "empty"),
        (";;", "empty"),
        # Raw separators.
        ("../etc", "separator"),
        ("a/b", "separator"),
        ("/", "separator"),
        ("/abs", "separator"),
        ("a\\b", "separator"),
        ("..\\..\\x", "separator"),
        ("vm?x=1", "separator"),
        ("vm#frag", "separator"),
        ("?", "separator"),
        ("#", "separator"),
        # Encoded values (any ``%``), upper and lower case.
        ("%2f", "encoded"),
        ("%2F", "encoded"),
        ("a%2fb", "encoded"),
        ("%2e%2e", "encoded"),
        ("%2E%2E", "encoded"),
        ("..%2f", "encoded"),
        ("%5c", "encoded"),
        ("%252f", "encoded"),
        ("%00", "encoded"),
        ("100%", "encoded"),
        # Whitespace.
        (" ", "whitespace_or_control"),
        ("vm 1", "whitespace_or_control"),
        (" vm", "whitespace_or_control"),
        ("vm ", "whitespace_or_control"),
        ("\t", "whitespace_or_control"),
        ("vm\n", "whitespace_or_control"),
        ("vm\r\nHost: x", "whitespace_or_control"),
        ("\x0b", "whitespace_or_control"),
        ("\x0c", "whitespace_or_control"),
        # Control characters and the null byte.
        ("\x00", "whitespace_or_control"),
        ("vm\x00", "whitespace_or_control"),
        ("\x1b[0m", "whitespace_or_control"),
        ("\x7f", "whitespace_or_control"),
        # Non-ASCII: look-alike slashes and dots, wide spaces, letters.
        ("\u2215", "non_ascii"),  # division slash
        ("\uff0f", "non_ascii"),  # fullwidth slash
        ("\u2024\u2024", "non_ascii"),  # one-dot leaders
        ("\u00a0", "non_ascii"),  # no-break space
        ("\u3000", "non_ascii"),  # ideographic space
        ("\u200b", "non_ascii"),  # zero-width space
        ("caf\u00e9", "non_ascii"),
        ("\U0001f600", "non_ascii"),
        ("\x85", "non_ascii"),  # next line
    ],
)
def test_unsafe_value_is_refused(value: object, reason: str) -> None:
    with pytest.raises(UnsafePathSegmentError) as caught:
        vendor_segment(value)
    assert caught.value.reason == reason
    assert str(caught.value) == f"{_FIXED_MESSAGE} ({reason})"


def test_value_at_the_length_limit_passes() -> None:
    value = "a" * MAX_SEGMENT_LENGTH
    assert vendor_segment(value) == value


@pytest.mark.parametrize("value", ["a" * (MAX_SEGMENT_LENGTH + 1), "../" * 100_000])
def test_value_over_the_length_limit_is_refused(value: str) -> None:
    with pytest.raises(UnsafePathSegmentError) as caught:
        vendor_segment(value)
    assert caught.value.reason == "too_long"
    assert str(caught.value) == f"{_FIXED_MESSAGE} (too_long)"


def test_refusal_is_a_value_error() -> None:
    with pytest.raises(ValueError):
        vendor_segment("..")


def test_str_subclass_is_checked_like_str() -> None:
    class Name(str):
        __slots__ = ()

    assert vendor_segment(Name("vm-1")) == "vm-1"
    with pytest.raises(UnsafePathSegmentError) as caught:
        vendor_segment(Name("../x"))
    assert caught.value.reason == "separator"


def test_vendor_path_with_no_parts_is_refused() -> None:
    with pytest.raises(UnsafePathSegmentError) as caught:
        vendor_path()
    assert caught.value.reason == "empty"


@pytest.mark.parametrize(
    "parts",
    [
        ("api", ".."),
        ("..", "api"),
        ("api", "vms/../../admin"),
        ("api", "%2e%2e", "admin"),
        ("api", ""),
        ("api", None),
        ("api", 7),
        ("api/v1", "vms"),
        ("api", "vm 1"),
        ("api", "vm\x00"),
    ],
)
def test_vendor_path_refuses_any_unsafe_part(parts: tuple[object, ...]) -> None:
    with pytest.raises(UnsafePathSegmentError):
        vendor_path(*parts)


# -- the error never holds the value ------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        f"../{_FAKE_SECRET}",
        f"{_FAKE_SECRET}/x",
        f"{_FAKE_SECRET}%2f",
        f"{_FAKE_SECRET} ",
        f"{_FAKE_SECRET}\x00",
        f"{_FAKE_SECRET}\u00e9",
        f"{_FAKE_SECRET}?q",
        _FAKE_SECRET.encode(),
        f"..;{_FAKE_SECRET}",
        _FAKE_SECRET * (MAX_SEGMENT_LENGTH // len(_FAKE_SECRET) + 1),
    ],
)
def test_refusal_never_holds_the_value(value: object, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    with pytest.raises(UnsafePathSegmentError) as caught:
        vendor_path("api", value)
    error = caught.value
    rendered = "".join(traceback.format_exception_only(type(error), error))
    for text in (str(error), repr(error), rendered, *map(repr, error.args)):
        assert _FAKE_SECRET not in text
    assert error.__cause__ is None
    assert error.__context__ is None
    assert _FAKE_SECRET not in caplog.text
    assert vars(error) == {"reason": error.reason}


def test_every_refusal_has_the_same_message_apart_from_the_reason() -> None:
    messages = set()
    for value in ("..", "a/b", "%2f", " ", "\x00", "\u00e9", None, ""):
        with pytest.raises(UnsafePathSegmentError) as caught:
            vendor_segment(value)
        messages.add(str(caught.value).rsplit(" (", 1)[0])
    assert messages == {_FIXED_MESSAGE}


@pytest.mark.parametrize(
    "call",
    [
        lambda: vendor_segment(f"../{_FAKE_SECRET}"),
        lambda: vendor_segment(None),
        lambda: vendor_path(),
        lambda: vendor_path("api", f"{_FAKE_SECRET}/x"),
    ],
)
def test_refusal_inside_an_except_block_hides_the_error_being_handled(
    call: Callable[[], object], caplog: pytest.LogCaptureFixture
) -> None:
    # A caller may call the helper while it handles another error that holds
    # a secret. The refusal must not carry that error along.
    caplog.set_level(logging.DEBUG)
    logger = logging.getLogger("test_connector_url_safety")
    try:
        raise RuntimeError(f"outer error with {_FAKE_SECRET}")
    except RuntimeError:
        try:
            call()
        except UnsafePathSegmentError as error:
            caught = error
            logger.exception("refused")
    assert caught.__cause__ is None
    assert caught.__suppress_context__ is True
    rendered = "".join(traceback.format_exception(caught))
    assert _FAKE_SECRET not in rendered
    assert "RuntimeError" not in rendered
    assert "refused" in caplog.text
    assert _FAKE_SECRET not in caplog.text


def test_refusal_carries_the_own_message_mark() -> None:
    # An operation that sends a secret still shows this fixed message.
    with pytest.raises(UnsafePathSegmentError) as caught:
        vendor_segment("..")
    assert isinstance(caught.value, ConnectorOwnMessage)
