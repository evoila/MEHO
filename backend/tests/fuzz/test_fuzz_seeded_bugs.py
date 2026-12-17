# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The fuzz checks catch a planted bug.

Each test plants a known malformed-input bug and runs the same check and
inputs the real fuzz tests use. The check must fail. A fuzz test that can
never fail would pass every night and prove nothing. The planted bug for the
API check is in ``api_fuzz.py``: Schemathesis is in the nightly group only.
"""

from __future__ import annotations

import json

import pytest
from hypothesis import given, settings

from meho_backplane.events.ingest.service import IngestPayloadError, _parse_json_or_fail

from ._fuzz_checks import assert_fails_closed
from .test_fuzz_parsers import webhook_bodies


def _parse_body_with_bug(raw: bytes) -> object:
    """The webhook body parser, with the planted bug: bytes that are not UTF-8."""
    try:
        return json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, RecursionError) as exc:
        raise IngestPayloadError("body is not valid JSON") from exc


def test_parser_check_catches_the_planted_bug() -> None:
    @settings(max_examples=200, database=None, derandomize=True)
    @given(body=webhook_bodies)
    def fuzz(body: bytes) -> None:
        assert_fails_closed(_parse_body_with_bug, body, (IngestPayloadError,))

    with pytest.raises(AssertionError, match="UnicodeDecodeError"):
        fuzz()


def test_parser_check_passes_the_real_parser_on_the_same_input() -> None:
    assert_fails_closed(_parse_json_or_fail, b"\xff\xfe", (IngestPayloadError,))
    assert_fails_closed(_parse_json_or_fail, b"[" * 100_000, (IngestPayloadError,))


def test_parser_check_lets_an_answer_and_an_allowed_error_through() -> None:
    assert_fails_closed(json.loads, "[1]", (ValueError,))
    assert_fails_closed(json.loads, "{", (ValueError,))
