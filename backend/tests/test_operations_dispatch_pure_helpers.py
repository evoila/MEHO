# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The pure helpers moved out of the dispatcher, with bad and edge inputs.

The helpers live in :mod:`meho_backplane.operations._dispatch`. The
dispatcher imports them back, so the old import path gives the same objects.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from meho_backplane.operations import dispatcher
from meho_backplane.operations._dispatch import descriptor_hints, terminal_error
from meho_backplane.operations._dispatch.terminal_error import (
    _TERMINAL_ERROR_INLINE_ISSUES,
    _TERMINAL_ERROR_ISSUE_TEXT_CAP,
    _TERMINAL_ERROR_ISSUES_BYTE_BUDGET,
    _TERMINAL_ERROR_TEXT_CUT_MARK,
    _bounded_issues,
    _composite_error_guidance,
    _composite_error_summary,
    _composite_terminal_error_code,
    _cut_text_to_bytes,
    _terminal_error_inline_fields,
)

_HINT_READERS = {
    "pagination_hint": descriptor_hints._pagination_hint_from_descriptor,
    "result_ordering": descriptor_hints._result_ordering_from_descriptor,
    "result_scalars": descriptor_hints._result_scalars_from_descriptor,
    "result_objects": descriptor_hints._result_objects_from_descriptor,
    "result_digest": descriptor_hints._result_digest_from_descriptor,
    "result_document": descriptor_hints._result_document_from_descriptor,
    "result_handle": descriptor_hints._result_handle_from_descriptor,
}


def _descriptor(**fields: Any) -> Any:
    base: dict[str, Any] = {
        "op_id": "demo.folder.create",
        "source_kind": "composite",
        "safety_level": "caution",
        "op_class": None,
        "tags": [],
        "llm_instructions": None,
    }
    base.update(fields)
    return SimpleNamespace(**base)


def _json_bytes(value: Any) -> int:
    return len(json.dumps(value).encode())


@pytest.mark.parametrize(
    "name",
    [
        *_HINT_READERS,
        "composite_terminal_error_code",
        "terminal_error_inline_fields",
        "composite_error_summary",
        "composite_error_guidance",
    ],
)
def test_old_dispatcher_import_path_gives_the_same_helper(name: str) -> None:
    attr = f"_{name}_from_descriptor" if name in _HINT_READERS else f"_{name}"
    module = descriptor_hints if name in _HINT_READERS else terminal_error
    assert getattr(dispatcher, attr) is getattr(module, attr)


# --- result hints ---------------------------------------------------------


@pytest.mark.parametrize("key", list(_HINT_READERS))
def test_hint_reader_returns_the_dict_it_finds(key: str) -> None:
    hint = {"always": True}
    descriptor = _descriptor(llm_instructions={key: hint, "other": {"x": 1}})
    assert _HINT_READERS[key](descriptor) is hint


@pytest.mark.parametrize("key", list(_HINT_READERS))
@pytest.mark.parametrize(
    "instructions",
    [None, [], "text", 0, {}, {"other_hint": {"always": True}}],
    ids=["none", "list", "string", "zero", "empty", "other-key"],
)
def test_hint_reader_returns_none_without_instructions(key: str, instructions: Any) -> None:
    assert _HINT_READERS[key](_descriptor(llm_instructions=instructions)) is None


@pytest.mark.parametrize("key", list(_HINT_READERS))
@pytest.mark.parametrize("value", [None, [], ["tail"], "tail", True, 3])
def test_hint_reader_refuses_a_hint_that_is_not_a_dict(key: str, value: Any) -> None:
    assert _HINT_READERS[key](_descriptor(llm_instructions={key: value})) is None


# --- composite terminal error --------------------------------------------


def test_error_issue_on_composite_gives_the_status_as_code() -> None:
    envelope = {"status": "create_error", "issues": [{"severity": "error", "message": "x"}]}
    assert _composite_terminal_error_code(_descriptor(), envelope) == "create_error"


@pytest.mark.parametrize("status", [None, "", 7, ["create_error"]])
def test_error_issue_without_usable_status_gives_composite_error(status: Any) -> None:
    envelope = {"status": status, "issues": [{"severity": "error"}]}
    assert _composite_terminal_error_code(_descriptor(), envelope) == "composite_error"


@pytest.mark.parametrize("source_kind", ["typed", "ingested"])
def test_error_issue_on_other_source_kind_is_not_a_failure(source_kind: str) -> None:
    envelope = {"status": "create_error", "issues": [{"severity": "error"}]}
    assert _composite_terminal_error_code(_descriptor(source_kind=source_kind), envelope) is None


@pytest.mark.parametrize(
    "envelope",
    [
        None,
        [],
        "create_error",
        {},
        {"status": "create_error"},
        {"status": "create_error", "issues": None},
        {"status": "create_error", "issues": {"severity": "error"}},
        {"status": "create_error", "issues": []},
        {"status": "rule_exists", "issues": [{"severity": "warning"}, {"severity": "info"}]},
        {"status": "create_error", "issues": ["error", None, 3, {"severity": "ERROR"}]},
    ],
    ids=[
        "none",
        "list",
        "string",
        "empty",
        "no-issues",
        "issues-none",
        "issues-dict",
        "issues-empty",
        "warnings-only",
        "malformed-issues",
    ],
)
def test_envelope_without_an_error_issue_is_not_a_failure(envelope: Any) -> None:
    assert _composite_terminal_error_code(_descriptor(), envelope) is None


def test_summary_uses_the_first_error_message() -> None:
    envelope = {
        "issues": [
            {"severity": "warning", "message": "slow"},
            {"severity": "error", "message": ""},
            {"severity": "error", "message": "datastore not found"},
            {"severity": "error", "message": "second"},
        ]
    }
    assert _composite_error_summary("create_error", envelope) == (
        "create_error: datastore not found"
    )


@pytest.mark.parametrize(
    "envelope",
    [{}, {"issues": None}, {"issues": [{"severity": "error", "message": 5}]}],
    ids=["no-issues", "issues-none", "message-not-text"],
)
def test_summary_without_a_message_is_the_code_alone(envelope: dict[str, Any]) -> None:
    assert _composite_error_summary("create_error", envelope) == "create_error"


def test_guidance_is_kept_for_an_ordinary_operation() -> None:
    envelope = {"guidance": "Give the login the Datastore.Allocate right."}
    assert _composite_error_guidance(_descriptor(), envelope) == envelope["guidance"]


@pytest.mark.parametrize("guidance", [None, "", 3, ["do this"]])
def test_guidance_that_is_not_text_is_dropped(guidance: Any) -> None:
    assert _composite_error_guidance(_descriptor(), {"guidance": guidance}) is None


@pytest.mark.parametrize(
    "fields",
    [
        {"op_class": "credential_write"},
        {"op_class": "credential_read"},
        {"tags": ["license-key"]},
    ],
    ids=["credential-write", "credential-read", "secret-tag"],
)
def test_guidance_is_dropped_for_an_operation_that_handles_a_secret(
    fields: dict[str, Any],
) -> None:
    # A made-up secret that an older connector copied into the guidance.
    envelope = {"guidance": "Use the password made-up-secret-9f3k"}
    assert _composite_error_guidance(_descriptor(**fields), envelope) is None


# --- bounded inline issues -----------------------------------------------


def test_short_text_is_kept_whole() -> None:
    assert _cut_text_to_bytes("short", 256) == "short"


def test_long_ascii_text_is_cut_to_the_cap_with_a_mark() -> None:
    cut = _cut_text_to_bytes("a" * 1000, 64)
    assert cut.endswith(_TERMINAL_ERROR_TEXT_CUT_MARK)
    assert _json_bytes(cut) - 2 <= 64


def test_non_ascii_text_is_cut_by_its_escaped_size() -> None:
    cut = _cut_text_to_bytes("ü" * 200, 64)
    assert cut.endswith(_TERMINAL_ERROR_TEXT_CUT_MARK)
    assert _json_bytes(cut) - 2 <= 64


def test_no_issues_gives_an_empty_view() -> None:
    assert _bounded_issues([]) == {"issues": [], "issues_total": 0}


def test_error_entries_come_first_and_keep_their_order() -> None:
    issues: list[Any] = [{"severity": "warning", "n": i} for i in range(10)]
    issues.append({"severity": "error", "n": "last"})
    view = _bounded_issues(issues)
    assert view["issues_total"] == 11
    assert len(view["issues"]) == _TERMINAL_ERROR_INLINE_ISSUES
    assert view["issues"][-1] == {"severity": "error", "n": "last"}
    assert [item["n"] for item in view["issues"][:-1]] == [0, 1, 2, 3]


def test_long_issue_text_is_capped_and_the_list_stays_in_budget() -> None:
    issues = [{"severity": "error", "message": "x" * 5000} for _ in range(20)]
    view = _bounded_issues(issues)
    assert view["issues_total"] == 20
    assert view["issues"]
    assert _json_bytes(view["issues"]) <= _TERMINAL_ERROR_ISSUES_BYTE_BUDGET
    for item in view["issues"]:
        assert _json_bytes(item["message"]) - 2 <= _TERMINAL_ERROR_ISSUE_TEXT_CAP


def test_wrong_type_entries_are_counted_and_kept_as_they_are() -> None:
    view = _bounded_issues([None, "text", 3])
    assert view == {"issues": [None, "text", 3], "issues_total": 3}


def test_inline_fields_keep_status_summary_and_bounded_issues() -> None:
    envelope = {
        "status": "create_error",
        "summary": "Could not create the folder.",
        "items": list(range(500)),
        "issues": [{"severity": "error", "message": "parent is ambiguous"}],
    }
    assert _terminal_error_inline_fields(envelope) == {
        "status": "create_error",
        "summary": "Could not create the folder.",
        "issues": [{"severity": "error", "message": "parent is ambiguous"}],
        "issues_total": 1,
    }


@pytest.mark.parametrize("issues", [None, "error", {"severity": "error"}])
def test_inline_fields_skip_issues_that_are_not_a_list(issues: Any) -> None:
    assert _terminal_error_inline_fields({"status": "create_error", "issues": issues}) == {
        "status": "create_error"
    }
