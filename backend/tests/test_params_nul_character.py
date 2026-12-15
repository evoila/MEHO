# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A call with a NUL character in a text param gets the bad-input answer.

The database cannot store a NUL character, and a call that waits for
approval is stored with its params. So the params check refuses such a
call first, for every operation, and names the param.

* The rule alone: every spot, the path, what passes, the count above ten.
* A change that waits and a read that runs at once: the bad-input answer,
  nothing waits and nothing runs.
* The preview gives the same answer as the call.
* The tool-call row of each refusal is stored and holds no NUL character.
* A text with a newline or a tab is handled as before.

``tests/integration/test_params_nul_character_pg.py`` runs the same calls
on PostgreSQL.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any
from uuid import UUID

import pytest

from meho_backplane.connectors.registry import clear_registry
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._errors import result_invalid_params
from meho_backplane.operations._validate import params_errors, validate_params
from meho_backplane.operations.meta_tools import preview_operation
from meho_backplane.operations.param_text_rule import (
    MAX_ENTRIES,
    NUL_CHARACTER_VALIDATOR,
    nul_character_errors,
)
from tests import _params_nul_character_helpers as helpers
from tests._params_nul_character_helpers import (
    CHANGE_OP,
    CONNECTOR_ID,
    READ_OP,
    approval_requests,
    call,
    call_tool,
    holds_nul,
    person,
    refused_paths,
    tool_rows,
)
from tests.mcp_test_fixtures import (
    isolated_registry,  # noqa: F401 -- pytest-discovered autouse fixture
    required_settings_env,  # noqa: F401 -- pytest-discovered autouse fixture
)

_TENANT = UUID("00000000-0000-0000-0000-0000000080a8")

#: Params with one NUL character, and the path the answer must name.
_SPOTS = [
    pytest.param({"name": "a\x00b"}, "$.name", id="top-level-text"),
    pytest.param({"name": "\x00"}, "$.name", id="only-the-character"),
    pytest.param({"labels": ["ok", "b\x00"]}, "$.labels[1]", id="text-in-a-list"),
    pytest.param({"spec": {"owner": {"note": "x\x00"}}}, "$.spec.owner.note", id="nested-text"),
    pytest.param({"spec": {"ok": 1, "ke\x00y": "v"}}, "$.spec.<key 2>", id="key-name"),
]

#: Texts the database stores, so the rule lets them through.
_STORABLE = [
    pytest.param("line one\nline two", id="newline"),
    pytest.param("col\tcol", id="tab"),
    pytest.param("a\r\nb", id="carriage-return"),
    pytest.param("\\u0000", id="the-six-characters-backslash-u-0000"),
    pytest.param("\\0", id="backslash-zero"),
    pytest.param("\x01\x1f\x7f", id="other-control-characters"),
    pytest.param("", id="empty"),
]


@pytest.fixture(autouse=True)
async def _stand_in_ops(
    required_settings_env: None,  # noqa: F811 -- the settings must be set first
    isolated_registry: None,  # noqa: F811 -- the tools must be registered first
) -> AsyncIterator[None]:
    clear_registry()
    reset_dispatcher_caches()
    helpers.ran.clear()
    await helpers.register_stand_in_ops()
    yield
    clear_registry()
    reset_dispatcher_caches()


# --- the rule alone -----------------------------------------------------------


@pytest.mark.parametrize(("params", "path"), _SPOTS)
def test_the_rule_names_the_param_and_never_holds_the_text(
    params: dict[str, Any], path: str
) -> None:
    entries = nul_character_errors(params)

    assert [entry["path"] for entry in entries] == [path]
    assert set(entries[0]) == {"path", "validator", "expected", "remediation"}
    assert entries[0]["validator"] == NUL_CHARACTER_VALIDATOR
    assert not holds_nul(entries)


@pytest.mark.parametrize("text", _STORABLE)
def test_a_text_the_database_stores_passes(text: str) -> None:
    assert nul_character_errors({"name": text, "labels": [text], "spec": {text: text}}) == []


def test_values_that_are_not_text_pass() -> None:
    params = {"count": 0, "on": False, "none": None, "ratio": 0.0, "list": [], "map": {}}

    assert nul_character_errors(params) == []


def test_every_bad_spot_is_named_in_the_order_sent() -> None:
    params = {"name": "a\x00", "spec": {"k\x00": "v\x00", "fine": "x"}, "labels": ["\x00"]}

    assert [entry["path"] for entry in nul_character_errors(params)] == [
        "$.name",
        "$.spec.<key 1>",
        "$.spec.<key 1>",
        "$.labels[0]",
    ]


def test_a_key_name_and_a_text_get_their_own_words() -> None:
    key_entry, text_entry = nul_character_errors({"spec": {"k\x00": "v\x00"}})

    assert key_entry["expected"].startswith("key name without a NUL character")
    assert text_entry["expected"].startswith("text without a NUL character")


def test_every_bad_spot_is_counted_and_the_first_ten_are_named() -> None:
    entries = nul_character_errors({"labels": ["\x00"] * (MAX_ENTRIES * 50)})

    assert len(entries) == MAX_ENTRIES * 50
    assert [entry["path"] for entry in entries[:MAX_ENTRIES]] == [
        f"$.labels[{index}]" for index in range(MAX_ENTRIES)
    ]
    assert {entry["path"] for entry in entries[MAX_ENTRIES:]} == {"$"}
    assert {entry["validator"] for entry in entries} == {NUL_CHARACTER_VALIDATOR}
    assert {frozenset(entry) for entry in entries} == {
        frozenset({"path", "validator", "expected", "remediation"})
    }


def test_ten_bad_spots_are_all_named() -> None:
    entries = nul_character_errors({"labels": ["\x00"] * MAX_ENTRIES})

    assert [entry["path"] for entry in entries] == [
        f"$.labels[{index}]" for index in range(MAX_ENTRIES)
    ]
    assert result_invalid_params(READ_OP, entries, 0.0).extras["validation_errors_suppressed"] == 0


def test_params_nested_very_deep_do_not_end_the_check() -> None:
    params: dict[str, Any] = {"name": "a\x00"}
    for _ in range(5000):
        params = {"spec": params}

    [entry] = nul_character_errors(params)

    assert entry["validator"] == NUL_CHARACTER_VALIDATOR


def test_a_stored_entry_names_a_sent_key_by_its_place() -> None:
    params = {"name": "a\x00", "extra": {"token-like-key": "b\x00"}}

    entries = nul_character_errors(params, stored=True, fields={"name"})

    assert [entry["path"] for entry in entries] == ["$.name", "$.<key 2>.<key 1>"]


def test_the_rule_comes_before_the_schema_and_is_the_whole_list() -> None:
    schema = {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["size"]}

    entries = validate_params(schema, {"name": "a\x00b"})

    assert [(entry["path"], entry["validator"]) for entry in entries] == [
        ("$.name", NUL_CHARACTER_VALIDATOR)
    ]


@pytest.mark.parametrize("schema", [{}, {"type": "object"}], ids=["no-schema", "open-schema"])
def test_the_rule_holds_for_an_operation_without_a_schema(schema: dict[str, Any]) -> None:
    [entry] = validate_params(schema, {"anything": "a\x00b"})

    assert entry["path"] == "$.anything"


def test_the_rule_names_stored_keys_by_place_through_the_params_check() -> None:
    schema = {"type": "object", "properties": {"name": {"type": "string"}}}

    entries = validate_params(schema, {"name": "ok", "sent": "a\x00"}, stored=True)

    assert [entry["path"] for entry in entries] == ["$.<key 2>"]


def test_the_operations_own_check_does_not_replace_the_rule() -> None:
    entries = validate_params({"type": "object"}, {"name": "a\x00"})

    assert params_errors(READ_OP, {"name": "a\x00"}, entries) == entries


# --- a call ---------------------------------------------------------------------


@pytest.mark.parametrize("op_id", [CHANGE_OP, READ_OP])
async def test_fifteen_bad_texts_give_ten_entries_and_five_left_out(op_id: str) -> None:
    result = await call(person(_TENANT), op_id, {"labels": ["a\x00"] * 15})

    assert result.status == "error", result.error
    assert result.error == "invalid_params: 15 validation error(s); showing the first 10"
    assert refused_paths(result.extras) == [f"$.labels[{index}]" for index in range(10)]
    assert result.extras["validation_errors_suppressed"] == 5
    assert not holds_nul(result.model_dump(mode="json"))
    assert await approval_requests(_TENANT) == []
    assert helpers.ran == []


@pytest.mark.parametrize(("params", "path"), _SPOTS)
async def test_a_change_that_waits_gets_the_bad_input_answer_and_no_request(
    params: dict[str, Any], path: str
) -> None:
    result = await call(person(_TENANT), CHANGE_OP, params)

    assert result.status == "error", result.error
    assert refused_paths(result.extras) == [path]
    assert not holds_nul(result.model_dump(mode="json"))
    assert await approval_requests(_TENANT) == []
    assert helpers.ran == []


@pytest.mark.parametrize(("params", "path"), _SPOTS)
async def test_a_read_that_runs_at_once_gets_the_bad_input_answer_and_does_not_run(
    params: dict[str, Any], path: str
) -> None:
    result = await call(person(_TENANT), READ_OP, params)

    assert result.status == "error", result.error
    assert refused_paths(result.extras) == [path]
    assert not holds_nul(result.model_dump(mode="json"))
    assert helpers.ran == []


@pytest.mark.parametrize("op_id", [CHANGE_OP, READ_OP])
async def test_the_preview_gives_the_same_answer_as_the_call(op_id: str) -> None:
    arguments = {"connector_id": CONNECTOR_ID, "op_id": op_id, "params": {"name": "a\x00b"}}

    preview = await preview_operation(person(_TENANT), arguments)

    if op_id == READ_OP:
        # A read that is not ingested has no preview; the call still refuses it.
        assert preview["status"] == "unavailable"
        return
    assert preview["status"] == "error"
    assert refused_paths(preview["extras"]) == ["$.name"]
    assert not holds_nul(preview)


async def test_a_preview_with_fifteen_bad_texts_names_ten_and_says_five_left_out() -> None:
    params = {"labels": ["a\x00"] * 15}
    arguments = {"connector_id": CONNECTOR_ID, "op_id": CHANGE_OP, "params": params}

    preview = await preview_operation(person(_TENANT), arguments)
    called = await call(person(_TENANT), CHANGE_OP, params)

    assert preview["status"] == "error"
    assert refused_paths(preview["extras"]) == [f"$.labels[{index}]" for index in range(10)]
    assert preview["extras"]["validation_errors_suppressed"] == 5
    assert preview["extras"] == called.extras
    assert not holds_nul(preview)


@pytest.mark.parametrize("op_id", [CHANGE_OP, READ_OP])
async def test_the_tool_call_row_of_the_refusal_is_stored_without_the_character(
    op_id: str,
) -> None:
    result = await call_tool(person(_TENANT), op_id, {"name": "a\x00b"})

    assert result["status"] == "error"
    assert refused_paths(result["extras"]) == ["$.name"]
    [row] = await tool_rows(_TENANT)
    assert row.status_code == 400
    assert row.payload["result_status"] == "error"
    assert row.payload["error_code"] == "invalid_params"
    assert not holds_nul(row.payload)
    assert await approval_requests(_TENANT) == []
    assert helpers.ran == []


# --- a text with a newline or a tab is handled as before -------------------------


@pytest.mark.parametrize("text", _STORABLE)
async def test_a_read_with_a_storable_text_runs_with_the_text_unchanged(text: str) -> None:
    result = await call(person(_TENANT), READ_OP, {"name": text})

    assert result.status == "ok", result.error
    assert helpers.ran == [{"name": text}]


@pytest.mark.parametrize("text", _STORABLE)
async def test_a_change_with_a_storable_text_waits_with_the_text_unchanged(text: str) -> None:
    result = await call(person(_TENANT), CHANGE_OP, {"name": text})

    assert result.status == "awaiting_approval", result.error
    [request] = await approval_requests(_TENANT)
    assert request.params == {"name": text}
    assert helpers.ran == []
