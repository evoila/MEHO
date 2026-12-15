# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A log read of ``[time, line]`` pairs, oldest or newest first: a private key is hidden.

``loki.query`` and ``loki.query_range`` answer ``data.result[].values`` as
``[time, line]`` pairs, newest first by default. The engine joins a list of
lists of one length by position, like a list of objects, and the two key
rules read the lines oldest first, because Loki says the time is at
position 0. Each entry stays at its place in the answer. With the ``mask``
action a key block keeps no character. Every key text here is made up.
"""

from __future__ import annotations

import json
import time
from typing import Any, Final

import pytest

import meho_backplane.connectors.loki  # noqa: F401  (declares where the entry time is)
from meho_backplane.redaction import (
    RedactionPolicy,
    RedactionResult,
    apply_connector_boundary_redaction,
    get_default_policy,
    redact,
)
from meho_backplane.redaction.entry_time import entry_time_key, time_order
from meho_backplane.redaction.flight_recorder._content import _CONTENT_POLICY, scrub_content
from meho_backplane.redaction.flight_recorder.span import redact_span
from tests._time_limits import check_time_limit, fastest_times, wallclock_limit
from tests.test_redaction_engine import _timed

_TAIL: Final = "[REDACTED:pem_private_key_tail]"
_BLOCK: Final = "[REDACTED:pem_private_key]"
_BODY: Final = ("madeupbodyone", "madeupbodytwo")


def _key_line(kind: str) -> str:
    return f"-----{kind} RSA " + "PRIVATE " + "KEY-----"


def _key_lines() -> list[str]:
    return ["plain0", _key_line("BEGIN"), *_BODY, _key_line("END"), "plain1"]


def _pairs(lines: list[str], *, newest_first: bool, start: int = 0) -> list[list[str]]:
    """Loki ``values``: one ``[nanoseconds, line]`` pair per line, oldest line first in *lines*."""
    pairs = [
        [str(1_700_000_000_000_000_000 + (start + i) * 1000), line] for i, line in enumerate(lines)
    ]
    return pairs[::-1] if newest_first else pairs


def _answer(*streams: list[list[str]]) -> dict[str, Any]:
    return {
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": [{"stream": {"app": f"app{i}"}, "values": v} for i, v in enumerate(streams)],
        },
    }


def _redacted_answer(answer: dict[str, Any], op: str = "loki.query_range") -> dict[str, Any]:
    result: dict[str, Any] = apply_connector_boundary_redaction(
        answer, connector_id="loki", tenant=None, op=op
    ).redacted
    return result


def _lines(answer: dict[str, Any], stream: int = 0) -> list[str]:
    return [pair[1] for pair in answer["data"]["result"][stream]["values"]]


def _times(answer: dict[str, Any], stream: int = 0) -> list[str]:
    return [pair[0] for pair in answer["data"]["result"][stream]["values"]]


def _times_as_on_main(answer: dict[str, Any]) -> list[str]:
    """The times of stream 0; the time of the ``END`` line is hidden, as its pair alone hides it."""
    pairs = answer["data"]["result"][0]["values"]
    return [_TAIL if line == _key_line("END") else time for time, line in pairs]


_EXPECTED_OLDEST_FIRST: Final = ["plain0", _BLOCK, _BLOCK, _BLOCK, _BLOCK, "plain1"]


def test_loki_declares_the_time_at_position_zero() -> None:
    for op in ("loki.query", "loki.query_range", "loki.get"):
        assert entry_time_key(op) == 0
    assert entry_time_key("loki.labels") is None
    assert entry_time_key(None) is None


@pytest.mark.parametrize("op", ["loki.query", "loki.query_range", "loki.get"])
def test_oldest_first_answer_hides_every_body_line(op: str) -> None:
    answer = _answer(_pairs(_key_lines(), newest_first=False))
    redacted = _redacted_answer(answer, op)
    assert _lines(redacted) == _EXPECTED_OLDEST_FIRST
    assert _times(redacted) == _times_as_on_main(answer)


@pytest.mark.parametrize("op", ["loki.query", "loki.query_range", "loki.get"])
def test_newest_first_answer_hides_every_body_line_and_keeps_the_order(op: str) -> None:
    answer = _answer(_pairs(_key_lines(), newest_first=True))
    redacted = _redacted_answer(answer, op)
    assert _lines(redacted) == _EXPECTED_OLDEST_FIRST[::-1]
    assert _times(redacted) == _times_as_on_main(answer)
    for body in _BODY:
        assert body not in json.dumps(redacted)


def test_newest_first_answer_that_starts_inside_a_key_hides_the_body_lines() -> None:
    lines = ["madeupbodyone", "madeupbodytwo", _key_line("END"), "after"]
    redacted = _redacted_answer(_answer(_pairs(lines, newest_first=True)))
    assert _lines(redacted) == ["after", _TAIL, _TAIL, _TAIL]


def test_two_streams_a_key_in_one_does_not_hide_lines_of_the_other() -> None:
    first = _pairs(_key_lines(), newest_first=True)
    other_lines = ["other0", "other1", "other2", "other3", "other4", "other5"]
    second = _pairs(other_lines, newest_first=True)
    redacted = _redacted_answer(_answer(first, second))
    assert _lines(redacted, 0) == _EXPECTED_OLDEST_FIRST[::-1]
    assert _lines(redacted, 1) == other_lines[::-1]


def test_answer_in_no_time_order_is_read_sorted_by_time() -> None:
    pairs = _pairs(_key_lines(), newest_first=False)
    shuffled = [pairs[i] for i in (3, 0, 5, 1, 4, 2)]
    redacted = _redacted_answer(_answer(shuffled))
    assert _lines(redacted) == [_EXPECTED_OLDEST_FIRST[i] for i in (3, 0, 5, 1, 4, 2)]


def test_list_of_pairs_without_a_declared_time_is_joined_in_list_order() -> None:
    pairs = _pairs(_key_lines(), newest_first=False)
    redacted = redact({"values": pairs}, get_default_policy()).redacted
    assert [pair[1] for pair in redacted["values"]] == _EXPECTED_OLDEST_FIRST  # type: ignore[index]


def test_entry_time_too_long_to_read_as_a_number_keeps_the_list_order() -> None:
    pairs = _pairs(_key_lines(), newest_first=False)
    pairs[0][0] = "0" * 4300 + "1"
    redacted = _redacted_answer(_answer(pairs))
    assert _lines(redacted) == _EXPECTED_OLDEST_FIRST
    assert _times(redacted)[0] == pairs[0][0]


def test_key_inside_one_inner_list_is_hidden_and_a_plain_row_stays() -> None:
    rows = [[_key_line("BEGIN"), "madeupbody", _key_line("END")], ["plainA", "plainB", "plainC"]]
    redacted = apply_connector_boundary_redaction(
        {"rows": rows}, connector_id="loki", tenant=None, op=None
    ).redacted
    assert redacted["rows"] == [[_BLOCK, _BLOCK, _BLOCK], ["plainA", "plainB", "plainC"]]


def test_key_inside_one_inner_list_and_down_a_column_are_both_hidden() -> None:
    rows = [
        [_key_line("BEGIN"), "madeupbodyone", _key_line("END")],
        [_key_line("BEGIN"), "x0", "y0"],
        ["madeupbodytwo", "x1", "y1"],
        [_key_line("END"), "x2", "y2"],
    ]
    redacted = redact({"rows": rows}, get_default_policy()).redacted
    text = json.dumps(redacted)
    for hidden in ("madeupbodyone", "madeupbodytwo", "x0", "y0"):
        assert hidden not in text
    assert {row[0] for row in redacted["rows"]} <= {_BLOCK, _TAIL}  # type: ignore[index]


def test_key_that_ends_inside_one_inner_list_hides_the_lines_before_its_end() -> None:
    rows = [["madeupbody", "madeupbodytwo", _key_line("END")], ["plainA", "plainB", "plainC"]]
    redacted = redact({"rows": rows}, get_default_policy()).redacted
    assert redacted["rows"] == [[_TAIL, _TAIL, _TAIL], ["plainA", "plainB", "plainC"]]  # type: ignore[index]


_LABEL_THEN_VALUE: Final = [
    pytest.param(["password:", "madeupvalue123"], "madeupvalue123", id="password"),
    pytest.param(["api_key:", "madeupkey45678"], "madeupkey45678", id="api-key"),
    pytest.param(
        ["Authorization: Basic", "bWFkZXVwOnZhbHVlMTIz"], "bWFkZXVwOnZhbHVlMTIz", id="basic"
    ),
    pytest.param(
        ["Authorization:", "Bearer madeupTokAAAA1111"], "madeupTokAAAA1111", id="auth-bearer"
    ),
    pytest.param(["Bearer", "madeupTokBBBB2222"], "madeupTokBBBB2222", id="bearer"),
    pytest.param(
        ["secret", '"bWFkZXVwc2VjcmV0MTIzNDU2Nzg=";'],
        "bWFkZXVwc2VjcmV0MTIzNDU2Nzg=",
        id="bind-secret",
    ),
    pytest.param(
        ["key =", "AQBmadeupcephkeyvalue0123456789abcdAA=="],
        "AQBmadeupcephkeyvalue0123456789abcdAA==",
        id="ceph-key",
    ),
    pytest.param(
        ["https://example.invalid/x?token=", "madeupurlval555"], "madeupurlval555", id="url-token"
    ),
    pytest.param(
        ["apiVersion: v1", "kind: Config", "client-key-data: madeupKubeData88", ""],
        "madeupKubeData88",
        id="kubeconfig",
    ),
]


@pytest.mark.parametrize(("cells", "value"), _LABEL_THEN_VALUE)
@pytest.mark.parametrize("others", [1, 2])
def test_label_and_value_in_neighbour_positions_are_hidden_as_on_a_list_of_texts(
    cells: list[str], value: str, others: int
) -> None:
    filler = [[f"plain{row}{col}" for col in range(len(cells))] for row in range(others)]
    payload = {"rows": [cells, *filler]}
    alone = redact(cells, get_default_policy()).redacted
    answer = apply_connector_boundary_redaction(
        payload, connector_id=None, tenant=None, op=None
    ).redacted
    scrubbed, fired = scrub_content(payload)
    assert fired
    for out in (answer, scrubbed):
        assert value not in json.dumps(out)
        assert out["rows"][0] == alone
        assert out["rows"][1:] == filler


def _objects(*texts: str) -> list[dict[str, str]]:
    return [{"message": text} for text in texts]


_EACH_INNER_LIST_ALONE: Final = [
    pytest.param(
        [_objects(_key_line("BEGIN"), "madeupbody", _key_line("END")), _objects("a", "b", "c")],
        id="key-over-the-objects-of-one-inner-list",
    ),
    pytest.param(
        [_objects(_key_line("BEGIN"), "madeupbody", "madeupbodytwo"), _objects("a", "b", "c")],
        id="open-key-over-the-objects-of-one-inner-list",
    ),
    pytest.param(
        [[_key_line("BEGIN"), "madeupbodyone", "madeupbodytwo"], [_key_line("END"), "x", "y"]],
        id="open-key-in-a-row-whose-first-text-closes-a-column-key",
    ),
    pytest.param(
        [[_key_line("BEGIN"), "p01"], ["madeupbody", "madeupbodytwo"], [_key_line("END"), "p21"]],
        id="key-down-a-column-and-a-row",
    ),
]


@pytest.mark.parametrize("rows", _EACH_INNER_LIST_ALONE)
@pytest.mark.parametrize("op", [None, "loki.query_range"])
def test_a_text_hidden_when_each_inner_list_is_read_alone_stays_hidden(
    rows: list[list[Any]], op: str | None
) -> None:
    policy = get_default_policy()
    alone = [redact(row, policy).redacted for row in rows]
    answer = apply_connector_boundary_redaction(
        {"rows": rows}, connector_id="loki" if op else None, tenant=None, op=op
    ).redacted
    scrubbed, _ = scrub_content({"rows": rows}, op=op)
    for out in (answer, scrubbed):
        for row, before, after in zip(rows, alone, out["rows"], strict=True):
            for cell, hidden, got in zip(row, before, after, strict=True):
                if hidden != cell:
                    assert got != cell


def test_report_only_mode_names_the_same_rows_as_enforce_mode() -> None:
    answer = _answer(_pairs(_key_lines(), newest_first=True))
    policy = get_default_policy()
    shadow = policy.model_copy(update={"mode": "shadow"})
    enforce_rows = [(e.rule, e.path) for e in redact(answer, policy, op="loki.query").manifest]
    shadow_result = redact(answer, shadow, op="loki.query")
    assert shadow_result.redacted == answer
    assert [(e.rule, e.path) for e in shadow_result.manifest] == enforce_rows
    assert "data.result.0.values.1.1" in [path for _, path in enforce_rows]


_BEGIN: Final = "-----BEGIN " + "PRIVATE " + "KEY-----"
_END: Final = "-----END " + "PRIVATE " + "KEY-----"
_TWO_PASSWORDS: Final = [
    [_BEGIN, "start"],
    ["password:", "madeupvalue123 password=madeupsecond456"],
]
_PEM: Final = "pem_private_key"

#: Per payload: the manifest of ``main`` as (pattern, count, path), then the
#: entries that only the column or time read adds.
_MAIN_FIRST: Final[
    dict[str, tuple[object, list[tuple[str, int, str]], list[tuple[str, int, str]]]]
] = {
    "two passwords in one field": (
        _TWO_PASSWORDS,
        [(_PEM, 1, "0.0"), (_PEM, 1, "0.1"), ("api_key", 1, "1.0"), ("api_key", 2, "1.1")],
        [(_PEM, 1, "1.0")],
    ),
    "a password after the end line": (
        _pairs(
            [_key_line("BEGIN"), "madeupbody", _key_line("END") + " password=madeupsecretvalue"],
            newest_first=False,
        ),
        [
            ("pem_private_key_tail", 1, "2.0"),
            ("pem_private_key_tail", 1, "2.1"),
            (_PEM, 1, "0.1"),
            ("api_key", 1, "2.1"),
        ],
        [(_PEM, 1, "1.1"), (_PEM, 1, "2.1")],
    ),
    "a third row": (
        [*_TWO_PASSWORDS, ["plain", "password=madeuplast"]],
        [
            (_PEM, 1, "0.0"),
            (_PEM, 1, "0.1"),
            ("api_key", 1, "1.0"),
            ("api_key", 2, "1.1"),
            ("api_key", 1, "2.1"),
        ],
        [(_PEM, 1, "1.0"), (_PEM, 1, "2.0")],
    ),
    "a key with a dot and the same path nested": (
        {
            "log.rows": _TWO_PASSWORDS,
            "log": {"rows": [["a", "b"], [_BEGIN, "password=madeupthird"], [_END, "c"]]},
        },
        [
            ("pem_private_key_tail", 1, "log.rows.2.0"),
            (_PEM, 1, "log.rows.0.0"),
            (_PEM, 1, "log.rows.0.1"),
            (_PEM, 1, "log.rows.1.0"),
            (_PEM, 1, "log.rows.1.1"),
            ("api_key", 1, "log.rows.1.0"),
            ("api_key", 2, "log.rows.1.1"),
        ],
        [(_PEM, 1, "log.rows.1.0"), (_PEM, 1, "log.rows.2.0"), ("api_key", 1, "log.rows.1.1")],
    ),
    "a column key under a key with a dot": (
        {
            "log.rows": [
                [_key_line("BEGIN"), "a"],
                ["madeupbodyonly", "b"],
                [_key_line("END"), "c"],
            ],
            "log": {
                "rows": [
                    ["a", "b"],
                    ["\n".join([_key_line("BEGIN"), "madeupbodyZ", _key_line("END")]), "x"],
                ]
            },
        },
        [
            ("pem_private_key_tail", 1, "log.rows.2.0"),
            (_PEM, 1, "log.rows.0.0"),
            (_PEM, 1, "log.rows.0.1"),
            (_PEM, 1, "log.rows.1.0"),
        ],
        [(_PEM, 1, "log.rows.1.0"), (_PEM, 1, "log.rows.2.0")],
    ),
    "an empty key and the same path under the root": (
        {"rows": [[_BEGIN], ["madeupbody"]], "": {"rows": [["plain"], [_BEGIN]]}},
        [(_PEM, 1, "rows.0.0"), (_PEM, 1, "rows.1.0")],
        [(_PEM, 1, "rows.1.0")],
    ),
}


@pytest.mark.parametrize("op", [None, "loki.query_range"])
@pytest.mark.parametrize("policy", [get_default_policy(), _CONTENT_POLICY], ids=["answer", "trace"])
@pytest.mark.parametrize("case", list(_MAIN_FIRST))
def test_the_entries_of_main_come_first_unchanged_and_new_entries_after(
    case: str, op: str | None, policy: RedactionPolicy
) -> None:
    payload, main, added = _MAIN_FIRST[case]
    manifest = [(e.pattern, e.count, e.path) for e in redact(payload, policy, op=op).manifest]
    assert manifest[: len(main)] == main
    assert manifest[len(main) :] == added


@pytest.mark.parametrize(
    "payload",
    [
        [["private_key=" + "\n".join(_key_lines()[1:5]), "a"], ["b", "c"]],
        {"a": "private_key=" + "\n".join(_key_lines()[1:5])},
    ],
    ids=["rows", "one text"],
)
def test_a_masked_key_keeps_the_entries_of_main_and_hides_every_character(
    payload: object,
) -> None:
    policy = RedactionPolicy.model_validate(
        {
            "id": "tenant-mask-first",
            "version": 1,
            "rules": [
                {"name": "block", "pattern": "pem_private_key", "action": "mask", "reason": "x"},
                {"name": "password", "pattern": "api_key", "action": "redact", "reason": "x"},
            ],
        }
    )
    result = redact(payload, policy)
    assert [entry.pattern for entry in result.manifest] == [_PEM, "api_key"]
    assert "madeupbody" not in json.dumps(result.redacted)
    assert "private_key" not in json.dumps(result.redacted)


def test_trace_of_a_newest_first_answer_hides_every_body_line() -> None:
    answer = _answer(_pairs(_key_lines(), newest_first=True))
    scrubbed, fired = scrub_content(answer, op="loki.query_range")
    assert fired
    assert _lines(scrubbed) == _EXPECTED_OLDEST_FIRST[::-1]
    span = redact_span(
        op_id="loki.query_range",
        connector_id="loki",
        method="GET",
        response_body=json.dumps(answer),
        response_content_type="application/json",
        delete_shaped_patterns=(),
    )
    for body in _BODY:
        assert body not in json.dumps(span.response_body)


def test_time_order_reverses_a_newest_first_list_and_keeps_ties_in_place() -> None:
    items = [{"t": "3"}, {"t": "2"}, {"t": "2"}, {"t": "1"}]
    assert time_order(items, "t") == [3, 2, 1, 0]
    assert time_order([{"t": 1}, {"t": 1.5}, {"t": 2}], "t") is None
    assert time_order([{"t": "2"}, {"t": "x"}], "t") is None
    assert time_order([{"t": True}, {"t": False}], "t") is None
    assert time_order([{"t": 2}, {"t": 1}, {"t": 3}], "t") == [1, 0, 2]


def _mask_policy() -> RedactionPolicy:
    return RedactionPolicy.model_validate(
        {
            "id": "tenant-mask",
            "version": 1,
            "rules": [
                {
                    "name": "tail",
                    "pattern": "pem_private_key_tail",
                    "action": "mask",
                    "reason": "x",
                },
                {"name": "block", "pattern": "pem_private_key", "action": "mask", "reason": "x"},
            ],
        }
    )


def _four_entry_key() -> list[dict[str, Any]]:
    lines = [_key_line("BEGIN"), *_BODY, _key_line("END"), "plain"]
    return [{"ts": str(1000 + i), "message": line} for i, line in enumerate(lines)]


def test_mask_on_a_key_block_leaves_no_character_of_the_key() -> None:
    entries = _four_entry_key()
    redacted: list[dict[str, Any]] = redact(entries, _mask_policy()).redacted  # type: ignore[assignment]
    for entry, original in zip(redacted[:4], entries[:4], strict=True):
        assert entry["message"] == "*" * len(original["message"])
    assert redacted[4]["message"] == "plain"
    scrubbed, fired = scrub_content(entries)
    assert fired
    for body in _BODY:
        assert body[-4:] not in json.dumps(scrubbed)


def _masked_trace_policy() -> RedactionPolicy:
    data = _CONTENT_POLICY.model_dump()
    for rule in data["rules"]:
        if rule["pattern"] in (_PEM, "pem_private_key_tail"):
            rule["action"] = "mask"
    return RedactionPolicy.model_validate(data)


#: Key lines that only the plain read finds (the second read leaves them as
#: they are), and the record of the plain read as (pattern, path).
_ONLY_THE_PLAIN_READ: Final[dict[str, tuple[list[list[Any]], list[tuple[str, str]]]]] = {
    "objects": (
        [
            [{"message": _key_line("BEGIN")}, {"message": _BODY[0]}, {"message": _key_line("END")}],
            [{"message": "a"}, {"message": "b"}, {"message": "c"}],
        ],
        [
            (_PEM, "0.0.message"),
            (_PEM, "0.1.message"),
            (_PEM, "0.2.message"),
            ("pem_private_key_tail", "0.2.message"),
        ],
    ),
    "texts": (
        [[_key_line("BEGIN"), *_BODY], [_key_line("END"), "x", "y"]],
        [
            ("pem_private_key_tail", "1.0"),
            (_PEM, "0.0"),
            (_PEM, "0.1"),
            (_PEM, "0.2"),
            (_PEM, "1.0"),
        ],
    ),
}


def _leaves(node: object) -> list[str]:
    if isinstance(node, dict):
        return [leaf for value in node.values() for leaf in _leaves(value)]
    if isinstance(node, list):
        return [leaf for item in node for leaf in _leaves(item)]
    return [str(node)]


@pytest.mark.parametrize("case", list(_ONLY_THE_PLAIN_READ))
@pytest.mark.parametrize(
    "policy", [_mask_policy(), _masked_trace_policy()], ids=["answer", "trace"]
)
def test_mask_leaves_no_character_of_a_key_line_that_only_the_plain_read_finds(
    case: str, policy: RedactionPolicy
) -> None:
    payload, record = _ONLY_THE_PLAIN_READ[case]
    result = redact(payload, policy)
    for original, leaf in zip(_leaves(payload), _leaves(result.redacted), strict=True):
        if original in _BODY or "PRIVATE" in original:
            assert leaf == "*" * len(original)
        else:
            assert leaf == original
    assert [(entry.pattern, entry.path) for entry in result.manifest] == record
    scrubbed, fired = scrub_content(payload)
    assert fired
    for body in _BODY:
        assert body not in json.dumps(scrubbed)


#: A key body line that holds ``*`` in the payload: the mask of the plain
#: read gives the same text, so the two reads leave it as it is.
_STARRED_BODY: Final = "*" * 8 + "abcd"


@pytest.mark.parametrize(
    "policy", [_mask_policy(), _masked_trace_policy()], ids=["answer", "trace"]
)
def test_mask_hides_a_key_line_that_holds_stars_in_the_payload(policy: RedactionPolicy) -> None:
    payload = [
        [
            {"message": _key_line("BEGIN")},
            {"message": _STARRED_BODY},
            {"message": _key_line("END")},
        ],
        [{"message": "a"}, {"message": "b"}, {"message": "c"}],
    ]
    result = redact(payload, policy)
    assert result.redacted == [
        [{"message": "*" * len(line["message"])} for line in payload[0]],
        payload[1],
    ]
    assert [(entry.pattern, entry.path) for entry in result.manifest] == [
        (_PEM, "0.0.message"),
        (_PEM, "0.1.message"),
        (_PEM, "0.2.message"),
        ("pem_private_key_tail", "0.2.message"),
    ]


def test_mask_on_a_whole_key_in_one_text_leaves_no_character() -> None:
    text = "\n".join([_key_line("BEGIN"), *_BODY, _key_line("END")])
    assert redact(text, _mask_policy()).redacted == "*" * len(text)


def test_mask_on_other_rules_keeps_the_last_four_characters() -> None:
    policy = RedactionPolicy.model_validate(
        {
            "id": "tenant-mask-other",
            "version": 1,
            "rules": [{"name": "u", "pattern": "uuid", "action": "mask", "reason": "x"}],
        }
    )
    value = "123e4567-e89b-12d3-a456-426614174000"
    assert redact(value, policy).redacted == "*" * (len(value) - 4) + value[-4:]


def _timed_scan(count: int) -> float:
    lines: list[str] = []
    for index in range(count // 4):
        lines.extend([_key_line("BEGIN"), f"madeupbody{index}", _key_line("END"), f"line {index}"])
    answer = _answer(_pairs(lines, newest_first=True))
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        redact(answer, get_default_policy(), op="loki.query_range")
        best = min(best, time.perf_counter() - started)
    return best


def test_large_newest_first_answer_is_scanned_in_time() -> None:
    lines: list[str] = []
    for index in range(4000):
        lines.extend([_key_line("BEGIN"), f"madeupbody{index}", _key_line("END"), f"line {index}"])
    answer = _answer(_pairs(lines, newest_first=True))
    results: list[RedactionResult] = []
    # Up to three scans, all with the collector off; the fastest one counts.
    # A pause of the runner or a collection of the whole test process is
    # then not in the time. A scan that is slow each time still fails.
    [seconds], _ = _timed(
        lambda: fastest_times(
            [lambda: results.append(redact(answer, get_default_policy(), op="loki.query_range"))],
            lambda fastest: fastest[0] < wallclock_limit(2.0),
        )
    )
    out = _lines(results[-1].redacted)  # type: ignore[arg-type]
    assert out[0] == "line 3999"
    assert out[-2] == _BLOCK
    assert seconds < wallclock_limit(2.0), (
        f"the fastest of {len(results)} scans took {seconds:.2f}s"
    )


@pytest.mark.slow_runner_tolerant
def test_scan_time_grows_in_step_with_the_number_of_entries() -> None:
    small = _timed_scan(2000)
    large = _timed_scan(16000)
    check_time_limit(large / small, 8 * 3, f"8x the entries took {large / small:.1f}x the time")
