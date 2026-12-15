# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A log read with one object per entry: a private key spread over entries is hidden.

``linux.journal.tail`` returns one object per journal entry, with the text
in ``message``. A service that prints a PEM key gives one entry per line.
The rules run in policy order. Each of the two key rules runs over the
values of each field in every entry, joined in order, so it sees the
whole key; every other rule checks each field by itself. Report-only mode
names the same rows as enforce mode. Every key text here is made up.
"""

from __future__ import annotations

import json
from collections import OrderedDict
from typing import Any, Final

import pytest

from meho_backplane.connectors.linux.ops_inspect import parse_journal_output
from meho_backplane.redaction import (
    RedactionPolicy,
    RedactionResult,
    apply_connector_boundary_redaction,
    get_default_policy,
    redact,
)
from meho_backplane.redaction.flight_recorder._content import scrub_content
from tests._time_limits import fastest_times, wallclock_limit
from tests.test_redaction_engine import _timed

_TAIL: Final = "[REDACTED:pem_private_key_tail]"
_BLOCK: Final = "[REDACTED:pem_private_key]"


def _key_line(kind: str, label: str = "RSA ") -> str:
    return f"-----{kind} {label}" + "PRIVATE " + "KEY-----"


def _journal(messages: list[tuple[str, str | None]]) -> list[dict[str, Any]]:
    """Journal rows as ``linux.journal.tail`` returns them, one per (unit, message)."""
    lines = [
        json.dumps(
            {
                "__REALTIME_TIMESTAMP": str(1_700_000_000_000_000 + index * 1_000_000),
                "_SYSTEMD_UNIT": unit,
                "PRIORITY": "6",
                **({} if message is None else {"MESSAGE": message}),
            }
        )
        for index, (unit, message) in enumerate(messages)
    ]
    rows, _ = parse_journal_output("".join(line + "\n" for line in lines) + "\nMEHO_JOURNAL_RC=0\n")
    return rows


def _redacted_journal(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = apply_connector_boundary_redaction(
        {"rows": rows, "total": len(rows), "truncated": False},
        connector_id="linux",
        tenant=None,
        op="linux.journal.tail",
    ).redacted
    out: list[dict[str, Any]] = result["rows"]
    return out


def _messages(rows: list[dict[str, Any]]) -> list[str | None]:
    return [row["message"] for row in rows]


def test_journal_key_printed_one_entry_per_line_hides_every_key_entry() -> None:
    rows = _journal(
        [
            ("app.service", "starting"),
            ("app.service", _key_line("BEGIN")),
            ("app.service", "madeupbodyone"),
            ("app.service", "madeupbodytwo"),
            ("app.service", _key_line("END")),
            ("app.service", "started"),
        ]
    )
    redacted = _redacted_journal(rows)
    assert _messages(redacted) == ["starting", _BLOCK, _BLOCK, _BLOCK, _BLOCK, "started"]
    # Only the message is hidden: the time and the unit of each entry stay.
    for before, after in zip(rows, redacted, strict=True):
        assert {k: v for k, v in after.items() if k != "message"} == {
            k: v for k, v in before.items() if k != "message"
        }


def test_journal_answer_that_starts_inside_a_key_hides_the_body_entries() -> None:
    rows = _journal(
        [
            ("app.service", "madeupbodyone"),
            ("app.service", "madeupbodytwo"),
            ("app.service", _key_line("END")),
            ("app.service", "after"),
        ]
    )
    assert _messages(_redacted_journal(rows)) == [_TAIL, _TAIL, _TAIL, "after"]


def test_journal_answer_that_ends_inside_a_key_hides_to_the_end() -> None:
    rows = _journal(
        [
            ("app.service", "before"),
            ("app.service", _key_line("BEGIN")),
            ("app.service", "madeupbodyone"),
            ("app.service", "madeupbodytwo"),
        ]
    )
    assert _messages(_redacted_journal(rows)) == ["before", _BLOCK, _BLOCK, _BLOCK]


def test_journal_two_keys_of_two_services_with_mixed_entries_are_hidden() -> None:
    rows = _journal(
        [
            ("one.service", "before"),
            ("one.service", _key_line("BEGIN")),
            ("two.service", _key_line("BEGIN", "EC ")),
            ("one.service", "madeuprsabody"),
            ("two.service", "madeupecbody"),
            ("one.service", _key_line("END")),
            ("two.service", "madeupecbodytwo"),
            ("two.service", _key_line("END", "EC ")),
            ("one.service", "after"),
        ]
    )
    messages = _messages(_redacted_journal(rows))
    assert messages[0] == "before"
    assert messages[-1] == "after"
    assert all(message == _BLOCK for message in messages[1:-1])


def test_journal_entry_without_a_message_keeps_none_inside_a_key() -> None:
    rows = _journal(
        [
            ("app.service", "madeupbodyone"),
            ("kernel", None),
            ("app.service", _key_line("END")),
            ("app.service", "after"),
        ]
    )
    assert _messages(_redacted_journal(rows)) == [_TAIL, None, _TAIL, "after"]


def test_shadow_mode_names_both_key_rules_and_changes_nothing() -> None:
    rules = tuple(rule for rule in get_default_policy().rules if rule.pattern.startswith("pem_"))
    policy = RedactionPolicy(id="shadow-keys", version=1, mode="shadow", rules=rules)
    rows = _journal(
        [
            ("app.service", "madeupbodyone"),
            ("app.service", _key_line("END")),
            ("app.service", _key_line("BEGIN")),
            ("app.service", "madeupbodytwo"),
        ]
    )
    payload = {"rows": rows}
    result = redact(payload, policy)
    assert result.redacted == payload
    assert {entry.pattern for entry in result.manifest} == {
        "pem_private_key_tail",
        "pem_private_key",
    }
    assert {entry.path for entry in result.manifest} == {f"rows.{i}.message" for i in range(4)}


def test_manifest_keeps_the_walk_order_of_the_entries() -> None:
    policy = RedactionPolicy.model_validate(
        {
            "id": "order",
            "version": 1,
            "rules": [
                {"name": "pw", "pattern": "api_key", "action": "redact", "reason": "made-up"},
            ],
        }
    )
    payload = [
        {"message": "password=madeupone", "extra": {"note": "password=madeuptwo"}},
        {"message": "password=madeupthree", "extra": {"note": "plain"}},
    ]
    result = redact(payload, policy)
    assert [entry.path for entry in result.manifest] == [
        "0.message",
        "0.extra.note",
        "1.message",
    ]


def test_openvpn_log_lines_are_one_text_too() -> None:
    events = [
        {"time": "t1", "event": "other", "reason": None, "line": "bob madeupbodyone"},
        {"time": "t2", "event": "other", "reason": None, "line": "bob " + _key_line("END")},
        {"time": "t3", "event": "connect", "reason": None, "line": "bob connected"},
    ]
    result = apply_connector_boundary_redaction(
        {"common_name": "bob", "events": events},
        connector_id="pfsense",
        tenant=None,
        op="pfsense.openvpn.log",
    ).redacted
    assert [event["line"] for event in result["events"]] == [_TAIL, _TAIL, "bob connected"]
    assert [event["time"] for event in result["events"]] == ["t1", "t2", "t3"]


def test_trace_content_hides_a_key_spread_over_journal_entries() -> None:
    rows = _journal(
        [
            ("app.service", "madeupbodyone"),
            ("app.service", _key_line("END")),
            ("app.service", "after"),
        ]
    )
    scrubbed, fired = scrub_content({"rows": rows})
    assert fired
    assert "madeupbodyone" not in json.dumps(scrubbed)
    assert scrubbed["rows"][2]["message"] == "after"


def test_entry_with_a_number_in_the_field_stays_and_the_key_around_it_is_hidden() -> None:
    payload = [
        {"ts": "t1", "message": "plain"},
        {"ts": "t2", "message": _key_line("BEGIN")},
        {"ts": "t3", "message": "madeupbodyone"},
        {"ts": "t4", "message": 12345},
        {"ts": "t5", "message": "madeupbodytwo"},
        {"ts": "t6", "message": _key_line("END")},
        {"ts": "t7", "message": "plain"},
    ]
    result = redact(payload, get_default_policy())
    assert result.redacted == [
        {"ts": "t1", "message": "plain"},
        {"ts": "t2", "message": _BLOCK},
        {"ts": "t3", "message": _BLOCK},
        {"ts": "t4", "message": 12345},
        {"ts": "t5", "message": _BLOCK},
        {"ts": "t6", "message": _BLOCK},
        {"ts": "t7", "message": "plain"},
    ]


def test_entry_without_the_field_stays_and_the_key_around_it_is_hidden() -> None:
    payload = [
        {"ts": "t1", "message": "plain"},
        {"ts": "t2", "message": _key_line("BEGIN")},
        {"ts": "t3", "message": "madeupbodyone"},
        {"ts": "t4", "unit": "kernel"},
        {"ts": "t5", "message": "madeupbodytwo"},
        {"ts": "t6", "message": _key_line("END")},
        {"ts": "t7", "message": "plain"},
    ]
    result = redact(payload, get_default_policy())
    assert result.redacted == [
        {"ts": "t1", "message": "plain"},
        {"ts": "t2", "message": _BLOCK},
        {"ts": "t3", "message": _BLOCK},
        {"ts": "t4", "unit": "kernel"},
        {"ts": "t5", "message": _BLOCK},
        {"ts": "t6", "message": _BLOCK},
        {"ts": "t7", "message": "plain"},
    ]


def test_a_label_in_one_entry_does_not_take_the_next_entry_as_its_value() -> None:
    payload = {"rows": [{"message": "password:"}, {"message": "password: madeupvalue"}]}
    alone = redact("password: madeupvalue", get_default_policy()).redacted
    redacted = redact(payload, get_default_policy()).redacted
    assert redacted == {"rows": [{"message": "password:"}, {"message": alone}]}
    assert "madeupvalue" not in json.dumps(redacted)
    scrubbed, fired = scrub_content(payload)
    assert fired
    assert "madeupvalue" not in json.dumps(scrubbed)


def test_entries_that_are_not_a_secret_stay_as_they_are() -> None:
    payload = {
        "items": [
            {"name": "a", "manifest": "apiVersion: v1\nkind: Pod"},
            {"name": "b", "manifest": "kind: ConfigMap\napiVersion: v1"},
        ]
    }
    result = redact(payload, get_default_policy())
    assert result.redacted == payload
    assert result.manifest == ()


def test_plain_log_entries_without_a_key_stay_as_they_are() -> None:
    rows = _journal([("app.service", "starting"), ("app.service", "ready"), ("cron", "tick")])
    assert _redacted_journal(rows) == rows


def test_key_in_a_field_named_line_is_hidden_in_every_entry() -> None:
    lines = [
        "plain",
        _key_line("BEGIN"),
        "madeupbodyone",
        "madeupbodytwo",
        _key_line("END"),
        "plain",
    ]
    payload = [{"time": f"t{i}", "line": line} for i, line in enumerate(lines)]
    result = redact(payload, get_default_policy())
    assert [item["line"] for item in result.redacted] == [  # type: ignore[attr-defined]
        "plain",
        _BLOCK,
        _BLOCK,
        _BLOCK,
        _BLOCK,
        "plain",
    ]
    assert [item["time"] for item in result.redacted] == [f"t{i}" for i in range(6)]  # type: ignore[attr-defined]


def test_key_split_over_two_entries_is_hidden() -> None:
    payload = [
        {"message": _key_line("BEGIN") + "\nmadeupbodyone"},
        {"message": "madeupbodytwo\n" + _key_line("END")},
    ]
    result = redact(payload, get_default_policy())
    assert result.redacted == [{"message": _BLOCK}, {"message": _BLOCK}]


def test_report_only_mode_names_the_same_entries_as_enforce_mode() -> None:
    lines = [
        "plain",
        _key_line("BEGIN"),
        "madeupbodyone",
        "madeupbodytwo",
        _key_line("END"),
        "plain",
    ]
    payload = {"rows": [{"ts": f"t{i}", "message": line} for i, line in enumerate(lines)]}
    enforce = redact(payload, get_default_policy())
    shadow = redact(payload, get_default_policy().model_copy(update={"mode": "shadow"}))
    assert shadow.redacted == payload
    named = [(entry.rule, entry.path) for entry in shadow.manifest]
    assert named == [(entry.rule, entry.path) for entry in enforce.manifest]
    assert len(named) == 4


def test_a_key_cut_off_in_a_list_that_is_not_a_log_hides_the_entries_after_it() -> None:
    payload = [
        {"id": 1, "note": "see " + _key_line("BEGIN") + "\nmadeupbodyone"},
        {"id": 2, "note": "plain note"},
    ]
    result = redact(payload, get_default_policy())
    assert result.redacted == [
        {"id": 1, "note": "see " + _BLOCK},
        {"id": 2, "note": _BLOCK},
    ]


def test_large_journal_answer_is_scanned_in_time() -> None:
    entries: list[dict[str, Any]] = []
    for index in range(4000):
        entries.extend(
            [
                {"ts": f"t{index}", "unit": "app.service", "message": _key_line("BEGIN")},
                {"ts": f"t{index}", "unit": "app.service", "message": f"madeupbody{index}"},
                {"ts": f"t{index}", "unit": "app.service", "message": _key_line("END")},
                {"ts": f"t{index}", "unit": "app.service", "message": f"line {index}"},
            ]
        )
    results: list[RedactionResult] = []
    # Up to three scans, all with the collector off; the fastest one counts.
    # A pause of the runner or a collection of the whole test process is
    # then not in the time. A scan that is slow each time still fails.
    [seconds], _ = _timed(
        lambda: fastest_times(
            [lambda: results.append(redact({"rows": entries}, get_default_policy()))],
            lambda fastest: fastest[0] < wallclock_limit(2.0),
        )
    )
    rows = results[-1].redacted["rows"]  # type: ignore[index]
    assert rows[1]["message"] == _BLOCK
    assert rows[3]["message"] == "line 0"
    assert seconds < wallclock_limit(2.0), (
        f"the fastest of {len(results)} scans took {seconds:.2f}s"
    )


_BASE64: Final = "bWFkZXVw" + "dmFsdWVvbmx5Zm9y"


def _manifest_rows(payload: object, policy: RedactionPolicy) -> list[tuple[str, str]]:
    return [(entry.rule, entry.path) for entry in redact(payload, policy).manifest]


def _assert_report_only_names_the_enforce_rows(payload: object, policy: RedactionPolicy) -> None:
    shadow = policy.model_copy(update={"mode": "shadow"})
    assert redact(payload, shadow).redacted == payload
    assert _manifest_rows(payload, shadow) == _manifest_rows(payload, policy)


def _entries(messages: list[str]) -> list[dict[str, Any]]:
    return [{"ts": f"t{i}", "message": message} for i, message in enumerate(messages)]


def _earlier_rule_case() -> list[dict[str, Any]]:
    return _entries([f'secret # {_key_line("END")}\n"{_BASE64}";', "plain"])


def test_an_earlier_rule_of_the_policy_runs_before_the_key_rules_in_a_list() -> None:
    payload = _earlier_rule_case()
    redacted = redact(payload, get_default_policy()).redacted
    scrubbed, fired = scrub_content(payload)
    assert fired
    for result in (redacted, scrubbed):
        assert _BASE64 not in json.dumps(result)
        assert result[1] == {"ts": "t1", "message": "plain"}


def test_report_only_names_the_enforce_rows_when_an_earlier_rule_runs_first() -> None:
    _assert_report_only_names_the_enforce_rows(_earlier_rule_case(), get_default_policy())


def _with_second_entry(second: str) -> list[dict[str, Any]]:
    return _entries(["plain", second, "madeupbodyone", "madeupbodytwo", _key_line("END"), "plain"])


_BEGIN: Final = _key_line("BEGIN")


@pytest.mark.parametrize(
    "second",
    [
        f'key "k" {{ algorithm hmac-sha256; secret /* {_BEGIN} */ "{_BASE64}"; }};',
        f'secret # {_BEGIN}\n"{_BASE64}";',
        f'key "k" {{ secret "{_BASE64}"; }}; {_BEGIN}',
    ],
    ids=["comment-around-begin", "begin-in-line-comment", "begin-after-the-key"],
)
def test_a_bind_secret_near_a_key_begin_line_and_the_key_body_are_hidden(second: str) -> None:
    payload = _with_second_entry(second)
    redacted = redact(payload, get_default_policy()).redacted
    text = json.dumps(redacted)
    assert _BASE64 not in text
    assert "madeupbody" not in text
    assert [row["message"] for row in redacted][::5] == ["plain", "plain"]  # type: ignore[index]
    _assert_report_only_names_the_enforce_rows(payload, get_default_policy())


def _password_inside_a_key() -> list[dict[str, Any]]:
    return _entries([_key_line("BEGIN"), "password=madeupvalue", _key_line("END")])


def _password_first_policy() -> RedactionPolicy:
    return RedactionPolicy.model_validate(
        {
            "id": "tenant-order",
            "version": 1,
            "rules": [
                {"name": "pw-first", "pattern": "api_key", "action": "redact", "reason": "made-up"},
                {
                    "name": "key-mask",
                    "pattern": "pem_private_key",
                    "action": "mask",
                    "reason": "made-up",
                },
            ],
        }
    )


def test_a_policy_with_a_password_rule_first_hides_every_letter_of_the_value() -> None:
    middle = redact(_password_inside_a_key(), _password_first_policy()).redacted[1]["message"]  # type: ignore[index]
    assert middle == "*" * len("password=madeupvalue")


def test_report_only_names_the_enforce_rows_with_a_password_rule_first() -> None:
    _assert_report_only_names_the_enforce_rows(_password_inside_a_key(), _password_first_policy())


def test_a_password_inside_a_key_is_hidden() -> None:
    redacted = redact(_password_inside_a_key(), get_default_policy()).redacted
    assert [row["message"] for row in redacted] == [_BLOCK, _BLOCK, _BLOCK]  # type: ignore[index]


def test_report_only_names_the_enforce_rows_for_a_password_inside_a_key() -> None:
    _assert_report_only_names_the_enforce_rows(_password_inside_a_key(), get_default_policy())


def test_report_only_mode_names_the_same_rows_for_one_text() -> None:
    text = "\n".join([_key_line("BEGIN"), "password=madeupvalue", _key_line("END")])
    _assert_report_only_names_the_enforce_rows(text, get_default_policy())


def _middle_rule_policy(mode: str = "enforce") -> RedactionPolicy:
    def rule(name: str, pattern: str) -> dict[str, str]:
        return {"name": name, "pattern": pattern, "action": "redact", "reason": "made-up"}

    return RedactionPolicy.model_validate(
        {
            "id": "tenant-middle",
            "version": 1,
            "mode": mode,
            "rules": [
                rule("key-tail", "pem_private_key_tail"),
                rule("pw-middle", "api_key"),
                rule("key-block", "pem_private_key"),
            ],
        }
    )


def test_a_rule_between_the_two_key_rules_keeps_its_row_in_the_manifest() -> None:
    payload = _password_inside_a_key()
    result = redact(payload, _middle_rule_policy())
    assert [row["message"] for row in result.redacted] == [_BLOCK, _BLOCK, _BLOCK]  # type: ignore[index]
    assert [(entry.rule, entry.path) for entry in result.manifest] == [
        ("pw-middle", "1.message"),
        ("key-block", "0.message"),
        ("key-block", "1.message"),
        ("key-block", "2.message"),
    ]
    _assert_report_only_names_the_enforce_rows(payload, _middle_rule_policy())


def _containers(node: object) -> list[object]:
    if isinstance(node, dict):
        return [node, *(c for value in node.values() for c in _containers(value))]
    if isinstance(node, (list, tuple)):
        return [node, *(c for item in node for c in _containers(item))]
    return []


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (
            [{"tags": ("a", "b")}, {"tags": ("c",)}],
            [{"tags": ["a", "b"]}, {"tags": ["c"]}],
        ),
        (
            [
                {"tags": ("a", "b"), "meta": {"k": "v", "inner": ["x"]}},
                {"tags": ("c",), "meta": OrderedDict(k="w")},
            ],
            [
                {"tags": ["a", "b"], "meta": {"k": "v", "inner": ["x"]}},
                {"tags": ["c"], "meta": {"k": "w"}},
            ],
        ),
        ([{"values": ("a", "b")}, {}], [{"values": ["a", "b"]}, {}]),
    ],
    ids=["tuples", "nested-containers", "tuple-and-empty-entry"],
)
def test_report_only_mode_gives_plain_copies_for_a_list_of_entries(
    payload: list[dict[str, Any]], expected: list[dict[str, Any]]
) -> None:
    shadow = get_default_policy().model_copy(update={"mode": "shadow"})
    redacted = redact(payload, shadow).redacted
    assert redacted == expected
    assert all(type(c) in (dict, list) for c in _containers(redacted))
    input_ids = {id(c) for c in _containers(payload)}
    assert not input_ids & {id(c) for c in _containers(redacted)}
