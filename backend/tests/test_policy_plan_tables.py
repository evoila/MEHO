# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The policy plan's data file (``tests/policy_plan/plan_tables.yaml``) and its docs tables.

The docs tables in ``docs/codebase/policy.md`` are written from the file by
``scripts/write_policy_plan_tables.py``. A docs cell that differs from the
file fails here, with the table, the row, the cell and the command.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from scripts import write_policy_plan_tables
from scripts.write_policy_plan_tables import (
    COMMAND,
    DEFAULT_POLICY,
    HIGH_RISK,
    IMPORTED_LEVEL,
    IMPORTED_NO_PREVIEW,
    MISSING_ATTRIBUTE,
    STEP_NO_STORED_ROW,
    WHO_APPROVES,
    PlanTablesError,
    load_plan,
    read_block,
    render_blocks,
    replace_blocks,
)

_DOCS = Path(__file__).resolve().parents[2] / "docs" / "codebase"
DOCS_FILE = _DOCS / "policy.md"
assert DOCS_FILE == write_policy_plan_tables.DOCS_FILE

_LEVELS = ["safe", "caution", "dangerous", "destructive"]
_CALLERS = ["person", "personal_agent", "service_agent"]
_ROLES = ["Reader", "Operator", "Admin", "Platform Admin"]
_RELATIONS = ["own", "own_agent", "any_agent", "other_person", "unknown_requester"]
_ATTRIBUTES = [
    "effect",
    "credential",
    "changes_rights",
    "caller_address",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "deletes",
]
#: The rule table (operations/attribute_rules.py), in table order: rule name to level.
#: A ``_not_declared`` rule has no level in the plan (``None``): it has the sentence
#: :data:`_MISSING_FACT`, and ``missing_attribute`` has its cells.
_RULES = {
    "read": "safe",
    "change": "caution",
    "effect_not_declared": None,
    "credential": "dangerous",
    "changes_rights": "dangerous",
    "caller_address": "dangerous",
    "runs_caller_code": "dangerous",
    "runs_caller_code_not_declared": None,
    "turns_off_safeguard": "dangerous",
    "turns_off_safeguard_not_declared": None,
    "interrupts_service": "dangerous",
    "interrupts_service_not_declared": None,
    "deletes": "dangerous",
    "deletes_not_declared": None,
    "cannot_be_undone": "destructive",
    "cannot_be_undone_not_declared": None,
}
#: The six rules of a fact that is not declared.
_NOT_DECLARED = [rule for rule, level in _RULES.items() if level is None]
#: What holds for an operation that leaves out a fact, in release 0.50: the
#: project owner's sentence (his decisions of 8 and 9 December 2026), word for word.
_MISSING_FACT = (
    "A connector package operation with a missing fact keeps its registered level. "
    "When it carries the approval mark, or takes an address from the caller, it counts "
    "as at least `dangerous`: a call waits for a person. A standing grant or a run "
    "approval can cover a call with the approval mark, as for any `dangerous` call. "
    "No standing grant and no run approval covers a call that takes an address from "
    "the caller: a person approves each such call. Without the mark and the address, "
    "MEHO decides the call at the registered level. An imported operation with a "
    "missing fact that is stored below `destructive` is `destructive` when it has a "
    "preview; with no preview it is `dangerous`, and every call waits for a person."
)
#: The rows of ``missing_attribute``, in file order.
_MISSING_ROWS = [
    "package_caution_marked",
    "package_caution",
    "package_safe",
    "import_with_preview",
    "import_no_preview",
]
_ROLE_RULES = ["change_of_rights_in_meho", "keycloak_write_in_login_realm"]
_KNOWLEDGE_RULES = ["knowledge_write", "memory_and_broadcast"]
#: The high-risk rules: the reasons that policy/level.py gives.
_HIGH_RISK_RULES = ["high_risk_target", "inside_meho"]
#: The columns that name a row of each table.
_KEY_COLUMNS = {
    DEFAULT_POLICY: 1,
    WHO_APPROVES: 2,
    HIGH_RISK: 1,
    IMPORTED_LEVEL: 1,
    IMPORTED_NO_PREVIEW: 2,
    MISSING_ATTRIBUTE: 1,
    STEP_NO_STORED_ROW: 1,
}


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _table(
    block: str, key_columns: int
) -> tuple[list[str], list[tuple[str, list[str]]], list[str]]:
    """The header, the rows with their keys in docs order, and the lines that are not in the table.

    A list, not a map by key, so a row that appears twice keeps both copies.
    """
    table = [line for line in block.splitlines() if line.startswith("|")]
    other = [line for line in block.splitlines() if line.strip() and not line.startswith("|")]
    header = _cells(table[0]) if table else []
    rows = [(", ".join(cells[:key_columns]), cells) for cells in map(_cells, table[2:])]
    return header, rows, other


def _differences(name: str, expected: str, actual: str) -> list[str]:
    keys = _KEY_COLUMNS[name]
    want_header, want_list, want_other = _table(expected, keys)
    have_header, have_rows, have_other = _table(actual, keys)
    want_rows = dict(want_list)
    have_counts = Counter(key for key, _cells in have_rows)
    found = []
    if want_header != have_header:
        found.append(f"table {name!r}: the header is {have_header}, the file gives {want_header}")
    for key, count in have_counts.items():
        if count > 1:
            found.append(f"table {name!r}, row {key!r}: appears twice in the docs")
    for key in want_rows.keys() - have_counts.keys():
        found.append(f"table {name!r}, row {key!r}: missing in the docs")
    for key in have_counts.keys() - want_rows.keys():
        found.append(f"table {name!r}, row {key!r}: not in the plan file")
    for key, have_cells in have_rows:
        if key not in want_rows:
            continue
        for index, (want, have) in enumerate(zip(want_rows[key], have_cells, strict=False)):
            if want != have:
                cell = want_header[index] if index < len(want_header) else str(index)
                found.append(
                    f"table {name!r}, row {key!r}, cell {cell!r}: "
                    f"the docs say {have!r}, the plan file says {want!r}"
                )
        if len(want_rows[key]) != len(have_cells):
            found.append(f"table {name!r}, row {key!r}: the number of cells differs")
    if want_other != have_other:
        found.append(f"table {name!r}: the text below the table is {have_other}, not {want_other}")
    return found


def _docs_differences(docs: str) -> list[str]:
    found = []
    for name, expected in render_blocks(load_plan()).items():
        found += _differences(name, expected, read_block(docs, name))
    return found


def test_policy_plan_tables_match_docs() -> None:
    found = _docs_differences(DOCS_FILE.read_text(encoding="utf-8"))
    assert not found, "\n".join([*found, f"Write the docs again: {COMMAND}"])


def test_a_changed_docs_cell_is_named() -> None:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    row = "| Operator | `dangerous` | yes | yes | yes | yes | no |"
    assert docs.count(row) == 1
    changed = docs.replace(row, "| Operator | `dangerous` | no | yes | yes | yes | no |")

    assert _docs_differences(changed) == [
        "table 'who-approves', row 'Operator, `dangerous`', cell 'Own request': "
        "the docs say 'no', the plan file says 'yes'"
    ]


def test_a_doubled_docs_row_is_named() -> None:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    row = "| Operator | `dangerous` | yes | yes | yes | yes | no |"
    assert docs.count(row) == 1
    doubled = docs.replace(row, f"| Operator | `dangerous` | no | yes | yes | yes | no |\n{row}")

    assert _docs_differences(doubled) == [
        "table 'who-approves', row 'Operator, `dangerous`': appears twice in the docs",
        "table 'who-approves', row 'Operator, `dangerous`', cell 'Own request': "
        "the docs say 'no', the plan file says 'yes'",
    ]


def test_a_repeated_key_in_the_plan_file_is_refused(tmp_path: Path) -> None:
    plan_file = write_policy_plan_tables.PLAN_FILE
    text = plan_file.read_text(encoding="utf-8")
    row = "  - level: safe\n    person: {answer: run}\n"
    assert text.count(row) == 1
    copy = tmp_path / "plan_tables.yaml"
    doubled = "  - level: safe\n    person: {answer: wait}\n    person: {answer: run}\n"
    copy.write_text(text.replace(row, doubled), encoding="utf-8")

    with pytest.raises(PlanTablesError, match="'person'"):
        load_plan(copy)


_DANGEROUS_ROW = (
    "  - level: dangerous\n"
    "    person: {answer: wait}\n"
    "    personal_agent: {answer: wait, admin_may_change: true}\n"
)


def _plan_copy(tmp_path: Path, dangerous_row: str) -> Path:
    text = write_policy_plan_tables.PLAN_FILE.read_text(encoding="utf-8")
    assert text.count(_DANGEROUS_ROW) == 1
    copy = tmp_path / "plan_tables.yaml"
    copy.write_text(text.replace(_DANGEROUS_ROW, dangerous_row), encoding="utf-8")
    return copy


def _line_of(path: Path, part: str) -> int:
    lines = path.read_text(encoding="utf-8").splitlines()
    (number,) = [n for n, line in enumerate(lines, start=1) if part in line]
    return number


def test_an_anchor_and_a_merge_key_in_the_plan_file_are_refused(tmp_path: Path) -> None:
    copy = _plan_copy(
        tmp_path,
        "  - level: dangerous\n"
        "    person: &wait {answer: wait}\n"
        "    personal_agent: {<<: *wait, admin_may_change: true}\n",
    )
    line = _line_of(copy, "&wait")

    with pytest.raises(PlanTablesError, match=f"the anchor &wait at line {line}:"):
        load_plan(copy)


def test_a_merge_key_without_an_alias_is_refused(tmp_path: Path) -> None:
    copy = _plan_copy(
        tmp_path,
        "  - level: dangerous\n"
        "    person: {answer: wait}\n"
        "    personal_agent: {<<: {answer: wait}, admin_may_change: true}\n",
    )
    line = _line_of(copy, "<<:")

    with pytest.raises(PlanTablesError, match=f"the merge key << at line {line}:"):
        load_plan(copy)


def test_the_attribute_table_has_marker_lines() -> None:
    text = (_DOCS / "policy-classification.md").read_text(encoding="utf-8")
    block = read_block(text, "attributes")
    assert block.splitlines()[0] == "| Field | Values | Means |"
    assert "| `interrupts_service` |" in block


def test_writing_the_docs_again_fixes_a_changed_cell() -> None:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    changed = docs.replace("| Admin | `safe` | yes |", "| Admin | `safe` | no |")
    assert _docs_differences(changed)

    written = replace_blocks(changed, render_blocks(load_plan()))

    assert _docs_differences(written) == []
    assert written == docs


def test_a_removed_docs_row_is_named() -> None:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    may_change = "`wait` (an admin may change it)"
    row = f"| `caution` | `run` | {may_change} | {may_change} |\n"
    assert docs.count(row) == 1

    assert _docs_differences(docs.replace(row, "")) == [
        "table 'default-policy', row '`caution`': missing in the docs"
    ]


def _assert_once(found: list[str], expected: list[str], what: str) -> None:
    counts = Counter(found)
    assert sorted(counts) == sorted(expected), f"{what}: {sorted(counts)}"
    doubled = [item for item, count in counts.items() if count > 1]
    assert not doubled, f"{what} appear more than once: {doubled}"


def _check_shape(plan: dict[str, Any]) -> None:
    _assert_once(plan["levels"], _LEVELS, "levels")
    _assert_once([c["id"] for c in plan["callers"]], _CALLERS, "caller columns")
    _assert_once(plan["roles"], _ROLES, "roles")
    _assert_once([r["id"] for r in plan["relations"]], _RELATIONS, "relations")

    _assert_once([row["level"] for row in plan["default_policy"]], _LEVELS, "default policy rows")
    for row in plan["default_policy"]:
        assert set(row) == {"level", *_CALLERS}, row
        for caller in _CALLERS:
            cell = row[caller]
            assert cell["answer"] in ("run", "wait"), (row["level"], caller)
            assert set(cell) <= {"answer", "admin_may_change"}, (row["level"], caller)
            may_change = cell.get("admin_may_change", False)
            changeable = caller != "person" and row["level"] in ("caution", "dangerous")
            assert may_change is changeable, (row["level"], caller)

    limit = plan["hard_limit"]
    assert limit["level"] == "destructive" and limit["answer"] == "wait"
    _assert_once(limit["callers"], _CALLERS, "hard limit callers")

    pairs = [f"{row['role']}/{row['level']}" for row in plan["approve"]]
    _assert_once(pairs, [f"{r}/{lv}" for r in _ROLES for lv in _LEVELS], "approve rows")
    for row in plan["approve"]:
        assert set(row) == {"role", "level", *_RELATIONS}, row
        assert {row[r] for r in _RELATIONS} <= {"yes", "no"}, row

    rules = [row["rule"] for row in plan["rule_table"]]
    _assert_once(rules, list(_RULES), "rule table rows")
    assert rules == list(_RULES), "the rule table is out of order"
    assert {row["rule"]: row.get("level") for row in plan["rule_table"]} == _RULES
    for row in plan["rule_table"]:
        if row["rule"] in _NOT_DECLARED:
            assert set(row) == {"rule", "fits", "text"}, row["rule"]
            assert row["text"] == _MISSING_FACT, f"{row['rule']}: not the owner's sentence"
        else:
            assert set(row) == {"rule", "level", "fits"}, row["rule"]
    _assert_once([a["name"] for a in plan["attributes"]], _ATTRIBUTES, "attributes")
    assert all(a["coder_test"].strip() for a in plan["attributes"])
    numbers = [rule["number"] for rule in plan["attribute_rules"]]
    _assert_once(numbers, list(range(1, 10)), "attribute rules")
    assert all(rule["text"].strip() for rule in plan["attribute_rules"])

    role_rules = plan["role_rules"]
    _assert_once([r["id"] for r in role_rules], _ROLE_RULES, "role rules")
    for rule in role_rules:
        assert set(rule["approved_by"]) | set(rule.get("never", [])) <= set(_ROLES), rule["id"]
    (keycloak,) = [r for r in role_rules if r["id"] == "keycloak_write_in_login_realm"]
    assert keycloak["grant_covers"] is False
    assert keycloak["run_step_approved_by"] == ["Platform Admin"]

    knowledge_rules = plan["knowledge_rules"]
    _assert_once([r["id"] for r in knowledge_rules], _KNOWLEDGE_RULES, "knowledge rules")
    for rule in knowledge_rules:
        assert rule["answer"] in ("run", "wait"), rule["id"]
        assert set(rule.get("approved_by", [])) <= set(_ROLES), rule["id"]

    high_risk = plan["high_risk"]["rules"]
    _assert_once([r["id"] for r in high_risk], _HIGH_RISK_RULES, "high-risk rules")
    for rule in high_risk:
        assert rule["raises_to"] == "destructive", rule["id"]
    (target,) = [r for r in high_risk if r["id"] == "high_risk_target"]
    assert target["set_by"] == ["Admin", "Platform Admin"]
    assert target["removed_by"] == ["Platform Admin"]
    (meho,) = [r for r in high_risk if r["id"] == "inside_meho"]
    assert meho["set_by"] == ["MEHO"]
    assert meho["removed_by"] == []

    imported = plan["imported_level"]["rows"]
    _assert_once([row["stored"] for row in imported], _LEVELS, "imported level rows")
    for row in imported:
        assert set(row) == {"stored", *_LEVELS}, row
        for by_facts in _LEVELS:
            assert _LEVELS.index(row[by_facts]) >= _LEVELS.index(row["stored"]), (
                f"imported, stored {row['stored']}, facts give {by_facts}: "
                "lower than the stored level"
            )

    _check_imported_no_preview(plan["imported_no_preview"]["rows"])

    _check_step_no_stored_row(plan["step_no_stored_row"])

    _check_missing_attribute(plan)


def _check_step_no_stored_row(part: dict[str, Any]) -> None:
    """One row for each kind of operation and each registered level; the owner's decision.

    A package row is at least ``dangerous``, an imported row is
    ``destructive``, and no row is below its registered level. A row names
    the reason of the step exactly when the step sets the level.
    """
    assert set(part) == {"source", "rows", "text"}, sorted(part)
    assert part["source"] == "The project owner's decision of 9 December 2026."
    assert part["text"].strip()
    rows = part["rows"]
    keys = [f"{row['kind']}, {row['registered']}" for row in rows]
    expected = [f"{kind}, {level}" for kind in ("package", "import") for level in _LEVELS]
    _assert_once(keys, expected, "step with no stored row rows")
    floor = {"package": "dangerous", "import": "destructive"}
    for row in rows:
        name = f"step with no stored row, {row['kind']}, {row['registered']}"
        assert set(row) == {"kind", "registered", "level", "reason"}, name
        highest = max(row["registered"], floor[row["kind"]], key=_LEVELS.index)
        assert row["level"] == highest, f"{name}: not the highest of the row and the step"
        if row["kind"] == "package":
            named = row["level"] == "dangerous"
            wanted = "step_row_missing_in_package" if named else "none"
        else:
            named = row["registered"] != "destructive"
            wanted = "unknown_is_destructive" if named else "none"
        assert row["reason"] == wanted, f"{name}: the reason is not {wanted}"


def _check_missing_attribute(plan: dict[str, Any]) -> None:
    """The sentence, and one row for each case of an operation that leaves out a fact.

    A package row with the approval mark is ``dangerous`` and waits for every
    caller. A package row without it has its registered level, and the
    answers of the default policy at that level. An imported row has the
    level, the answer and the rule of its row of ``imported_no_preview``.
    """
    missing = plan["missing_attribute"]
    assert set(missing) == {"own_code", "text", "rows"}, sorted(missing)
    assert missing["own_code"] == "refused"
    assert missing["text"] == _MISSING_FACT, "missing_attribute: not the owner's sentence"
    rows = missing["rows"]
    _assert_once([row["id"] for row in rows], _MISSING_ROWS, "missing attribute rows")
    default = {row["level"]: row for row in plan["default_policy"]}
    no_preview = {
        row["preview"]: row
        for row in plan["imported_no_preview"]["rows"]
        if row["stored"] == "below destructive"
    }
    for row in rows:
        name = f"missing attribute, {row['id']}"
        assert row["operation"].strip(), name
        assert row["level"] in _LEVELS, name
        answers = {caller: row[caller]["answer"] for caller in _CALLERS}
        for caller in _CALLERS:
            assert set(row[caller]) == {"answer", "rule"}, (name, caller)
            assert row[caller]["rule"].startswith("model:"), (name, caller)
        if row["kind"] == "package":
            assert set(row) == {
                "id",
                "operation",
                "kind",
                "registered",
                "approval_mark",
                "level",
                *_CALLERS,
            }, name
            if row["approval_mark"]:
                assert row["level"] == "dangerous", f"{name}: the mark gives dangerous"
                assert set(answers.values()) == {"wait"}, f"{name}: a call runs"
            else:
                assert row["level"] == row["registered"], f"{name}: not the registered level"
                planned = {c: default[row["level"]][c]["answer"] for c in _CALLERS}
                assert answers == planned, f"{name}: not the default policy at its level"
        else:
            assert row["kind"] == "import", name
            assert set(row) == {"id", "operation", "kind", "preview", "level", *_CALLERS}, name
            same = no_preview[row["preview"]]
            assert row["level"] == same["level"], f"{name}: not the level of imported_no_preview"
            for caller in _CALLERS:
                found = (row[caller]["answer"], row[caller]["rule"])
                assert found == (same["answer"], same["rule"]), (name, caller)


def _check_imported_no_preview(rows: list[dict[str, Any]]) -> None:
    """Stored below ``destructive``: one row with a preview, one without; each waits.

    Stored as ``destructive`` (the stored level is a floor): no preview,
    ``destructive``, and the call is refused. No grant lets any row run.
    """
    keys = [f"{row['stored']}, {row['preview']}" for row in rows]
    expected = ["below destructive, True", "below destructive, False", "destructive, False"]
    _assert_once(keys, expected, "imported no-preview rows")
    for row in rows:
        name = f"imported, stored {row['stored']}, preview {row['preview']}"
        assert set(row) == {"stored", "preview", "level", "answer", "rule", "grant_runs"}, row
        assert row["grant_runs"] is False, f"{name}: a grant runs it"
        if row["stored"] == "destructive":
            assert row["level"] == "destructive", f"{name}: below the stored level"
            assert row["answer"] == "refused", f"{name}: not refused"
        else:
            assert row["answer"] == "wait", f"{name}: does not wait"
    (with_preview,) = [row for row in rows if row["preview"]]
    assert with_preview["level"] == "destructive"


def test_policy_plan_tables_shape() -> None:
    _check_shape(load_plan())


def test_the_role_rules_are_in_the_plan() -> None:
    rules = {rule["id"]: rule for rule in load_plan()["role_rules"]}
    assert list(rules) == _ROLE_RULES
    rights = rules["change_of_rights_in_meho"]
    assert rights["approved_by"] == ["Admin", "Platform Admin"]
    assert rights["never"] == ["Operator"]
    assert rights["text"] == (
        "**A change of rights inside MEHO** (a role, a grant for an agent): "
        "only an Admin or a Platform Admin approves it, never an Operator."
    )
    keycloak = rules["keycloak_write_in_login_realm"]
    assert keycloak["approved_by"] == ["Platform Admin"]
    assert keycloak["grant_covers"] is False
    assert keycloak["run_step_approved_by"] == ["Platform Admin"]


def test_the_knowledge_write_rule_is_in_the_plan() -> None:
    rules = {rule["id"]: rule for rule in load_plan()["knowledge_rules"]}
    assert list(rules) == _KNOWLEDGE_RULES
    knowledge = rules["knowledge_write"]
    assert knowledge["answer"] == "wait"
    assert knowledge["approved_by"] == ["Admin", "Platform Admin"]
    assert knowledge["preview"] is True
    memory = rules["memory_and_broadcast"]
    assert memory["answer"] == "run"
    assert memory["secret_check"] is True


def test_a_missing_attribute_says_the_owner_s_sentence() -> None:
    """The six rules and ``missing_attribute`` say the same sentence, and no level."""
    plan = load_plan()
    _check_imported_no_preview(plan["imported_no_preview"]["rows"])
    _check_missing_attribute(plan)

    rules = {row["rule"]: row for row in plan["rule_table"]}
    assert [rule for rule in rules if rule.endswith("_not_declared")] == _NOT_DECLARED
    assert len(_NOT_DECLARED) == 6
    texts = [rules[rule]["text"] for rule in _NOT_DECLARED]
    assert [*texts, plan["missing_attribute"]["text"]] == [_MISSING_FACT] * 7
    assert not any("level" in rules[rule] for rule in _NOT_DECLARED)


def test_one_comment_line_of_the_plan_file_names_the_owner_s_decisions() -> None:
    lines = write_policy_plan_tables.PLAN_FILE.read_text(encoding="utf-8").splitlines()
    named = [line for line in lines if line.startswith("#") and "December 2026" in line]
    about = [line for line in named if "8 and 9 December 2026" in line]
    assert len(about) == 1, about
    assert "release 0.50" in about[0]
    assert lines[lines.index(about[0]) + 1] == "missing_attribute:"


@pytest.mark.parametrize("rule", _NOT_DECLARED)
def test_the_shape_check_fails_on_a_level_or_another_sentence_for_a_missing_fact(
    rule: str,
) -> None:
    plan = load_plan()
    (row,) = [r for r in plan["rule_table"] if r["rule"] == rule]
    row["level"] = "destructive"
    with pytest.raises(AssertionError):
        _check_shape(plan)

    plan = load_plan()
    (row,) = [r for r in plan["rule_table"] if r["rule"] == rule]
    row["text"] = row["text"].replace("registered level", "level")
    with pytest.raises(AssertionError, match=f"{rule}: not the owner's sentence"):
        _check_shape(plan)


@pytest.mark.parametrize(
    ("row_id", "key", "value", "message"),
    [
        ("package_caution_marked", "level", "caution", "the mark gives dangerous"),
        ("package_caution_marked", "person", {"answer": "run", "rule": "model:x"}, "a call runs"),
        ("package_caution", "level", "dangerous", "not the registered level"),
        (
            "package_caution",
            "person",
            {"answer": "wait", "rule": "model:waits_for_person"},
            "not the default policy at its level",
        ),
        ("package_safe", "level", "caution", "not the registered level"),
        ("import_with_preview", "level", "dangerous", "not the level of imported_no_preview"),
        ("import_no_preview", "level", "destructive", "not the level of imported_no_preview"),
    ],
)
def test_the_shape_check_fails_on_a_wrong_cell_of_a_missing_attribute_row(
    row_id: str, key: str, value: Any, message: str
) -> None:
    plan = load_plan()
    (row,) = [r for r in plan["missing_attribute"]["rows"] if r["id"] == row_id]
    row[key] = value
    with pytest.raises(AssertionError, match=f"missing attribute, {row_id}: {message}"):
        _check_shape(plan)


@pytest.mark.parametrize("change", ["remove", "double", "other_sentence", "old_key"])
def test_the_shape_check_fails_on_a_changed_missing_attribute_part(change: str) -> None:
    plan = load_plan()
    missing = plan["missing_attribute"]
    rows = missing["rows"]
    if change == "remove":
        missing["rows"] = rows[1:]
    elif change == "double":
        missing["rows"] = [*rows, rows[0]]
    elif change == "other_sentence":
        missing["text"] = "For a connector package or an import, the operation is `destructive`."
    else:
        missing["package_or_import"] = "destructive"
    with pytest.raises(AssertionError):
        _check_shape(plan)


def test_a_changed_missing_attribute_docs_cell_is_named() -> None:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    cell = "with no approval mark | `caution` | `run` (`model:person_runs_caution`) |"
    assert docs.count(cell) == 1
    changed = docs.replace(cell, "with no approval mark | `dangerous` | `wait` |")

    key = "a connector package operation registered at `caution`, with no approval mark"
    assert _docs_differences(changed) == [
        f"table 'missing-attribute', row {key!r}, cell 'Level in force': "
        "the docs say '`dangerous`', the plan file says '`caution`'",
        f"table 'missing-attribute', row {key!r}, cell 'A person in the web console': "
        "the docs say '`wait`', the plan file says '`run` (`model:person_runs_caution`)'",
    ]


def test_another_sentence_below_the_missing_attribute_docs_table_is_named() -> None:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    assert docs.count(_MISSING_FACT) == 1
    changed = docs.replace(_MISSING_FACT, "The operation is `destructive`.")

    (found,) = _docs_differences(changed)
    assert found.startswith("table 'missing-attribute': the text below the table is ")


@pytest.mark.parametrize(
    ("index", "key", "value"),
    [
        (1, "level", "caution"),
        (1, "level", "destructive"),
        (1, "reason", "none"),
        (3, "reason", "step_row_missing_in_package"),
        (6, "level", "dangerous"),
        (6, "reason", "step_row_missing_in_package"),
        (7, "reason", "unknown_is_destructive"),
    ],
)
def test_the_shape_check_fails_on_a_wrong_cell_of_a_step_with_no_stored_row(
    index: int, key: str, value: str
) -> None:
    plan = load_plan()
    plan["step_no_stored_row"]["rows"][index][key] = value
    with pytest.raises(AssertionError):
        _check_shape(plan)


@pytest.mark.parametrize("change", ["removed_row", "doubled_row", "other_source", "new_key"])
def test_the_shape_check_fails_on_a_changed_step_with_no_stored_row_part(change: str) -> None:
    plan = load_plan()
    part = plan["step_no_stored_row"]
    if change == "removed_row":
        del part["rows"][0]
    elif change == "doubled_row":
        part["rows"].append(dict(part["rows"][0]))
    elif change == "other_source":
        part["source"] = "A guess."
    else:
        part["package_or_import"] = "dangerous"
    with pytest.raises(AssertionError):
        _check_shape(plan)


def test_a_changed_docs_cell_of_a_step_with_no_stored_row_is_named() -> None:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    cell = "registered at `caution` | `dangerous` | `step_row_missing_in_package` |"
    assert docs.count(cell) == 1
    changed = docs.replace(cell, "registered at `caution` | `destructive` | none |")

    key = "a multi-step operation of a connector package, registered at `caution`"
    assert _docs_differences(changed) == [
        f"table 'step-no-stored-row', row {key!r}, cell 'Level in force': "
        "the docs say '`destructive`', the plan file says '`dangerous`'",
        f"table 'step-no-stored-row', row {key!r}, cell 'Reason': "
        "the docs say 'none', the plan file says '`step_row_missing_in_package`'",
    ]


def test_destructive_waits_for_every_caller_and_unknown_requester_counts_as_destructive() -> None:
    plan = load_plan()
    (destructive,) = [row for row in plan["default_policy"] if row["level"] == "destructive"]
    assert all(destructive[c] == {"answer": "wait"} for c in _CALLERS)
    by_role = {(row["role"], row["level"]): row for row in plan["approve"]}
    for role in _ROLES:
        for level in _LEVELS:
            assert (
                by_role[(role, level)]["unknown_requester"] == by_role[(role, "destructive")]["own"]
            ), (role, level)


@pytest.mark.parametrize(
    ("part", "change"),
    [
        ("default_policy", "remove"),
        ("default_policy", "double"),
        ("approve", "remove"),
        ("approve", "double"),
        ("rule_table", "remove"),
        ("rule_table", "double"),
        ("attributes", "remove"),
        ("attributes", "double"),
        ("attribute_rules", "remove"),
        ("attribute_rules", "double"),
    ],
)
def test_the_shape_check_fails_on_a_removed_or_doubled_row(part: str, change: str) -> None:
    plan = load_plan()
    rows = plan[part]
    plan[part] = rows[1:] if change == "remove" else [*rows, rows[0]]
    with pytest.raises(AssertionError):
        _check_shape(plan)


def test_the_shape_check_fails_on_admin_may_change_on_destructive() -> None:
    plan = load_plan()
    plan["default_policy"][3]["service_agent"]["admin_may_change"] = True
    with pytest.raises(AssertionError):
        _check_shape(plan)


@pytest.mark.parametrize("change", ["remove", "double"])
def test_the_shape_check_fails_on_a_removed_or_doubled_high_risk_rule(change: str) -> None:
    plan = load_plan()
    rules = plan["high_risk"]["rules"]
    plan["high_risk"]["rules"] = rules[1:] if change == "remove" else [*rules, rules[0]]
    with pytest.raises(AssertionError):
        _check_shape(plan)


@pytest.mark.parametrize(
    ("index", "key", "value"),
    [
        (0, "raises_to", "dangerous"),
        (1, "raises_to", "dangerous"),
        (0, "removed_by", ["Admin", "Platform Admin"]),
        (0, "removed_by", []),
        (1, "removed_by", ["Platform Admin"]),
        (0, "set_by", ["Operator", "Platform Admin"]),
        (0, "set_by", ["Admin"]),
        (0, "set_by", ["Platform Admin", "Admin"]),
        (1, "set_by", ["Operator"]),
        (1, "set_by", []),
    ],
)
def test_the_shape_check_fails_on_a_wrong_high_risk_cell(index: int, key: str, value: Any) -> None:
    plan = load_plan()
    plan["high_risk"]["rules"][index][key] = value
    with pytest.raises(AssertionError):
        _check_shape(plan)


def test_a_changed_high_risk_docs_cell_is_named() -> None:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    cell = "| Admin, Platform Admin | Platform Admin |"
    assert docs.count(cell) == 1
    changed = docs.replace(cell, "| Admin, Platform Admin | Admin |")

    assert _docs_differences(changed) == [
        "table 'high-risk', row '`high_risk_target`', cell 'Who takes it off': "
        "the docs say 'Admin', the plan file says 'Platform Admin'"
    ]


@pytest.mark.parametrize(("index", "cell"), [(1, "safe"), (2, "caution"), (3, "dangerous")])
def test_the_shape_check_fails_on_an_imported_level_below_the_stored_level(
    index: int, cell: str
) -> None:
    plan = load_plan()
    plan["imported_level"]["rows"][index][cell] = "safe"
    with pytest.raises(AssertionError, match="lower than the stored level"):
        _check_shape(plan)


@pytest.mark.parametrize("change", ["remove", "double"])
def test_the_shape_check_fails_on_a_removed_or_doubled_imported_level_row(change: str) -> None:
    plan = load_plan()
    rows = plan["imported_level"]["rows"]
    plan["imported_level"]["rows"] = rows[1:] if change == "remove" else [*rows, rows[0]]
    with pytest.raises(AssertionError):
        _check_shape(plan)


@pytest.mark.parametrize(("key", "value"), [("answer", "run"), ("grant_runs", True)])
def test_the_shape_check_fails_when_an_imported_row_with_no_preview_can_run(
    key: str, value: object
) -> None:
    plan = load_plan()
    rows = plan["imported_no_preview"]["rows"]
    (row,) = [r for r in rows if not r["preview"] and r["stored"] == "below destructive"]
    row[key] = value
    with pytest.raises(AssertionError, match="imported, stored below destructive, preview False"):
        _check_shape(plan)


@pytest.mark.parametrize(("key", "value"), [("level", "dangerous"), ("answer", "wait")])
def test_the_shape_check_fails_when_a_row_stored_as_destructive_goes_below_the_floor(
    key: str, value: object
) -> None:
    plan = load_plan()
    (row,) = [r for r in plan["imported_no_preview"]["rows"] if r["stored"] == "destructive"]
    row[key] = value
    with pytest.raises(AssertionError, match="imported, stored destructive, preview False"):
        _check_shape(plan)
