#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Write the tables of the policy plan into the docs.

The tables live in one data file, ``backend/tests/policy_plan/plan_tables.yaml``.
This command writes the default policy, the "who approves" table, the
high-risk targets table, the table of the level of an imported operation,
the table of an imported operation with no preview, the table of a
declared step with no stored row and the table of an operation that leaves
out a fact into ``docs/codebase/policy.md``. Each table sits between two
marker lines:

    <!-- policy-plan:<name> -->
    ...
    <!-- end policy-plan:<name> -->

Only the text between the markers changes. ``tests/test_policy_plan_tables.py``
fails when the docs differ from the file.

Run from ``backend/``::

    uv run python -m scripts.write_policy_plan_tables
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml

BACKEND = Path(__file__).resolve().parents[1]
PLAN_FILE = BACKEND / "tests" / "policy_plan" / "plan_tables.yaml"
DOCS_FILE = BACKEND.parent / "docs" / "codebase" / "policy.md"
COMMAND = "cd backend && uv run python -m scripts.write_policy_plan_tables"

#: The tables, by marker name.
DEFAULT_POLICY = "default-policy"
WHO_APPROVES = "who-approves"
HIGH_RISK = "high-risk"
IMPORTED_LEVEL = "imported-level"
IMPORTED_NO_PREVIEW = "imported-no-preview"
STEP_NO_STORED_ROW = "step-no-stored-row"
MISSING_ATTRIBUTE = "missing-attribute"


class PlanTablesError(Exception):
    """The docs have no place for a table, or the plan file has a cell the docs cannot show."""


class _UniqueKeyLoader(yaml.SafeLoader):  # type: ignore[misc]  # yaml has no stubs here
    """A safe loader that refuses a repeated key in one map, an anchor, an alias and a merge key.

    The plan file is plain data with every cell written out, so a reader of
    the file sees each cell where it stands. ``yaml.safe_load`` keeps only the
    last of two equal keys, so a second answer for the same caller would
    replace the first one without a word.
    """

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()
        line = event.start_mark.line + 1
        if isinstance(event, yaml.AliasEvent):
            raise PlanTablesError(
                f"the alias *{event.anchor} at line {line}: the plan file uses no aliases"
            )
        if getattr(event, "anchor", None):
            raise PlanTablesError(
                f"the anchor &{event.anchor} at line {line}: the plan file uses no anchors"
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> Any:
        seen: set[object] = set()
        for key_node, _value in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                line = key_node.start_mark.line + 1
                raise PlanTablesError(
                    f"the merge key << at line {line}: the plan file uses no merge keys"
                )
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                line = key_node.start_mark.line + 1
                raise PlanTablesError(f"the key {key!r} appears twice in one map (line {line})")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_plan(path: Path = PLAN_FILE) -> dict[str, Any]:
    # A SafeLoader subclass, so it makes no Python objects.
    plan = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
    if not isinstance(plan, dict):
        raise PlanTablesError(f"{path} does not hold a map")
    return plan


def _row(cells: list[str]) -> str:
    return "| " + " | ".join(cells) + " |"


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    return [_row(header), _row(["---"] * len(header)), *(_row(r) for r in rows)]


def _policy_cell(cell: dict[str, Any]) -> str:
    text = f"`{cell['answer']}`"
    if cell.get("admin_may_change"):
        text += " (an admin may change it)"
    return text


def render_default_policy(plan: dict[str, Any]) -> str:
    callers = plan["callers"]
    header = ["Level", *(c["text"].capitalize() for c in callers)]
    rows = [
        [f"`{row['level']}`", *(_policy_cell(row[c["id"]]) for c in callers)]
        for row in plan["default_policy"]
    ]
    limit = plan["hard_limit"]
    return "\n".join([*_table(header, rows), "", f"The hard limit: {limit['text']}"])


def render_who_approves(plan: dict[str, Any]) -> str:
    relations = plan["relations"]
    header = ["Role", "Level", *(r["text"].capitalize() for r in relations)]
    rows = [
        [row["role"], f"`{row['level']}`", *(row[r["id"]] for r in relations)]
        for row in plan["approve"]
    ]
    return "\n".join(_table(header, rows))


def _names(names: list[str], none: str) -> str:
    return ", ".join(names) if names else none


def render_high_risk(plan: dict[str, Any]) -> str:
    part = plan["high_risk"]
    header = ["Rule", "Applies to", "What moves", "Level", "Who sets it", "Who takes it off"]
    rows = [
        [
            f"`{rule['id']}`",
            rule["applies_to"],
            rule["moves"],
            f"`{rule['raises_to']}`",
            _names(rule["set_by"], "nobody"),
            _names(rule["removed_by"], "nobody"),
        ]
        for rule in part["rules"]
    ]
    return "\n".join([*_table(header, rows), "", part["text"]])


def render_imported_level(plan: dict[str, Any]) -> str:
    part = plan["imported_level"]
    levels = plan["levels"]
    header = ["Stored level", *(f"Facts give `{level}`" for level in levels)]
    rows = [
        [f"`{row['stored']}`", *(f"`{row[level]}`" for level in levels)] for row in part["rows"]
    ]
    return "\n".join([*_table(header, rows), "", part["text"]])


def _yes_no(value: bool) -> str:
    return "yes" if value else "no"


def render_imported_no_preview(plan: dict[str, Any]) -> str:
    part = plan["imported_no_preview"]
    header = [
        "Stored level",
        "Has a preview",
        "Level in force",
        "Every caller",
        "A grant lets it run",
    ]
    rows = [
        [
            row["stored"],
            _yes_no(row["preview"]),
            f"`{row['level']}`",
            f"`{row['answer']}` (`{row['rule']}`)",
            _yes_no(row["grant_runs"]),
        ]
        for row in part["rows"]
    ]
    return "\n".join([*_table(header, rows), "", part["text"]])


#: The words of the docs table for each kind of operation with such a step.
_STEP_NO_ROW_KINDS = {
    "package": "a multi-step operation of a connector package, registered at",
    "import": "an imported operation, stored at",
}


def render_step_no_stored_row(plan: dict[str, Any]) -> str:
    part = plan["step_no_stored_row"]
    header = ["Operation with a declared step that has no stored row", "Level in force", "Reason"]
    rows = [
        [
            f"{_STEP_NO_ROW_KINDS[row['kind']]} `{row['registered']}`",
            f"`{row['level']}`",
            "none" if row["reason"] == "none" else f"`{row['reason']}`",
        ]
        for row in part["rows"]
    ]
    return "\n".join([*_table(header, rows), "", part["text"], "", f"Source: {part['source']}"])


def render_missing_attribute(plan: dict[str, Any]) -> str:
    part = plan["missing_attribute"]
    callers = plan["callers"]
    header = [
        "Operation that leaves out a fact",
        "Level in force",
        *(c["text"].capitalize() for c in callers),
    ]
    rows = [
        [
            row["operation"],
            f"`{row['level']}`",
            *(f"`{row[c['id']]['answer']}` (`{row[c['id']]['rule']}`)" for c in callers),
        ]
        for row in part["rows"]
    ]
    return "\n".join([*_table(header, rows), "", part["text"]])


def render_blocks(plan: dict[str, Any]) -> dict[str, str]:
    """The text between the markers of each table."""
    return {
        DEFAULT_POLICY: render_default_policy(plan),
        WHO_APPROVES: render_who_approves(plan),
        HIGH_RISK: render_high_risk(plan),
        IMPORTED_LEVEL: render_imported_level(plan),
        IMPORTED_NO_PREVIEW: render_imported_no_preview(plan),
        STEP_NO_STORED_ROW: render_step_no_stored_row(plan),
        MISSING_ATTRIBUTE: render_missing_attribute(plan),
    }


def _markers(name: str) -> tuple[str, str]:
    return f"<!-- policy-plan:{name} -->", f"<!-- end policy-plan:{name} -->"


def read_block(text: str, name: str) -> str:
    """The text between the two marker lines of *name*."""
    start, end = _markers(name)
    lines = text.splitlines()
    if lines.count(start) != 1 or lines.count(end) != 1:
        raise PlanTablesError(f"the docs need the lines {start!r} and {end!r}, each once")
    first, last = lines.index(start), lines.index(end)
    if last < first:
        raise PlanTablesError(f"{end!r} comes before {start!r} in the docs")
    return "\n".join(lines[first + 1 : last]).strip("\n")


def replace_blocks(text: str, blocks: dict[str, str]) -> str:
    """*text* with the part between each pair of markers replaced."""
    for name, block in blocks.items():
        read_block(text, name)
        start, end = _markers(name)
        lines = text.splitlines()
        first, last = lines.index(start), lines.index(end)
        lines[first + 1 : last] = ["", block, ""]
        text = "\n".join(lines) + "\n"
    return text


def main() -> int:
    docs = DOCS_FILE.read_text(encoding="utf-8")
    new = replace_blocks(docs, render_blocks(load_plan()))
    if new == docs:
        print(f"{DOCS_FILE.name} is up to date")
        return 0
    DOCS_FILE.write_text(new, encoding="utf-8")
    print(f"wrote the policy plan tables into {DOCS_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
