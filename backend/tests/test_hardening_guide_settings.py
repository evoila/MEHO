# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every setting the hardening guide names is a real setting of this release.

The guide (``docs-site/install/hardening-guide.md``) ends with a table of
every setting it names, with its default. This test reads that table:

* a ``Chart`` row names a key of ``deploy/charts/meho/values.yaml``, and its
  default is the default of the chart;
* an ``extraEnv`` row names a field of the backend settings, and its default
  is the default of that field;
* a ``Removed`` row names a variable in the list of removed install variables.

It also checks every setting the text of the guide names outside the table:
a chart key must be in the chart, an install variable in the settings or
in the list of removed variables.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from meho_backplane.removed_variables import REMOVED_VARIABLES
from meho_backplane.settings import Settings

_REPO = Path(__file__).resolve().parents[2]
_GUIDE = _REPO / "docs-site/install/hardening-guide.md"
_VALUES = _REPO / "deploy/charts/meho/values.yaml"

_TABLE_HEADING = "## Every setting on this page"
_CODE = re.compile(r"`([^`]+)`")
_FENCE = re.compile(r"^```.*?^```[^\n]*$", re.MULTILINE | re.DOTALL)
_CHART_KEY = re.compile(r"^[a-z][A-Za-z]*(?:\.[a-z][A-Za-z]*)+$")
_VARIABLE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_MISSING = object()


def _values() -> dict[str, Any]:
    return yaml.safe_load(_VALUES.read_text(encoding="utf-8"))


def _chart_value(values: dict[str, Any], key: str) -> Any:
    node: Any = values
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def _table_rows(text: str) -> list[list[str]]:
    """The rows of the settings table: setting, where, default, safe value."""
    _, found, rest = text.partition(_TABLE_HEADING)
    if not found:
        return []
    rows = []
    for line in rest.splitlines():
        if not line.startswith("|"):
            if rows:
                break
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells[0] in ("Setting", "---"):
            continue
        rows.append(cells)
    return rows


def _code_tokens(text: str) -> set[str]:
    """The inline code of *text*, outside fenced blocks.

    A fenced block's three backticks would pair with the wrong inline
    backticks and hide every setting after the block. A token like
    ``networkPolicy.enabled: true`` names the setting before the colon.
    """
    return {token.split(":")[0].strip() for token in _CODE.findall(_FENCE.sub("", text))}


def _default_matches(cell: str, value: Any) -> bool:
    """Whether the default column of a row says *value*."""
    if cell.startswith("empty"):
        return value in ("", None) or value == [] or value == {}
    literal = _CODE.fullmatch(cell.split(" ")[0])
    if literal is None:
        return False
    if isinstance(value, bool):
        return literal.group(1) == str(value).lower()
    return literal.group(1) == str(value)


def _settings_default(name: str) -> Any:
    field = Settings.model_fields.get(name.lower())
    return _MISSING if field is None else field.default


def _row_mistakes(rows: list[list[str]], values: dict[str, Any]) -> list[str]:
    mistakes = []
    for setting, where, default, *_ in rows:
        name = setting.strip("`")
        if where == "Chart":
            value = _chart_value(values, name)
            if value is _MISSING:
                mistakes.append(f"{name}: not a key of the chart")
            elif not _default_matches(default, value):
                mistakes.append(
                    f"{name}: the chart's default is {value!r}, the guide says {default}"
                )
        elif where == "`extraEnv`":
            value = _settings_default(name)
            if value is _MISSING:
                mistakes.append(f"{name}: not a backend setting")
            elif not _default_matches(default, value):
                mistakes.append(f"{name}: the default is {value!r}, the guide says {default}")
        elif where.startswith("Removed"):
            if name not in REMOVED_VARIABLES:
                mistakes.append(f"{name}: not in the list of removed install variables")
        else:
            mistakes.append(f"{name}: unknown place {where!r}")
    return mistakes


def _text_mistakes(text: str, values: dict[str, Any]) -> list[str]:
    """Settings the text names that the chart or the backend does not have."""
    mistakes = []
    for token in sorted(_code_tokens(text)):
        if _CHART_KEY.match(token) and token.split(".")[0] in values:
            if _chart_value(values, token) is _MISSING:
                mistakes.append(f"{token}: not a key of the chart")
        elif (
            _VARIABLE.match(token)
            and token not in REMOVED_VARIABLES
            and _settings_default(token) is _MISSING
        ):
            mistakes.append(f"{token}: not a backend setting")
    return mistakes


def _removed_rows_missing(text: str, rows: list[list[str]]) -> list[str]:
    """Removed variables the text names that the table does not mark as removed."""
    marked = {row[0].strip("`") for row in rows if row[1].startswith("Removed")}
    named = {token for token in _code_tokens(text) if token in REMOVED_VARIABLES}
    return sorted(named - marked)


def test_the_guide_has_the_settings_table() -> None:
    rows = _table_rows(_GUIDE.read_text(encoding="utf-8"))
    assert len(rows) >= 15
    assert all(len(row) == 4 for row in rows)


def test_every_row_of_the_table_is_a_real_setting() -> None:
    rows = _table_rows(_GUIDE.read_text(encoding="utf-8"))
    assert _row_mistakes(rows, _values()) == []


def test_every_setting_in_the_text_is_a_real_setting() -> None:
    assert _text_mistakes(_GUIDE.read_text(encoding="utf-8"), _values()) == []


def test_every_removed_variable_in_the_text_is_marked_removed() -> None:
    text = _GUIDE.read_text(encoding="utf-8")
    assert _removed_rows_missing(text, _table_rows(text)) == []


def test_every_setting_of_the_text_is_in_the_table() -> None:
    """The table is the full list: a setting the text names has its row."""
    text = _GUIDE.read_text(encoding="utf-8")
    values = _values()
    in_table = {row[0].strip("`") for row in _table_rows(text)}
    named = {
        token
        for token in _code_tokens(text)
        if (_CHART_KEY.match(token) and token.split(".")[0] in values) or _VARIABLE.match(token)
    }
    assert sorted(named - in_table) == []


# The checks above, on made-up guides: they must find each kind of mistake.

_VALUES_SAMPLE: dict[str, Any] = {
    "config": {"targetSsrfAllowlist": "", "mcpSessionStartLimitPerMinute": "60"},
    "networkPolicy": {"enabled": True, "extraEgress": []},
}


def _guide(*rows: str, text: str = "") -> str:
    head = "| Setting | Where | Default | Safe value |\n| --- | --- | --- | --- |\n"
    return f"{text}\n\n{_TABLE_HEADING}\n\n{head}" + "\n".join(rows) + "\n\nAfter the table.\n"


def test_a_guide_without_the_table_has_no_rows() -> None:
    assert _table_rows("# A guide\n\n| a | b |\n") == []


def test_the_rows_end_at_the_end_of_the_table() -> None:
    text = (
        _guide("| `networkPolicy.enabled` | Chart | `true` | `true` |") + "| not | a | row | . |\n"
    )
    assert _table_rows(text) == [["`networkPolicy.enabled`", "Chart", "`true`", "`true`"]]


@pytest.mark.parametrize(
    ("row", "mistake"),
    [
        ("| `config.madeUpKey` | Chart | empty | x |", "config.madeUpKey: not a key of the chart"),
        (
            "| `networkPolicy.enabled.more` | Chart | empty | x |",
            "networkPolicy.enabled.more: not a key of the chart",
        ),
        (
            "| `networkPolicy.enabled` | Chart | `false` | x |",
            "networkPolicy.enabled: the chart's default is True, the guide says `false`",
        ),
        (
            "| `config.mcpSessionStartLimitPerMinute` | Chart | `0` | x |",
            "config.mcpSessionStartLimitPerMinute: the chart's default is '60', the guide says `0`",
        ),
        (
            "| `config.targetSsrfAllowlist` | Chart | `10.0.0.0/8` | x |",
            "config.targetSsrfAllowlist: the chart's default is '', the guide says `10.0.0.0/8`",
        ),
        (
            "| `MEHO_MADE_UP_SWITCH` | `extraEnv` | empty | x |",
            "MEHO_MADE_UP_SWITCH: not a backend setting",
        ),
        (
            "| `VAULT_KV_TENANT_SCOPE_PREFIX` | `extraEnv` | empty | x |",
            "VAULT_KV_TENANT_SCOPE_PREFIX: the default is 'secret/tenants/{tenant_id}/', "
            "the guide says empty",
        ),
        (
            "| `VAULT_ADDR_TYPO` | Removed in 0.50 | none | x |",
            "VAULT_ADDR_TYPO: not in the list of removed install variables",
        ),
        (
            "| `config.targetSsrfAllowlist` | Helm | empty | x |",
            "config.targetSsrfAllowlist: unknown place 'Helm'",
        ),
    ],
)
def test_a_wrong_row_is_found(row: str, mistake: str) -> None:
    assert _row_mistakes(_table_rows(_guide(row)), _VALUES_SAMPLE) == [mistake]


def test_correct_rows_pass() -> None:
    rows = _table_rows(
        _guide(
            "| `networkPolicy.enabled` | Chart | `true` | `true` |",
            "| `networkPolicy.extraEgress` | Chart | empty | narrow |",
            "| `config.targetSsrfAllowlist` | Chart | empty (no private address) | narrow |",
            "| `VAULT_KV_TENANT_SCOPE_PREFIX` | `extraEnv` "
            "| `secret/tenants/{tenant_id}/` | default |",
            "| `AGENT_GRANT_REQUIRED` | Removed in 0.50 | none | take it out |",
        )
    )
    assert _row_mistakes(rows, _VALUES_SAMPLE) == []


def test_a_wrong_setting_in_the_text_is_found() -> None:
    text = "Set `config.targetSsrfAlowlist` and `VAULT_KV_TENANT_PREFIX`, not `vc.example.com`."
    assert _text_mistakes(text, _VALUES_SAMPLE) == [
        "VAULT_KV_TENANT_PREFIX: not a backend setting",
        "config.targetSsrfAlowlist: not a key of the chart",
    ]


def test_a_removed_variable_without_its_row_is_found() -> None:
    text = _guide(
        "| `networkPolicy.enabled` | Chart | `true` | `true` |",
        text="Take `AGENT_GRANT_REQUIRED` out.",
    )
    assert _removed_rows_missing(text, _table_rows(text)) == ["AGENT_GRANT_REQUIRED"]


def test_a_fenced_block_does_not_hide_the_settings_after_it() -> None:
    text = _guide(
        "| `networkPolicy.enabled` | Chart | `true` | `true` |",
        text=(
            "```bash\nmeho agent-principal register a --grants read-targets\n```\n\n"
            "Set `config.targetSsrfAlowlist` and `VAULT_KV_TENANT_PREFIX`. "
            "Take `AGENT_GRANT_REQUIRED` out."
        ),
    )
    assert _text_mistakes(text, _VALUES_SAMPLE) == [
        "VAULT_KV_TENANT_PREFIX: not a backend setting",
        "config.targetSsrfAlowlist: not a key of the chart",
    ]
    assert _removed_rows_missing(text, _table_rows(text)) == ["AGENT_GRANT_REQUIRED"]


def test_a_setting_in_a_fenced_block_is_not_read() -> None:
    text = "```yaml\nconfig:\n  `config.madeUpKey`\n```\n"
    assert _code_tokens(text) == set()


def test_a_key_with_its_value_names_the_key() -> None:
    text = "Keep `networkPolicy.enabled: true` and `config.madeUpKey:\nvault`."
    assert _code_tokens(text) == {"networkPolicy.enabled", "config.madeUpKey"}
    assert _text_mistakes(text, _VALUES_SAMPLE) == ["config.madeUpKey: not a key of the chart"]
