# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The command line help, the web console and ``docs/codebase/mcp.md`` name no policy switch.

MEHO has no policy switch. These texts must not tell a person or an agent
to turn one on.

The texts about the stored "always wait" mark of a classification entry
promise no wait: they name ``approvals.operations`` of the policy file.

The audit guide says both meanings of the audit field ``sandbox_mode``.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]

#: The names of the old policy switches. No text below may name one.
OLD_SWITCHES = (
    "CUSTOM_POLICY",
    "POLICY_CLASSIFICATION",
    "POLICY_ENGINE_SHADOW",
    "POLICY_APPROVER_ROUTING",
)

_GO_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _read(relative: str) -> str:
    return (_REPO_ROOT / relative).read_text(encoding="utf-8")


def _go_string(relative: str, anchor: str) -> str:
    """The Go string expression that starts on the line with ``anchor``.

    The expression is a chain of ``"..." +`` lines; it ends on the first
    line that does not end with ``+``.
    """
    lines = _read(relative).splitlines()
    start = next(i for i, line in enumerate(lines) if anchor in line)
    parts: list[str] = []
    first = lines[start]
    for line in [first[first.index(anchor) :], *lines[start + 1 :]]:
        parts.extend(_GO_STRING.findall(line))
        if not line.rstrip().endswith("+"):
            break
    text = "".join(parts)
    return text.replace("\\n", " ").replace('\\"', '"')


def _flat(text: str) -> str:
    return " ".join(text.replace("`", "").split())


#: Texts that name no old policy switch.
TEXTS_WITHOUT_A_SWITCH: dict[str, str] = {
    "cli help: meho policy explain": _flat(
        _go_string("cli/internal/cmd/policy/explain.go", 'Long: "explain calls')
    ),
    "cli help: meho connector classify": _flat(
        _go_string("cli/internal/cmd/connector/classify.go", "const classifyNote =")
    ),
    "cli help: meho connector overrides": _flat(
        _go_string("cli/internal/cmd/connector/overrides.go", 'Long: "overrides calls')
    ),
    "console: classify page": _flat(
        _read("backend/src/meho_backplane/ui/templates/policy/classify.html")
    ),
    "docs/codebase/mcp.md": _flat(_read("docs/codebase/mcp.md")),
}


@pytest.mark.parametrize("name", sorted(TEXTS_WITHOUT_A_SWITCH))
def test_names_no_policy_switch(name: str) -> None:
    text = TEXTS_WITHOUT_A_SWITCH[name]
    named = [switch for switch in OLD_SWITCHES if switch in text]
    assert named == [], name


def test_the_texts_were_found() -> None:
    """Each collected text is there, so a moved text cannot pass by being empty."""
    for name, text in TEXTS_WITHOUT_A_SWITCH.items():
        assert text.strip(), name


# ---------------------------------------------------------------------------
# The stored "always wait" mark: no text says that it makes a call wait
# ---------------------------------------------------------------------------

_CLASSIFY_GO = "cli/internal/cmd/connector/classify.go"


def _cli_reference_of_classify() -> str:
    """The part of the made command line page about ``meho connector classify``."""
    page = _read("docs-site/reference/cli.md")
    start = page.index("### `meho connector classify`")
    return page[start : page.index("\n### ", start)]


#: Texts about the "always wait" mark of a classification entry.
ALWAYS_WAIT_TEXTS: dict[str, str] = {
    "cli help: the note": _flat(_go_string(_CLASSIFY_GO, "const alwaysWaitNote =")),
    "cli help: --always-wait": _flat(_go_string(_CLASSIFY_GO, '"keep the stored')),
    "cli reference: meho connector classify": _flat(_cli_reference_of_classify()),
    "console: classify page": _flat(
        _read("backend/src/meho_backplane/ui/templates/policy/classify.html")
    ),
}

#: What the old texts said. The mark makes no call wait, so none may say it.
_OLD_PROMISES = (
    "every call of a matched operation waits",
    "yes: every call waits",
    "back to the operation's own",
)


@pytest.mark.parametrize("name", sorted(ALWAYS_WAIT_TEXTS))
def test_an_always_wait_text_promises_no_wait_and_names_the_policy_file(name: str) -> None:
    text = ALWAYS_WAIT_TEXTS[name]
    assert [promise for promise in _OLD_PROMISES if promise in text] == [], name
    assert "approvals.operations" in text, name
    assert "a new mark is refused" in text or "refuses a new one" in text, name


def test_the_classify_help_puts_the_note_into_the_long_text() -> None:
    source = _read(_CLASSIFY_GO)
    assert "alwaysWaitNote + " in source
    assert 'Short: "Set the category or labels of operations' in source


# ---------------------------------------------------------------------------
# The audit field ``sandbox_mode``: the guide says both meanings
# ---------------------------------------------------------------------------


def test_the_audit_guide_says_both_meanings_of_the_sandbox_mode_field() -> None:
    """A row of an older release holds sandbox mode, a new row holds test mode."""
    guide = _read("docs-site/guides/audit-forensics.md")
    (line,) = [row for row in guide.splitlines() if row.startswith("| `sandbox_mode` |")]
    assert "A row written since release 0.50" in line
    assert "test mode (`YOLO_MODE`)" in line
    assert "A row written by an older release" in line
    assert "the old sandbox mode was on" in line
    assert "The upgrade changes no stored row" in line
