# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MEHO has no setting for "an agent needs a grant": the rule holds on every install.

An agent login with no matching grant is refused, and no install variable,
chart key or CLI text can change that. So no file of the product code
(``backend/src``), of the install files (``deploy/``) or of the CLI
(``cli/``) names the old setting, in any spelling. A file that names it
again fails here. The one file that names it is the list of removed install
variables (``removed_variables.py``): the start step warns when an install
still sets it.

What the rule does is tested in ``tests/test_agent_grant_required.py``.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from meho_backplane.settings import Settings

_REPO = Path(__file__).resolve().parents[3]

#: The folders that must not name the setting.
_FOLDERS = ("backend/src", "deploy", "cli")

#: The list of removed install variables: it names the variable to warn about it.
_THE_LIST = "backend/src/meho_backplane/removed_variables.py"

#: Folders that hold no source of ours: build output and caches.
_SKIPPED_PARTS = frozenset({"__pycache__", "bin", "node_modules", ".venv"})

#: The setting as an install variable, a settings field or a chart key.
_NAME = re.compile(r"agent[_-]?grant[_-]?required", re.IGNORECASE)


def _files(folder: str) -> dict[str, str]:
    files: dict[str, str] = {}
    for path in sorted((_REPO / folder).rglob("*")):
        if not path.is_file() or _SKIPPED_PARTS & set(path.parts):
            continue
        try:
            files[str(path.relative_to(_REPO))] = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
    return files


def _lines_that_name_it(files: dict[str, str]) -> list[str]:
    return [
        f"{name}:{number}: {line.strip()[:120]}"
        for name, text in sorted(files.items())
        for number, line in enumerate(text.splitlines(), start=1)
        if _NAME.search(line)
    ]


@pytest.mark.parametrize("folder", _FOLDERS)
def test_no_file_names_the_setting(folder: str) -> None:
    files = {name: text for name, text in _files(folder).items() if name != _THE_LIST}
    found = _lines_that_name_it(files)
    assert not found, (
        "These lines name the removed setting. An agent with no grant is refused on "
        "every install, and nothing switches that off:\n" + "\n".join(found)
    )


def test_the_search_reads_the_files_of_each_folder() -> None:
    """The search is not empty by mistake."""
    assert "backend/src/meho_backplane/settings.py" in _files("backend/src")
    assert "backend/src/meho_backplane/auth/permissions.py" in _files("backend/src")
    assert "deploy/charts/meho/values.yaml" in _files("deploy")
    assert "deploy/charts/meho/values.schema.json" in _files("deploy")
    assert "cli/internal/startinggrants/startinggrants.go" in _files("cli")
    assert "cli/api/openapi.json" in _files("cli")


@pytest.mark.parametrize(
    "text",
    [
        'os.environ.get("AGENT_GRANT_REQUIRED")',
        "mode = get_settings().agent_grant_required",
        "  agentGrantRequired: on",
        "with agent-grant-required on",
    ],
)
def test_the_search_finds_every_spelling(text: str) -> None:
    assert _lines_that_name_it({"a.py": f"first line\n{text}\n"}) == [f"a.py:2: {text.strip()}"]


def test_the_search_leaves_other_names_alone() -> None:
    files = {"a.py": "starting_grants_required\nagent_grant_name\nAGENT_RUNS_DISABLED_GLOBAL\n"}
    assert _lines_that_name_it(files) == []


def test_the_list_of_removed_variables_names_it_once() -> None:
    assert _lines_that_name_it({_THE_LIST: _files("backend/src")[_THE_LIST]}) == [
        f'{_THE_LIST}:{_list_line()}: "AGENT_GRANT_REQUIRED": ('
    ]


def _list_line() -> int:
    text = (_REPO / _THE_LIST).read_text(encoding="utf-8")
    return text.splitlines().index('    "AGENT_GRANT_REQUIRED": (') + 1


def test_the_settings_have_no_such_field() -> None:
    assert not [name for name in Settings.model_fields if _NAME.search(name)]
