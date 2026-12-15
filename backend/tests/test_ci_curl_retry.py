# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every ``curl`` download in the CI workflows tries again after a network error.

A release site sometimes answers with an error for a moment. A job that
downloaded a tool once then failed, and had to be run again by hand. So
every ``curl`` call in ``.github/workflows/`` uses one form:
``--retry 3 --retry-all-errors --max-time 120``. That is three more tries,
also after a refused connection or an error answer, and at most two
minutes for each try.

One kind of call is left out: a call that writes to ``/dev/null``. It only
checks that an address answers, inside a loop that already tries again.

The guard finds ``curl`` as a command: at the start of a line, in a one-line
``run:`` step (also in quotes), after ``$(``, ``|``, ``;``, ``&``, ``!``, ``if``,
``then``, ``do``, ``else``, ``sudo`` or ``timeout N``. Each call ends at the next
``&&``, ``||``, ``;`` or ``|``, and only the words of that part count.

Two forms are not read correctly. No checked file uses them today:

- a ``curl`` call that ends with a single ``&`` (it runs in the background)
  and a second command after it on the same line: the words of the second
  command count for the ``curl`` call;
- a ``;`` inside a quoted argument of a ``curl`` call: the call ends there.

The build scripts of the appliance and of the Linux server download also
use ``curl``. They download large files (a base image, the RKE2 images), so
a limit of two minutes for each try is too short there. Their form is
``--retry 3 --retry-all-errors --speed-limit 1024 --speed-time 60``: a try
stops when it moves less than 1 KB per second for one minute. A workflow
may use this form too, for a large file (the appliance release test
downloads the previous release's OVA).
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_WORKFLOWS = _REPO / ".github" / "workflows"
_FORM = "--retry 3 --retry-all-errors --max-time 120"
_SCRIPTS = [
    _REPO / "deploy" / "appliance" / "build.sh",
    _REPO / "deploy" / "linux-server" / "packaging" / "parts.sh",
]
_SCRIPT_FORM = "--retry 3 --retry-all-errors --speed-limit 1024 --speed-time 60"

# "curl" as a command: at the start of the line, after "$(", "|", ";", "&" or "!",
# after "run:" of a one-line step (also with a quote), or after "if", "then", "do", "else", "sudo"
# or "timeout N". A "curl" inside a quoted text (for example in an echo) does
# not match.
_CURL_CALL = re.compile(
    r"(?:^|[(|;&!]\s*|\brun:\s+[\"']?|\b(?:if|then|do|else|sudo|timeout\s+\S+)\s+)curl\s"
)
# The -f option ("--fail", or "f" in a short group such as "-fsSL"). Without it,
# curl takes an HTTP error answer as a normal answer and does not try again.
_FAIL = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*f[a-zA-Z]*|--fail(?:-with-body)?)(?=\s|$)")


def _curl_calls(text: str) -> list[tuple[int, str]]:
    """Return (line number, command) for each curl call; joins lines that end in a backslash."""
    calls: list[tuple[int, str]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        command = lines[i].strip()
        while command.endswith("\\") and i + 1 < len(lines):
            i += 1
            command = command[:-1] + " " + lines[i].strip()
        i += 1
        command = " ".join(command.split())
        if command.startswith("#"):
            continue
        if _CURL_CALL.search(command):
            calls.append((start + 1, command))
    return calls


# The end of one command: the next "&&", "||", ";" or "|".
_COMMAND_END = re.compile(r"&&|\|\|?|;")


def _split_calls(command: str) -> list[str]:
    """Split one joined line into its curl calls, so each call is checked on its own.

    A call ends at the next "&&", "||", ";" or "|", so the words of the next
    command (for example "tar -xf") never count for the curl call.
    """
    # The pattern ends with "curl" and one space: each call starts at its "curl".
    starts = [match.end() - len("curl ") for match in _CURL_CALL.finditer(command)]
    calls = []
    for start in starts:
        end = _COMMAND_END.search(command, start)
        calls.append(command[start : end.start() if end else len(command)])
    return calls


def _calls_where(text: str, bad: Callable[[str], bool]) -> list[tuple[int, str]]:
    return [
        (line, call)
        for line, command in _curl_calls(text)
        for call in _split_calls(command)
        if "-o /dev/null" not in call and bad(call)
    ]


def _retries(call: str) -> bool:
    return _FORM in call or _SCRIPT_FORM in call


def _missing_retry(text: str) -> list[tuple[int, str]]:
    return _calls_where(text, lambda call: not _retries(call))


def _missing_fail(text: str) -> list[tuple[int, str]]:
    return _calls_where(text, lambda call: _retries(call) and not _FAIL.search(call))


def _workflow_texts() -> list[tuple[Path, str]]:
    files = sorted([*_WORKFLOWS.glob("*.yml"), *_WORKFLOWS.glob("*.yaml")])
    assert files, f"no workflow files found in {_WORKFLOWS}"
    return [(path, path.read_text(encoding="utf-8")) for path in files]


def test_every_workflow_curl_download_retries() -> None:
    problems = [
        f"{path.relative_to(_REPO)}:{line}: {call}"
        for path, text in _workflow_texts()
        for line, call in _missing_retry(text)
    ]
    assert not problems, (
        f"These curl downloads must use '{_FORM}' (or '{_SCRIPT_FORM}' for a large file):\n"
        + "\n".join(problems)
    )


def test_every_retrying_download_fails_on_an_http_error() -> None:
    problems = [
        f"{path.relative_to(_REPO)}:{line}: {call}"
        for path, text in _workflow_texts()
        for line, call in _missing_fail(text)
    ]
    assert not problems, "These curl downloads must also use -f:\n" + "\n".join(problems)


def _script_problems(text: str) -> list[tuple[int, str]]:
    return _calls_where(text, lambda call: _SCRIPT_FORM not in call or not _FAIL.search(call))


@pytest.mark.parametrize("path", _SCRIPTS, ids=lambda path: path.name)
def test_every_build_script_download_retries(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert _curl_calls(text), f"no curl call found in {path.relative_to(_REPO)}"
    problems = [
        f"{path.relative_to(_REPO)}:{line}: {call}" for line, call in _script_problems(text)
    ]
    assert not problems, f"These curl downloads must use -f and '{_SCRIPT_FORM}':\n" + "\n".join(
        problems
    )


def test_the_guard_finds_a_script_download_without_the_form() -> None:
    text = "\n".join(
        [
            '        curl -fsSL -o "$BASE_IMAGE.part" "$url"',
            '    curl -fsSL --retry 3 --retry-delay 5 -o "$2" "$1" ||',
            f'        curl -sSL {_SCRIPT_FORM} -o "$archive.part" "$URL"',
            f'        curl -fsSL {_SCRIPT_FORM} -o "$archive.part" "$URL"',
            "    need_tools govc ssh curl tar",
        ]
    )
    assert [line for line, _ in _script_problems(text)] == [1, 2, 3]


def test_the_guard_finds_a_retrying_download_without_fail() -> None:
    text = "\n".join(
        [
            f"          CODE=$(curl -sSL {_FORM} -o out -w '%{{http_code}}' \"$URL\") || true",
            f"          CODE=$(curl -fsSL {_FORM} -o out -w '%{{http_code}}' \"$URL\") || true",
            f'          curl --fail -sSL {_FORM} -o out "$URL"',
            f'          curl -sS {_FORM} -o /dev/null "$URL"',
            f'          curl -sSL {_FORM} --form-string a=b -o out "$URL"',
            f"          curl -sSL {_FORM} -o x https://example.invalid/x && tar -f x",
            f'          curl -sSL {_SCRIPT_FORM} -o big.ova "$URL"',
            f'          curl -fsSL {_SCRIPT_FORM} -o big.ova "$URL"',
        ]
    )
    assert [line for line, _ in _missing_fail(text)] == [1, 5, 6, 7]


def test_the_guard_finds_a_download_without_retry() -> None:
    text = "\n".join(
        [
            "      - run: |",
            '          curl -fsSL -o "/tmp/tool.tar.gz" \\',
            '            "https://example.invalid/tool.tar.gz"',
            "          COUNT=$(curl -fsS \"$URL\" | jq 'length')",
            "          ok=1 && curl -fsSL -o out.json https://example.invalid/a.json",
            "      - run: curl -fsSL -o x https://example.invalid/x",
            "          if curl -fsSL -o x https://example.invalid/x; then",
            f'          curl -fsSL {_FORM} -o a "$A" && curl -fsSL -o b "$B"',
            "          if ! timeout 30 curl -fsSL -o x https://example.invalid/x; then",
            "          sudo curl -fsSL -o /usr/local/bin/x https://example.invalid/x",
            "      - run: 'curl -fsSL -o x https://example.invalid/x'",
            '      - run: "curl -fsSL -o x https://example.invalid/x"',
            f'          curl -fsSL -o x https://example.invalid/x && echo "{_FORM}"',
        ]
    )
    found = _missing_retry(text)
    assert [line for line, _ in found] == [2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
    assert found[5][1] == 'curl -fsSL -o b "$B"'
    assert found[8][1] == "curl -fsSL -o x https://example.invalid/x'"


def test_the_guard_accepts_the_form_and_skips_text_and_probes() -> None:
    text = "\n".join(
        [
            "          # curl -fsSL -o x https://example.invalid/x",
            '          echo "curl -LO https://example.invalid/tool.tar.gz"',
            f'          curl -fsSL {_FORM} -o "/tmp/tool.tar.gz" \\',
            '            "https://example.invalid/tool.tar.gz"',
            "          code=$(curl -sSL --max-time 30 -o /dev/null -w '%{http_code}' \"$URL\")",
        ]
    )
    assert _missing_retry(text) == []
    assert [line for line, _ in _curl_calls(text)] == [3, 5]


def test_the_form_split_over_lines_counts() -> None:
    text = "\n".join(
        [
            "          curl -fsSL --retry 3 \\",
            "            --retry-all-errors --max-time 120 -o out https://example.invalid/a",
        ]
    )
    assert _missing_retry(text) == []


def _catalog_download_lines() -> str:
    """The lines of the catalog step from the catalog download up to the bundle download."""
    lines = (_WORKFLOWS / "operation-catalog.yml").read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if "CODE=$(curl" in line)
    end = next(i for i in range(start, len(lines)) if "cosign.bundle" in lines[i])
    return "\n".join(line.strip() for line in lines[start:end])


@pytest.mark.parametrize(
    ("curl_status", "http_code", "step_status", "message"),
    [
        # A 618 answer and then a 200 answer: curl ends with status 0 and code 200.
        (0, "200", 0, "catalog downloaded"),
        # The file is missing: curl -f ends with status 22 and code 404.
        (22, "404", 0, "has no operation catalog"),
        # A 200 answer cut off in the middle after the last try: curl ends with status 18.
        (18, "200", 1, "curl exit status 18"),
        # An error answer after the last try.
        (22, "618", 1, "HTTP 618"),
    ],
)
def test_the_catalog_download_stops_on_a_failed_transfer(
    tmp_path: Path, curl_status: int, http_code: str, step_status: int, message: str
) -> None:
    script = "\n".join(
        [
            "set -euo pipefail",
            f'curl() {{ printf %s "{http_code}"; return {curl_status}; }}',
            f'DIR="{tmp_path}"; BASE=https://example.invalid; PREV=v0.0.1',
            _catalog_download_lines(),
            'echo "catalog downloaded"',
        ]
    )
    result = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode == step_status, result.stdout + result.stderr
    assert message in result.stdout
