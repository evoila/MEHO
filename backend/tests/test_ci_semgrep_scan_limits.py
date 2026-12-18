# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Both Semgrep scans in ``security-scan.yml`` run with a bounded worker
count and memory limit, and keep every rule pack.

Without ``-j`` Semgrep starts one worker per CPU, and without
``--max-memory`` it has no memory limit. On the shared CI runner pods that
made semgrep-core crash (exit -11) and failed green pull requests in the
merge queue. The limits must never come at the cost of a rule pack or of
the ``--error`` gate.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, cast

import pytest
import yaml

# backend/tests/<this> → parents[2] == repo root
_WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "security-scan.yml"

_SCAN_STEPS = ("Report all findings", "Fail on error-level findings")
_PACKS = ("p/python", "p/typescript", "p/security-audit", "p/owasp-top-ten", ".semgrep/rules")
_MAX_JOBS = 4
_MAX_MEMORY_MIB = 4000


def _scan_args(step_name: str) -> list[str]:
    workflow = cast("dict[str, Any]", yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8")))
    steps = [s for s in workflow["jobs"]["semgrep"]["steps"] if s.get("name") == step_name]
    assert len(steps) == 1, f"expected one step named {step_name!r}"
    words = str(steps[0]["run"]).split()
    assert "semgrep" in words, f"{step_name!r} does not run semgrep"
    start = words.index("semgrep")
    assert words[start + 1] == "scan", f"{step_name!r} does not run 'semgrep scan'"
    return words[start + 2 :]


def _flag_value(args: list[str], *names: str) -> str | None:
    """The value after the first of ``names`` in ``args``, or None."""
    for i, word in enumerate(args):
        if word in names:
            return args[i + 1] if i + 1 < len(args) else None
        for name in names:
            if name.startswith("--") and word.startswith(name + "="):
                return word.split("=", 1)[1]
    return None


def _bounded_int(value: str | None, upper: int) -> bool:
    if value is None or not value.isdigit():
        return False
    # 0 means "no limit" for --max-memory, so it is not bounded.
    return 0 < int(value) <= upper


@pytest.mark.parametrize("step_name", _SCAN_STEPS)
def test_scan_has_a_bounded_worker_count(step_name: str) -> None:
    value = _flag_value(_scan_args(step_name), "-j", "--jobs")
    assert _bounded_int(value, _MAX_JOBS), f"{step_name!r}: -j is {value!r}"


@pytest.mark.parametrize("step_name", _SCAN_STEPS)
def test_scan_has_a_bounded_memory_limit(step_name: str) -> None:
    value = _flag_value(_scan_args(step_name), "--max-memory")
    assert _bounded_int(value, _MAX_MEMORY_MIB), f"{step_name!r}: --max-memory is {value!r}"


@pytest.mark.parametrize("step_name", _SCAN_STEPS)
def test_scan_keeps_every_rule_pack(step_name: str) -> None:
    args = _scan_args(step_name)
    configs = [args[i + 1] for i, word in enumerate(args[:-1]) if word == "--config"]
    assert sorted(configs) == sorted(_PACKS)


def test_gate_still_fails_on_error_findings() -> None:
    args = _scan_args("Fail on error-level findings")
    assert "--error" in args
    assert _flag_value(args, "--severity") == "ERROR"


# --- The flag reader itself ---------------------------------------------------


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["-j", "2"], "2"),
        (["--jobs=3"], "3"),
        (["--jobs", "1"], "1"),
        (["--sarif"], None),
        ([], None),
        (["-j"], None),  # flag at the end with no value
    ],
)
def test_flag_value_reads_both_forms(args: list[str], expected: str | None) -> None:
    assert _flag_value(args, "-j", "--jobs") == expected


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("2", True),
        ("4", True),
        ("5", False),  # above the cap
        ("0", False),  # 0 means no limit
        ("-1", False),
        ("two", False),
        ("", False),
        (None, False),
    ],
)
def test_bounded_int_rejects_unbounded_and_bad_values(value: str | None, ok: bool) -> None:
    assert _bounded_int(value, 4) is ok
