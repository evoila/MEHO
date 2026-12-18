# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for ``scripts/release/check_advisory_ledger.py``.

A GA release must not ship while a MEHO-code vulnerability in the advisory
ledger still waits for its disclosure decision (``SECURITY.md``, v1.0 gate 2).
The tests run the script as a subprocess against small made-up ledgers in a
temp folder, plus once against this checkout, so a ``### Security`` heading
without a ledger row on ``main`` also fails the unit lane.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _REPO_ROOT / "scripts" / "release" / "check_advisory_ledger.py"

_HEAD = "| # | Version | Line | Summary | Class | Disposition |\n|---|---|---|---|---|---|\n"
_DEP = "| 1 | 0.1.0 | 9 | Image package bump (#1). | dep | N/A — upstream advisory |\n"
_PUBLISHED = (
    "| 2 | 0.2.0 | 5 | Fixed a cross-tenant read (#2). | vuln | Published — GHSA-v2v2-4gh2-m4q8 |\n"
)
_OWED = "| 3 | 0.3.0 | 1 | Fixed a token check (#3). | vuln | Owed — decision pending |\n"


def _write(root: Path, rows: str, headings: int) -> None:
    sections = "".join(
        f"## [0.{n}.0]\n\n### Security — fix {n}\n- a fix\n\n" for n in range(headings)
    )
    (root / "CHANGELOG.md").write_text(f"# Changelog\n\n{sections}", encoding="utf-8")
    ledger = root / "docs" / "security" / "advisory-ledger.md"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text(f"# Ledger\n\n{_HEAD}{rows}\n## Totals\n", encoding="utf-8")


def _run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(_SCRIPT), "--root", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_this_checkout_has_a_row_for_every_security_heading() -> None:
    result = _run(_REPO_ROOT)
    assert result.returncode == 0, result.stderr


def test_decided_ledger_passes_a_ga_tag(tmp_path: Path) -> None:
    _write(tmp_path, _DEP + _PUBLISHED, headings=2)
    result = _run(tmp_path, "--tag", "v1.0.0")
    assert result.returncode == 0, result.stderr
    assert "2 rows match" in result.stdout


def test_owed_row_fails_a_ga_tag_and_names_the_row(tmp_path: Path) -> None:
    _write(tmp_path, _DEP + _PUBLISHED + _OWED, headings=3)
    result = _run(tmp_path, "--tag", "v1.0.0")
    assert result.returncode == 1
    assert "v1.0.0 is a GA tag" in result.stderr
    assert "rows 3." in result.stderr


@pytest.mark.parametrize("tag", ["v1.2.3", "v2.0.0", "v10.0.1"])
def test_owed_row_fails_every_later_ga_tag(tmp_path: Path, tag: str) -> None:
    _write(tmp_path, _OWED, headings=1)
    assert _run(tmp_path, "--tag", tag).returncode == 1


def test_owed_inside_a_mixed_disposition_still_fails_a_ga_tag(tmp_path: Path) -> None:
    mixed = (
        "| 4 | 0.4.0 | 1 | Two bullets (#4, #5). | vuln (+ hardening) "
        "| N/A — hardening (bullet 2); Owed — decision pending (bullet 1) |\n"
    )
    _write(tmp_path, mixed, headings=1)
    result = _run(tmp_path, "--tag", "v1.0.0")
    assert result.returncode == 1
    assert "rows 4." in result.stderr


@pytest.mark.parametrize("tag", [None, "v0.51.2", "v1.0.0-rc.1", "v0.9.0-rc.12"])
def test_owed_row_is_allowed_before_ga_and_on_an_rc(tmp_path: Path, tag: str | None) -> None:
    _write(tmp_path, _OWED, headings=1)
    result = _run(tmp_path, *(["--tag", tag] if tag else []))
    assert result.returncode == 0, result.stderr
    assert "1 rows still read" in result.stdout


@pytest.mark.parametrize(
    "tag", ["1.0.0", "v1.0", "v1.0.0-beta.1", "v01.0.0", "", "main", "v1.0.0-rc.0"]
)
def test_tag_of_unknown_shape_fails_closed(tmp_path: Path, tag: str) -> None:
    _write(tmp_path, _DEP, headings=1)
    result = _run(tmp_path, "--tag", tag)
    assert result.returncode == 1
    assert "cannot tell whether the GA rule applies" in result.stderr


@pytest.mark.parametrize(("rows", "headings"), [(_DEP, 2), (_DEP + _PUBLISHED, 1)])
def test_heading_and_row_counts_must_match(tmp_path: Path, rows: str, headings: int) -> None:
    _write(tmp_path, rows, headings=headings)
    result = _run(tmp_path)
    assert result.returncode == 1
    assert f"has {headings} '### Security' headings" in result.stderr


def test_heading_count_matches_the_runbook_prefix_rule(tmp_path: Path) -> None:
    # A bare heading and a titled one both count; a longer word does not.
    _write(tmp_path, _DEP + _PUBLISHED, headings=0)
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text(
        "### Security\n- a\n### Security — titled\n- b\n### Securityish\n", encoding="utf-8"
    )
    assert _run(tmp_path).returncode == 0


def test_empty_ledger_fails(tmp_path: Path) -> None:
    _write(tmp_path, "", headings=0)
    result = _run(tmp_path)
    assert result.returncode == 1
    assert "has no ledger rows" in result.stderr


@pytest.mark.parametrize("missing", ["CHANGELOG.md", "docs/security/advisory-ledger.md"])
def test_missing_file_fails(tmp_path: Path, missing: str) -> None:
    _write(tmp_path, _DEP, headings=1)
    (tmp_path / missing).unlink()
    result = _run(tmp_path, "--tag", "v1.0.0")
    assert result.returncode == 1
    assert "cannot read" in result.stderr


def test_ledger_that_is_not_utf8_fails(tmp_path: Path) -> None:
    _write(tmp_path, _DEP, headings=1)
    (tmp_path / "docs/security/advisory-ledger.md").write_bytes(b"| 1 | \xff\xfe |\n")
    result = _run(tmp_path, "--tag", "v1.0.0")
    assert result.returncode == 1
    assert "not UTF-8 text" in result.stderr


@pytest.mark.parametrize(
    ("row", "message"),
    [
        ("| 1 | 0.1.0 | 9 | Bump. | dep |\n", "has 5 columns"),
        ("| 1 | 0.1.0 | 9 | A | B. | dep | N/A — upstream advisory |\n", "has 7 columns"),
        ("| 1 | 0.1.0 | 9 | Bump. | dep | N/A — upstream advisory\n", "does not end with '|'"),
        (_DEP + _DEP, "appears more than once"),
        ("| 1 | 0.1.0 | 9 | Bump. | feature | N/A — upstream advisory |\n", "unknown class"),
        ("| 1 | 0.1.0 | 9 | Fix. | vuln | Decided |\n", "not an admitted form"),
        ("| 1 | 0.1.0 | 9 | Fix. | vuln | |\n", "not an admitted form"),
        ("| 1 | 0.1.0 | 9 | Fix. | vuln | Published — GHSA-TODO |\n", "not an admitted form"),
        (
            "| 1 | 0.1.0 | 9 | Fix. | vuln | N/A — hardening |\n",
            "does not close a MEHO-code vulnerability",
        ),
        (
            "| 1 | 0.1.0 | 9 | Fix. | hardening (+ vuln) | N/A — hardening |\n",
            "does not close a MEHO-code vulnerability",
        ),
        (
            "| 1 | 0.1.0 | 9 | Fix. | vuln | N/A — upstream; Owed - decision pending |\n",
            "says owed but not in the exact form",
        ),
        (
            "| 1 | 0.1.0 | 9 | Fix. | dep | N/A — upstream; OWED, see later |\n",
            "says owed but not in the exact form",
        ),
    ],
)
def test_malformed_row_fails_even_without_a_tag(tmp_path: Path, row: str, message: str) -> None:
    _write(tmp_path, row, headings=row.count("\n"))
    result = _run(tmp_path)
    assert result.returncode == 1
    assert message in result.stderr


def test_exempt_row_closes_a_vuln(tmp_path: Path) -> None:
    exempt = (
        "| 1 | 0.1.0 | 9 | Fix. | vuln "
        "| Exempt — predates the policy (2026-05-01, recorded 2026-12-17) |\n"
    )
    _write(tmp_path, exempt, headings=1)
    assert _run(tmp_path, "--tag", "v1.0.0").returncode == 0
