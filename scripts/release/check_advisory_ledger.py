#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Check the security advisory ledger before a release tag.

``SECURITY.md`` says every ``### Security`` entry in ``CHANGELOG.md`` has a
row in ``docs/security/advisory-ledger.md``, and that a GA release ships no
MEHO-code vulnerability whose disclosure decision is still pending (v1.0
gate 2). Until now a person ran three ``grep`` lines from
``docs/RELEASING.md`` by hand. This script runs the same checks so CI can
fail instead.

It fails when:

* the number of ``### Security`` headings is not the number of ledger rows;
* a ledger row has the wrong number of columns, a repeated row number, or a
  disposition that is not one of the admitted forms;
* a disposition says "owed" in any other spelling (for example with an ASCII
  hyphen), so a typo cannot hide an Owed row from the GA rule;
* a row whose class names *vuln* (also in a mixed class like
  ``hardening (+ vuln)``) names none of the three vuln outcomes (Owed, Published,
  Exempt), so relabelling a vuln row as "N/A" cannot hide it;
* ``--tag`` names a GA tag and a row still reads "Owed — decision pending".

A GA tag is a final ``vX.Y.Z`` with ``X >= 1``. A ``0.x`` tag and a release
candidate (``vX.Y.Z-rc.N``) may still carry Owed rows: the rc is how testers
get a fix whose advisory is still a private draft. Any other tag shape fails,
because the script cannot tell whether the gate applies.

Usage::

    python3 scripts/release/check_advisory_ledger.py                # counts and row shape
    python3 scripts/release/check_advisory_ledger.py --tag v1.0.0   # also zero Owed rows
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

CHANGELOG = "CHANGELOG.md"
LEDGER = "docs/security/advisory-ledger.md"

OWED = "Owed — decision pending"
PUBLISHED = re.compile(r"Published — GHSA(-[23456789cfghjmpqrvwx]{4}){3}\b")
EXEMPT = "Exempt — predates the policy"
NOT_APPLICABLE = "N/A — "

_OWED_WORD = re.compile(r"\bowed\b", re.IGNORECASE)
_VULN_WORD = re.compile(r"\bvuln\b")
_HEADING = re.compile(r"^### Security(\s|$)")
_ROW = re.compile(r"^\| [0-9]+ \|")
_CLASSES = ("vuln", "dep", "hardening", "docs")
_TAG = re.compile(
    r"^v(?P<major>0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?P<rc>-rc\.[1-9][0-9]*)?$"
)


class LedgerError(Exception):
    """The ledger or the CHANGELOG cannot be read as expected."""


def _read(path: pathlib.Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) else "not UTF-8 text"
        raise LedgerError(f"cannot read {path}: {reason}") from exc


def is_owed(disposition: str) -> bool:
    """True when the disposition says "owed" in any spelling."""
    return _OWED_WORD.search(disposition) is not None


def count_headings(changelog_text: str) -> int:
    return sum(1 for line in changelog_text.splitlines() if _HEADING.match(line))


def parse_rows(ledger_text: str) -> list[tuple[int, str, str]]:
    """Return ``(number, class, disposition)`` for every ledger row.

    Raises :class:`LedgerError` on a row that is not six columns wide or on a
    repeated row number, so a broken table never reads as a clean one.
    """
    rows: list[tuple[int, str, str]] = []
    seen: set[int] = set()
    for lineno, line in enumerate(ledger_text.splitlines(), start=1):
        if not _ROW.match(line):
            continue
        if not line.rstrip().endswith("|"):
            raise LedgerError(f"{LEDGER}:{lineno}: the row does not end with '|'")
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 6:
            raise LedgerError(
                f"{LEDGER}:{lineno}: the row has {len(cells)} columns, expected 6 "
                "(#, Version, Line, Summary, Class, Disposition)"
            )
        number = int(cells[0])
        if number in seen:
            raise LedgerError(f"{LEDGER}:{lineno}: row {number} appears more than once")
        seen.add(number)
        rows.append((number, cells[4], cells[5]))
    return rows


def check_row(number: int, row_class: str, disposition: str) -> list[str]:
    """Problems with one row's class and disposition."""
    if not row_class.startswith(_CLASSES):
        return [
            f"row {number}: unknown class {row_class!r} (expected one of {', '.join(_CLASSES)})"
        ]
    known = (
        disposition.startswith((OWED, EXEMPT, NOT_APPLICABLE))
        or PUBLISHED.match(disposition) is not None
    )
    if not known:
        return [
            (
                f"row {number}: the disposition {disposition[:60]!r} is not an admitted form "
                f"({OWED!r}, 'Published — GHSA-xxxx-xxxx-xxxx', {EXEMPT!r}, or 'N/A — ...')"
            )
        ]
    if is_owed(disposition) and OWED not in disposition:
        return [
            (
                f"row {number}: the disposition {disposition[:60]!r} says owed but not "
                f"in the exact form {OWED!r}"
            )
        ]
    if _VULN_WORD.search(row_class) and not (
        OWED in disposition or EXEMPT in disposition or PUBLISHED.search(disposition)
    ):
        return [
            (
                f"row {number}: a vuln row must read {OWED!r}, 'Published — GHSA-...', "
                f"or {EXEMPT!r}; 'N/A' does not close a MEHO-code vulnerability"
            )
        ]
    return []


def is_ga_tag(tag: str) -> bool:
    """True for a final tag from v1.0.0 on. Raises on a tag of unknown shape."""
    match = _TAG.match(tag)
    if match is None:
        raise LedgerError(
            f"the tag {tag!r} is not vX.Y.Z or vX.Y.Z-rc.N, so the check cannot "
            "tell whether the GA rule applies"
        )
    return match.group("rc") is None and int(match.group("major")) >= 1


def check(root: pathlib.Path, tag: str | None) -> list[str]:
    """Every problem found; an empty list means the ledger passes."""
    changelog_text = _read(root / CHANGELOG)
    ledger_text = _read(root / LEDGER)
    ga = is_ga_tag(tag) if tag is not None else False
    rows = parse_rows(ledger_text)
    headings = count_headings(changelog_text)

    problems: list[str] = []
    if not rows:
        problems.append(f"{LEDGER} has no ledger rows")
    if headings != len(rows):
        problems.append(
            f"{CHANGELOG} has {headings} '### Security' headings but {LEDGER} has "
            f"{len(rows)} rows. Add a row (class and disposition) for every new "
            "'### Security' heading in the release-cutting pull request."
        )
    for number, row_class, disposition in rows:
        problems.extend(check_row(number, row_class, disposition))

    owed = sorted(number for number, _, disposition in rows if is_owed(disposition))
    if ga and owed:
        problems.append(
            f"{tag} is a GA tag, and {len(owed)} ledger rows still read {OWED!r}: "
            f"rows {', '.join(map(str, owed))}. Each needs a published advisory "
            "(GHSA) or a recorded exemption before a GA release (SECURITY.md)."
        )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root", type=pathlib.Path, default=pathlib.Path("."), help="repository root"
    )
    parser.add_argument(
        "--tag", help="release tag being cut, for example v1.0.0 or v1.0.0-rc.1"
    )
    args = parser.parse_args(argv)

    try:
        problems = check(args.root, args.tag)
        rows = parse_rows(_read(args.root / LEDGER))
    except LedgerError as exc:
        print(f"advisory ledger check failed: {exc}", file=sys.stderr)
        return 1
    if problems:
        print("advisory ledger check failed:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    owed = sum(1 for _, _, disposition in rows if is_owed(disposition))
    print(f"advisory ledger OK: {len(rows)} rows match the '### Security' headings.")
    if owed:
        print(
            f"{owed} rows still read {OWED!r}; a GA tag (v1.0.0 and later) will fail until they are decided."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
