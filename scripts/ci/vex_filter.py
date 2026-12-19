#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Drop the trivy findings that a VEX statement says do not affect MEHO.

Input: a trivy JSON report and an OpenVEX file (``.vex.json`` at the repo
root). Output: the report without the dropped findings (``--out``) and a
short summary on stdout.

A statement drops a finding only when all of these hold:

- its status is ``not_affected``;
- it names a ``justification`` from the OpenVEX list, for example
  ``vulnerable_code_not_in_execute_path`` (MEHO never runs the code that has
  the bug), and an ``impact_statement`` that says why in plain words;
- its vulnerability name, or one of its aliases, is the finding's id;
- one of its products is the finding's package URL *with the version*.
  When the package moves to a new version, the statement stops matching and
  the finding comes back until a person checks it again.

Any other statement keeps the finding. A file that cannot be read, a
statement with an unknown status, or a ``not_affected`` statement without a
reason or without a version, stops the script with an error. A report field
that should be a list but is something else (``{}``, ``false``, ``""``) is an
error too. An error never counts as "no findings".

``--fail-on CRITICAL,HIGH`` exits 1 when a kept finding has one of these
severities and a fixed version.

Usage: vex_filter.py --report trivy.json --vex .vex.json [--out kept.json]
       [--fail-on CRITICAL,HIGH]
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

# The justifications of the OpenVEX specification (v0.2.0).
JUSTIFICATIONS = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)
# The statuses of the OpenVEX specification (v0.2.0).
STATUSES = frozenset({"not_affected", "affected", "fixed", "under_investigation"})


def list_field(item: Any, field: str) -> list[Any]:
    """The list in ``item[field]``; a missing field or null is an empty list.

    Any other value (``{}``, ``false``, ``0``, ``""``) is an error, so a broken
    report never reads as "no findings".
    """
    if not isinstance(item, dict):
        raise ValueError(f"expected an object with {field!r}, got {type(item).__name__}")
    value = item.get(field)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{field!r} is not a list")
    return value


def purl_key(purl: str) -> str:
    """The package URL without qualifiers and subpath, in lower case."""
    return purl.split("#", 1)[0].split("?", 1)[0].strip().lower()


def load_statements(vex: Any) -> dict[tuple[str, str], str]:
    """Map (finding id, package URL key) to the reason of a not_affected statement."""
    if not isinstance(vex, dict) or not isinstance(vex.get("statements"), list):
        raise ValueError("the VEX file is not an OpenVEX document with a statements list")
    drops: dict[tuple[str, str], str] = {}
    for number, st in enumerate(vex["statements"], start=1):
        if not isinstance(st, dict) or st.get("status") not in STATUSES:
            raise ValueError(f"statement {number}: not an object with a known OpenVEX status")
        if st["status"] != "not_affected":
            continue
        reason = st.get("justification")
        impact = st.get("impact_statement")
        if reason not in JUSTIFICATIONS or not isinstance(impact, str) or not impact.strip():
            raise ValueError(
                f"statement {number}: not_affected needs a known justification "
                "and an impact_statement"
            )
        vuln = st.get("vulnerability")
        if not isinstance(vuln, dict):
            raise ValueError(f"statement {number}: the vulnerability is not an object")
        ids = [vuln.get("name"), *list_field(vuln, "aliases")]
        if not all(isinstance(i, str) for i in ids if i is not None):
            raise ValueError(f"statement {number}: a vulnerability name is not text")
        ids = [i.strip().upper() for i in ids if i and i.strip()]
        products = list_field(st, "products")
        if not ids or not products:
            raise ValueError(f"statement {number}: names no vulnerability or no product")
        for product in products:
            purl = product.get("@id") if isinstance(product, dict) else None
            key = purl_key(purl) if isinstance(purl, str) else ""
            _, at, version = key.rpartition("@")
            if not key.startswith("pkg:") or not at or not version:
                raise ValueError(
                    f"statement {number}: product {product!r} is not a package URL with a version"
                )
            for vid in ids:
                drops[(vid, key)] = f"{reason}: {impact.strip()}"
    return drops


def filter_report(report: Any, drops: dict[tuple[str, str], str]) -> tuple[Any, list[str]]:
    """Return the report without the dropped findings, and one line per drop."""
    if not isinstance(report, dict) or "SchemaVersion" not in report:
        raise ValueError("the report is not a trivy JSON report")
    results = report.get("Results")
    if results is not None and not isinstance(results, list):
        raise ValueError("the trivy report has a Results field that is not a list")
    kept_report = copy.deepcopy(report)
    dropped: list[str] = []
    for result in kept_report.get("Results") or []:
        kept = []
        for vuln in list_field(result, "Vulnerabilities"):
            purl = str((vuln.get("PkgIdentifier") or {}).get("PURL") or "")
            reason = drops.get((str(vuln["VulnerabilityID"]).upper(), purl_key(purl)))
            if purl and reason:
                dropped.append(f"{vuln['VulnerabilityID']} {purl_key(purl)} ({reason})")
            else:
                kept.append(vuln)
        if "Vulnerabilities" in result:
            result["Vulnerabilities"] = kept
    return kept_report, dropped


def blocking(report: Any, severities: set[str]) -> list[str]:
    """The kept findings with one of the severities and a fixed version."""
    lines = []
    for result in report.get("Results") or []:
        for vuln in list_field(result, "Vulnerabilities"):
            if vuln.get("Severity") in severities and vuln.get("FixedVersion"):
                lines.append(
                    f"{vuln['Severity']} {vuln['VulnerabilityID']} {vuln['PkgName']} "
                    f"{vuln.get('InstalledVersion', '')}: fixed in {vuln['FixedVersion']} "
                    f"({result.get('Target', '')})"
                )
    return sorted(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path, help="trivy JSON report")
    parser.add_argument("--vex", required=True, type=Path, help="OpenVEX file")
    parser.add_argument("--out", type=Path, help="where to write the kept findings")
    parser.add_argument("--fail-on", default="", help="severities that fail, e.g. CRITICAL,HIGH")
    args = parser.parse_args(argv)
    severities = {s.strip().upper() for s in args.fail_on.split(",") if s.strip()}
    try:
        drops = load_statements(json.loads(args.vex.read_text()))
        kept, dropped = filter_report(json.loads(args.report.read_text()), drops)
        # Before --out: a report the gate cannot read writes no kept file.
        failing = blocking(kept, severities)
        if args.out:
            args.out.write_text(json.dumps(kept, indent=2) + "\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"vex_filter: error: {exc}", file=sys.stderr)
        return 2
    for line in dropped:
        print(f"vex_filter: dropped {line}")
    for line in failing:
        print(f"vex_filter: kept {line}")
    print(f"vex_filter: {len(dropped)} dropped by VEX, {len(failing)} kept that fail the scan")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
