#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Compare the known security advisories of base images, from trivy reports.

Input: one ``trivy image --list-all-pkgs --format json`` report per image,
given as ``--scan <image>=<report.json>``. Output on stdout: a Markdown table
with, per image, the operating system, the number of OS packages, and the
advisories by severity (each advisory and package pair once). "With a fix"
counts the advisories that have a fixed version.

A report that is missing or cannot be read stops the script with an error, so
an image that was not scanned never shows as "0 advisories".

Usage: base_image_compare.py --scan python:3.14-slim=slim.json --scan ...
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def summarize(report: Any) -> dict[str, Any]:
    """The counts of one image report. Only OS packages count."""
    if not isinstance(report, dict) or "SchemaVersion" not in report:
        raise ValueError("the report is not a trivy JSON report")
    os_info = (report.get("Metadata") or {}).get("OS")
    if not isinstance(os_info, dict) or not os_info.get("Family"):
        raise ValueError("trivy did not detect the operating system of the image")
    if not isinstance(report.get("Results", []), list):
        raise ValueError("the trivy report has a Results field that is not a list")
    packages: set[str] = set()
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for result in report.get("Results") or []:
        if result.get("Class") != "os-pkgs":
            continue
        packages.update(f"{p['Name']}@{p.get('Version', '')}" for p in result.get("Packages") or [])
        for vuln in result.get("Vulnerabilities") or []:
            found[(vuln["VulnerabilityID"], vuln["PkgName"])] = vuln
    counts = dict.fromkeys(SEVERITIES, 0)
    for vuln in found.values():
        sev = str(vuln.get("Severity", "UNKNOWN")).upper()
        counts[sev if sev in counts else "UNKNOWN"] += 1
    return {
        "os": f"{os_info['Family']} {os_info.get('Name', '')}".strip(),
        "packages": len(packages),
        "counts": counts,
        "total": len(found),
        "fixable": sum(1 for v in found.values() if v.get("FixedVersion")),
    }


def render(rows: Sequence[tuple[str, dict[str, Any]]]) -> str:
    head = "| Image | OS | OS packages | " + " | ".join(s.title() for s in SEVERITIES)
    lines = [head + " | Total | With a fix |", "|" + "---|" * (len(SEVERITIES) + 5)]
    for image, s in rows:
        cells = [f"`{image}`", s["os"], str(s["packages"])]
        cells += [str(s["counts"][sev]) for sev in SEVERITIES]
        cells += [str(s["total"]), str(s["fixable"])]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan", action="append", required=True, help="<image>=<report.json>")
    args = parser.parse_args(argv)
    rows = []
    try:
        for item in args.scan:
            image, sep, path = item.rpartition("=")
            if not sep or not image:
                raise ValueError(f"--scan {item!r} is not <image>=<report.json>")
            rows.append((image, summarize(json.loads(Path(path).read_text()))))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"base_image_compare: error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(render(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
