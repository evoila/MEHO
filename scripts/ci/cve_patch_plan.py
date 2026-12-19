#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Write the patch pull request for the findings of a trivy report (dry run).

Input: a trivy JSON report, usually the kept findings of ``vex_filter.py``.
Output on stdout: one planned pull request per lock file, with the branch,
the title, the commands that move each package to its fixed version, and the
``gh pr create`` call. Nothing is changed and nothing is pushed: a person (or
an agent) runs the commands and opens the pull request.

- Python (``uv``): ``uv lock --upgrade-package <name>==<version>``.
- Go (``gomod``): ``go get <module>@v<version>`` and ``go mod tidy``. The Go
  standard library (``stdlib``) needs a newer Go toolchain instead.
- Node (``npm``): ``npm install --package-lock-only <name>@<version>``.
- Base image packages (Debian, Ubuntu, Alpine, Wolfi, ...): rebuild on the
  newest base image digest. Dependabot's docker update moves the digest.

A finding without a fixed version is listed as "no fix yet". When the fixed
version cannot be read, the plan says "check by hand"; it never guesses a
version. When several findings need a newer version of one package, the plan
moves the package to the highest of them, so every finding is fixed. A report
that cannot be read, or a list field that holds something else, stops the
script with an error.

Usage: cve_patch_plan.py --report kept.json [--base backend]
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

OS_TYPES = frozenset(
    {"debian", "ubuntu", "alpine", "wolfi", "chainguard", "redhat", "rocky", "alma"}
)
_VERSION = re.compile(r"[0-9A-Za-z.+~_-]+")


def list_field(item: Any, field: str) -> list[Any]:
    """The list in ``item[field]``; a missing field or null is an empty list.

    Any other value (``{}``, ``false``, ``0``, ``""``) is an error, so a broken
    report never reads as "no findings". The same check as ``vex_filter.py``.
    """
    if not isinstance(item, dict):
        raise ValueError(f"expected an object with {field!r}, got {type(item).__name__}")
    value = item.get(field)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{field!r} is not a list")
    return value


def _numbers(version: str) -> tuple[int, ...] | None:
    parts = re.findall(r"\d+", version.split("+", 1)[0])
    return tuple(int(p) for p in parts) if parts else None


def target_version(installed: str, fixed: str) -> str | None:
    """The lowest fixed version above the installed one; None when unreadable.

    trivy lists one fixed version per release line, for example
    ``"2.4.1, 3.0.2"``.
    """
    have = _numbers(installed)
    options = [v.strip().lstrip("v") for v in fixed.split(",") if v.strip()]
    parsed = [(_numbers(v), v) for v in options]
    unreadable = any(n is None or not _VERSION.fullmatch(v) for n, v in parsed)
    if have is None or not parsed or unreadable:
        return None
    above = [(n, v) for n, v in parsed if n is not None and n > have]
    return min(above)[1] if above else None


def _commands(kind: str, folder: str, name: str, version: str) -> list[str]:
    cd = f"cd {shlex.quote(folder)}"
    if kind == "uv":
        return [f"({cd} && uv lock --upgrade-package {shlex.quote(f'{name}=={version}')})"]
    if kind == "gomod" and name == "stdlib":
        return [f"# raise the go line of {folder}/go.mod to {version} or newer"]
    if kind == "gomod":
        return [f"({cd} && go get {shlex.quote(f'{name}@v{version}')} && go mod tidy)"]
    if kind == "npm":
        return [f"({cd} && npm install --package-lock-only {shlex.quote(f'{name}@{version}')})"]
    return []


def plan(report: Any, base: str = ".") -> list[dict[str, Any]]:
    """One plan per lock file or image that has findings.

    ``base`` is the folder trivy scanned from, for a report of one lock file.
    """
    if not isinstance(report, dict) or "SchemaVersion" not in report:
        raise ValueError("the report is not a trivy JSON report")
    plans = []
    for result in list_field(report, "Results"):
        vulns = list_field(result, "Vulnerabilities")
        if not vulns:
            continue
        target, kind = str(result.get("Target", "")), str(result.get("Type", ""))
        folder = str(Path(base) / Path(target).parent)
        ids: set[str] = set()
        steps: dict[str, list[str]] = {}
        # The highest version that each package needs, over all its findings.
        wanted: dict[str, tuple[tuple[int, ...], str]] = {}
        notes: list[str] = []
        for vuln in vulns:
            vid, name = str(vuln["VulnerabilityID"]), str(vuln["PkgName"])
            fixed = str(vuln.get("FixedVersion") or "")
            if not fixed:
                notes.append(f"{vid} {name}: no fix yet")
                continue
            ids.add(vid)
            version = target_version(str(vuln.get("InstalledVersion", "")), fixed)
            if kind in OS_TYPES:
                steps["image"] = [
                    "# rebuild on the newest base image digest (Dependabot docker PR)"
                ]
            elif version is None or not _commands(kind, folder, name, version):
                notes.append(f"{vid} {name}: check by hand (fixed in {fixed})")
            else:
                need = (_numbers(version) or (), version)
                wanted[name] = max(wanted.get(name, need), need)
        for name, (_, version) in wanted.items():
            steps[name] = _commands(kind, folder, name, version)
        if not ids:
            plans.append({"target": target, "notes": notes})
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-") or "deps"
        named = sorted(ids)
        shown = ", ".join(named[:3]) + (f" and {len(named) - 3} more" if len(named) > 3 else "")
        plans.append(
            {
                "target": target,
                "branch": f"security/patch-{slug}",
                "title": f"fix(deps): patch {shown} in {target}",
                "commands": [c for name in sorted(steps) for c in steps[name]],
                "notes": notes,
            }
        )
    return plans


def render(plans: Sequence[dict[str, Any]]) -> str:
    if not plans:
        return "cve_patch_plan: no findings, no patch pull request needed.\n"
    out = []
    for p in plans:
        out.append(f"## {p['target']}")
        if "branch" in p:
            out.append(f"branch: {p['branch']}")
            out.append(f"title: {p['title']}")
            out.extend(f"run: {c}" for c in p["commands"])
            out.append(
                f"would run: gh pr create --draft --head {p['branch']} "
                f"--title {shlex.quote(p['title'])} --body-file <findings>"
            )
        out.extend(f"note: {n}" for n in p["notes"])
    out.append("cve_patch_plan: dry run, nothing was changed or pushed.")
    # A line break in a report field must not start a "run:" line of its own.
    return "\n".join(" ".join(line.split()) for line in out) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path, help="trivy JSON report")
    parser.add_argument("--base", default=".", help="folder the lock file paths start from")
    args = parser.parse_args(argv)
    try:
        plans = plan(json.loads(args.report.read_text()), args.base)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"cve_patch_plan: error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(render(plans))
    return 0


if __name__ == "__main__":
    sys.exit(main())
