# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the CVE triage scripts in ``scripts/ci/``.

- ``vex_filter.py`` drops trivy findings that ``.vex.json`` marks as not
  affecting MEHO;
- ``cve_patch_plan.py`` prints the patch pull request (dry run);
- ``base_image_compare.py`` writes the base image comparison table.

No network and no trivy: the reports are small hand-made trivy JSON files.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CI = _REPO_ROOT / "scripts" / "ci"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, _CI / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


vex = _load("vex_filter")
patch = _load("cve_patch_plan")
compare = _load("base_image_compare")


def _vuln(
    vid: str = "CVE-2026-0001",
    pkg: str = "requests",
    installed: str = "2.31.0",
    fixed: str | None = "2.32.0",
    severity: str = "HIGH",
    purl: str | None = "pkg:pypi/requests@2.31.0",
) -> dict[str, Any]:
    v: dict[str, Any] = {
        "VulnerabilityID": vid,
        "PkgName": pkg,
        "InstalledVersion": installed,
        "Severity": severity,
    }
    if fixed is not None:
        v["FixedVersion"] = fixed
    if purl is not None:
        v["PkgIdentifier"] = {"PURL": purl}
    return v


def _report(*vulns: dict[str, Any], target: str = "uv.lock", kind: str = "uv") -> dict[str, Any]:
    return {
        "SchemaVersion": 2,
        "Results": [{"Target": target, "Type": kind, "Vulnerabilities": list(vulns)}],
    }


def _statement(**over: Any) -> dict[str, Any]:
    st: dict[str, Any] = {
        "vulnerability": {"name": "CVE-2026-0001"},
        "products": [{"@id": "pkg:pypi/requests@2.31.0"}],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
        "impact_statement": "MEHO never calls the proxy code that has the bug.",
    }
    st.update(over)
    return st


def _vex(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"@context": "https://openvex.dev/ns/v0.2.0", "statements": list(statements)}


def _kept_ids(report: dict[str, Any]) -> list[str]:
    return [v["VulnerabilityID"] for r in report["Results"] for v in r["Vulnerabilities"]]


# --- vex_filter ------------------------------------------------------------


def test_not_affected_statement_drops_the_matching_finding() -> None:
    report = _report(_vuln(), _vuln(vid="CVE-2026-0002"))
    kept, dropped = vex.filter_report(report, vex.load_statements(_vex(_statement())))
    assert _kept_ids(kept) == ["CVE-2026-0002"]
    assert len(dropped) == 1
    assert "vulnerable_code_not_in_execute_path" in dropped[0]
    # The input report is not changed.
    assert _kept_ids(report) == ["CVE-2026-0001", "CVE-2026-0002"]


def test_alias_lower_case_id_and_purl_qualifiers_still_match() -> None:
    st = _statement(vulnerability={"name": "GHSA-aaaa-bbbb-cccc", "aliases": ["cve-2026-0001"]})
    report = _report(_vuln(purl="pkg:pypi/requests@2.31.0?arch=amd64"))
    kept, _ = vex.filter_report(report, vex.load_statements(_vex(st)))
    assert _kept_ids(kept) == []


def test_new_package_version_brings_the_finding_back() -> None:
    report = _report(_vuln(installed="2.31.1", purl="pkg:pypi/requests@2.31.1"))
    kept, dropped = vex.filter_report(report, vex.load_statements(_vex(_statement())))
    assert _kept_ids(kept) == ["CVE-2026-0001"]
    assert dropped == []


def test_statement_for_one_package_keeps_the_same_cve_in_another() -> None:
    report = _report(_vuln(), _vuln(pkg="urllib3", purl="pkg:pypi/urllib3@2.0.0"))
    kept, _ = vex.filter_report(report, vex.load_statements(_vex(_statement())))
    assert [v["PkgName"] for v in kept["Results"][0]["Vulnerabilities"]] == ["urllib3"]


@pytest.mark.parametrize("status", ["affected", "under_investigation", "fixed"])
def test_other_statuses_keep_the_finding(status: str) -> None:
    kept, _ = vex.filter_report(
        _report(_vuln()), vex.load_statements(_vex(_statement(status=status)))
    )
    assert _kept_ids(kept) == ["CVE-2026-0001"]


def test_finding_without_package_url_is_kept() -> None:
    kept, _ = vex.filter_report(_report(_vuln(purl=None)), vex.load_statements(_vex(_statement())))
    assert _kept_ids(kept) == ["CVE-2026-0001"]


@pytest.mark.parametrize(
    "over",
    [
        {"justification": None},
        {"justification": "we think it is fine"},
        {"impact_statement": "   "},
        {"products": [{"@id": "pkg:pypi/requests"}]},
        {"products": [{"@id": "requests@2.31.0"}]},
        {"products": []},
        {"vulnerability": {}},
        {"products": [{"@id": "pkg:pypi/requests@"}]},
        {"products": ["pkg:pypi/requests@2.31.0"]},
        {"products": {"@id": "pkg:pypi/requests@2.31.0"}},
        {"products": [{"@id": 7}]},
        {"vulnerability": "CVE-2026-0001"},
        {"vulnerability": {"name": "CVE-2026-0001", "aliases": "CVE-2026-0002"}},
        {"vulnerability": {"name": 2026}},
        {"impact_statement": 7},
    ],
)
def test_weak_not_affected_statement_is_an_error(over: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        vex.load_statements(_vex(_statement(**over)))


@pytest.mark.parametrize(
    "statement",
    ["not an object", None, _statement(status="not-affected"), _statement(status=None)],
)
def test_statement_that_is_not_an_object_or_has_an_unknown_status_is_an_error(
    statement: Any,
) -> None:
    # A typo in the status must not quietly keep or drop findings.
    with pytest.raises(ValueError):
        vex.load_statements(_vex(statement))


@pytest.mark.parametrize("doc", [None, [], {}, {"statements": "none"}])
def test_vex_file_that_is_not_openvex_is_an_error(doc: Any) -> None:
    with pytest.raises(ValueError):
        vex.load_statements(doc)


@pytest.mark.parametrize(
    "report", [None, [], {}, {"Results": []}, {"SchemaVersion": 2, "Results": {}}]
)
def test_report_that_is_not_trivy_is_an_error(report: Any) -> None:
    with pytest.raises(ValueError):
        vex.filter_report(report, {})


@pytest.mark.parametrize("bad", [{}, False, 0, "", "CVE-2026-0001"])
def test_vulnerabilities_field_that_is_not_a_list_is_an_error(bad: Any) -> None:
    report = {"SchemaVersion": 2, "Results": [{"Target": "uv.lock", "Vulnerabilities": bad}]}
    with pytest.raises(ValueError):
        vex.filter_report(report, {})
    with pytest.raises(ValueError):
        vex.blocking(report, {"HIGH"})


def test_result_that_is_not_an_object_is_an_error() -> None:
    with pytest.raises(ValueError):
        vex.filter_report({"SchemaVersion": 2, "Results": ["uv.lock"]}, {})


def test_null_results_and_null_vulnerabilities_are_no_findings() -> None:
    kept, dropped = vex.filter_report({"SchemaVersion": 2, "Results": None}, {})
    assert (kept["Results"], dropped) == (None, [])
    report = {"SchemaVersion": 2, "Results": [{"Target": "uv.lock", "Vulnerabilities": None}]}
    assert vex.filter_report(report, {})[1] == []


def _run_vex(tmp_path: Path, report: Any, doc: Any, *extra: str) -> int:
    (tmp_path / "r.json").write_text(json.dumps(report))
    (tmp_path / "v.json").write_text(json.dumps(doc))
    return int(
        vex.main(["--report", str(tmp_path / "r.json"), "--vex", str(tmp_path / "v.json"), *extra])
    )


def test_main_fails_on_kept_fixable_high_only(tmp_path: Path) -> None:
    fail = ["--fail-on", "CRITICAL,HIGH"]
    assert _run_vex(tmp_path, _report(_vuln()), _vex(), *fail) == 1
    assert _run_vex(tmp_path, _report(_vuln()), _vex(_statement()), *fail) == 0
    assert _run_vex(tmp_path, _report(_vuln(fixed=None)), _vex(), *fail) == 0
    assert _run_vex(tmp_path, _report(_vuln(severity="MEDIUM")), _vex(), *fail) == 0
    assert _run_vex(tmp_path, {"SchemaVersion": 2}, _vex(), *fail) == 0


def test_main_writes_the_kept_report(tmp_path: Path) -> None:
    out = tmp_path / "kept.json"
    report = _report(_vuln(), _vuln(vid="CVE-2026-0002"))
    assert _run_vex(tmp_path, report, _vex(_statement()), "--out", str(out)) == 0
    assert _kept_ids(json.loads(out.read_text())) == ["CVE-2026-0002"]


def test_main_errors_never_count_as_no_findings(tmp_path: Path) -> None:
    assert _run_vex(tmp_path, {"Results": []}, _vex()) == 2
    assert (
        _run_vex(tmp_path, _report(_vuln()), {"statements": [_statement(justification=None)]}) == 2
    )
    (tmp_path / "r.json").write_text("{not json")
    assert (
        vex.main(["--report", str(tmp_path / "r.json"), "--vex", str(_REPO_ROOT / ".vex.json")])
        == 2
    )
    missing = str(tmp_path / "missing.json")
    assert vex.main(["--report", missing, "--vex", str(_REPO_ROOT / ".vex.json")]) == 2


def test_gate_that_cannot_read_a_kept_finding_writes_no_kept_report(tmp_path: Path) -> None:
    out = tmp_path / "kept.json"
    broken = _vuln()
    del broken["PkgName"]
    assert _run_vex(tmp_path, _report(broken), _vex(), "--fail-on", "HIGH", "--out", str(out)) == 2
    assert not out.exists()


def test_repo_vex_file_is_valid() -> None:
    doc = json.loads((_REPO_ROOT / ".vex.json").read_text())
    assert doc["@context"].startswith("https://openvex.dev/ns/")
    vex.load_statements(doc)


def test_made_up_secret_in_a_report_does_not_leak_into_the_summary(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    secret = "s3cr3t-token-made-up-for-the-test"
    report = _report(_vuln(severity="LOW"))
    report["Results"][0]["Vulnerabilities"][0]["Description"] = secret
    assert _run_vex(tmp_path, report, _vex(), "--fail-on", "HIGH") == 0
    assert secret not in capfd.readouterr().out


# --- cve_patch_plan --------------------------------------------------------


@pytest.mark.parametrize(
    ("installed", "fixed", "want"),
    [
        ("2.31.0", "2.32.0", "2.32.0"),
        ("2.3.0", "1.9.5, 2.4.1, 3.0.2", "2.4.1"),
        ("1.2.3", "v1.2.4", "1.2.4"),
        ("3.0.0", "2.4.1", None),
        ("", "1.0.0", None),
        ("1.0.0", "", None),
        ("1.0.0", "1.0.1, next", None),
        ("1.0.0", "1.0.1;rm", None),
    ],
)
def test_target_version(installed: str, fixed: str, want: str | None) -> None:
    assert patch.target_version(installed, fixed) == want


def test_uv_plan_has_branch_title_and_lock_command() -> None:
    [p] = patch.plan(_report(_vuln()), "backend")
    assert p["branch"] == "security/patch-uv-lock"
    assert p["title"] == "fix(deps): patch CVE-2026-0001 in uv.lock"
    assert p["commands"] == ["(cd backend && uv lock --upgrade-package requests==2.32.0)"]
    text = patch.render([p])
    assert "would run: gh pr create --draft --head security/patch-uv-lock" in text
    assert text.rstrip().endswith("dry run, nothing was changed or pushed.")


def test_go_npm_and_base_image_plans() -> None:
    go = _report(
        _vuln(pkg="golang.org/x/net", installed="0.30.0", fixed="0.33.0"),
        _vuln(vid="CVE-2026-0003", pkg="stdlib", installed="1.24.1", fixed="1.24.4"),
        target="tools/go.mod",
        kind="gomod",
    )
    [g] = patch.plan(go)
    assert "(cd tools && go get golang.org/x/net@v0.33.0 && go mod tidy)" in g["commands"]
    assert any("raise the go line of tools/go.mod to 1.24.4" in c for c in g["commands"])
    npm = _report(_vuln(pkg="undici", installed="6.0.0", fixed="6.21.1"),
                  target="clients/web/package-lock.json", kind="npm")  # fmt: skip
    [n] = patch.plan(npm)
    assert n["commands"] == ["(cd clients/web && npm install --package-lock-only undici@6.21.1)"]
    image = _report(_vuln(pkg="libssl3", installed="3.5.1-1", fixed="3.5.4-1"),
                    target="python:3.14-slim (debian 13.1)", kind="debian")  # fmt: skip
    [i] = patch.plan(image)
    assert i["commands"] == ["# rebuild on the newest base image digest (Dependabot docker PR)"]


@pytest.mark.parametrize("order", [1, -1])
def test_several_findings_in_one_package_move_it_to_the_highest_fix(order: int) -> None:
    vulns = [
        _vuln(vid="CVE-2026-0001", fixed="2.32.0"),
        _vuln(vid="CVE-2026-0002", fixed="2.33.0"),
        _vuln(vid="CVE-2026-0003", fixed="2.32.4"),
    ][::order]
    [p] = patch.plan(_report(*vulns), "backend")
    assert p["commands"] == ["(cd backend && uv lock --upgrade-package requests==2.33.0)"]
    assert p["notes"] == []


def test_highest_fix_compares_numbers_not_text() -> None:
    vulns = [
        _vuln(vid="CVE-2026-0001", installed="2.8.0", fixed="2.10.0"),
        _vuln(vid="CVE-2026-0002", installed="2.8.0", fixed="2.9.0"),
    ]
    [p] = patch.plan(_report(*vulns), "backend")
    assert p["commands"] == ["(cd backend && uv lock --upgrade-package requests==2.10.0)"]


def test_one_unreadable_fix_in_a_package_is_still_listed_by_hand() -> None:
    vulns = [_vuln(vid="CVE-2026-0001"), _vuln(vid="CVE-2026-0002", fixed="soon")]
    [p] = patch.plan(_report(*vulns), "backend")
    assert p["commands"] == ["(cd backend && uv lock --upgrade-package requests==2.32.0)"]
    assert p["notes"] == ["CVE-2026-0002 requests: check by hand (fixed in soon)"]


def test_target_without_letters_or_digits_gets_a_branch_name() -> None:
    [p] = patch.plan(_report(_vuln(), target="///"))
    assert p["branch"] == "security/patch-deps"


def test_unknown_type_and_unreadable_version_are_checked_by_hand() -> None:
    [p] = patch.plan(_report(_vuln(), _vuln(vid="CVE-2026-0002", fixed="soon"), kind="cargo"))
    assert p["commands"] == []
    assert len([n for n in p["notes"] if "check by hand" in n]) == 2


def test_finding_without_fix_gives_no_pull_request() -> None:
    [p] = patch.plan(_report(_vuln(fixed=None)))
    assert "branch" not in p
    assert p["notes"] == ["CVE-2026-0001 requests: no fix yet"]


def test_title_names_three_ids_and_counts_the_rest() -> None:
    vulns = [_vuln(vid=f"CVE-2026-000{i}") for i in range(1, 6)]
    [p] = patch.plan(_report(*vulns))
    assert p["title"].endswith("CVE-2026-0003 and 2 more in uv.lock")


def test_odd_package_name_stays_one_quoted_line() -> None:
    [p] = patch.plan(_report(_vuln(pkg="evil'; rm -rf /\nrun: x")), "backend")
    text = patch.render([p])
    assert "\nrun: x" not in text
    assert p["commands"][0].startswith("(cd backend && uv lock --upgrade-package '")


def test_empty_and_bad_reports(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    assert patch.plan({"SchemaVersion": 2}) == []
    # A null Results is "no findings", the same as in vex_filter.py.
    assert patch.plan({"SchemaVersion": 2, "Results": None}) == []
    with pytest.raises(ValueError):
        patch.plan({"SchemaVersion": 2, "Results": {}})
    for bad in ({}, False, 0, "", "CVE-2026-0001"):
        with pytest.raises(ValueError):
            patch.plan({"SchemaVersion": 2, "Results": [{"Type": "uv", "Vulnerabilities": bad}]})
    with pytest.raises(ValueError):
        patch.plan({"SchemaVersion": 2, "Results": ["uv.lock"]})
    assert "no patch pull request needed" in patch.render([])
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"Results": []}))
    assert patch.main(["--report", str(bad)]) == 2
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_report(_vuln())))
    assert patch.main(["--report", str(good), "--base", "backend"]) == 0
    assert "uv lock --upgrade-package requests==2.32.0" in capfd.readouterr().out


def test_patch_plan_never_runs_commands() -> None:
    source = (_CI / "cve_patch_plan.py").read_text()
    assert "subprocess" not in source
    assert "os.system" not in source


# --- base_image_compare ----------------------------------------------------


def _image(os_family: str | None = "debian", *vulns: dict[str, Any]) -> dict[str, Any]:
    meta = {"OS": {"Family": os_family, "Name": "13.2"}} if os_family else {}
    return {
        "SchemaVersion": 2,
        "Metadata": meta,
        "Results": [
            {
                "Target": "img",
                "Class": "os-pkgs",
                "Packages": [
                    {"Name": "libc6", "Version": "2.41"},
                    {"Name": "zlib1g", "Version": "1"},
                ],
                "Vulnerabilities": list(vulns),
            },
            {"Target": "python", "Class": "lang-pkgs", "Vulnerabilities": [_vuln()]},
        ],
    }


def test_summary_counts_os_advisories_once_per_package() -> None:
    s = compare.summarize(
        _image(
            "debian",
            _vuln(pkg="libc6", severity="HIGH"),
            _vuln(pkg="libc6", severity="HIGH"),
            _vuln(vid="CVE-2026-0009", pkg="zlib1g", severity="LOW", fixed=None),
            _vuln(vid="CVE-2026-0010", pkg="zlib1g", severity="NEGLIGIBLE", fixed=None),
        )
    )
    assert s["os"] == "debian 13.2"
    assert s["packages"] == 2
    assert s["counts"] == {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "UNKNOWN": 1}
    assert (s["total"], s["fixable"]) == (3, 1)


def test_clean_image_has_zero_counts_but_unscanned_is_an_error(tmp_path: Path) -> None:
    assert compare.summarize(_image("wolfi"))["total"] == 0
    with pytest.raises(ValueError):
        compare.summarize(_image(None))
    with pytest.raises(ValueError):
        compare.summarize({"Results": []})
    with pytest.raises(ValueError):
        compare.summarize({**_image("debian"), "Results": {}})
    assert compare.main(["--scan", f"img={tmp_path / 'missing.json'}"]) == 2
    assert compare.main(["--scan", "no-equals-sign"]) == 2


def test_report_without_os_package_result_is_an_error() -> None:
    # A scan without --list-all-pkgs, or of only language packages, is not "clean".
    lang_only = _image("debian")
    lang_only["Results"] = lang_only["Results"][1:]
    no_results = [{**_image("debian"), "Results": None}, {**_image("debian"), "Results": []}]
    for report in (lang_only, *no_results):
        with pytest.raises(ValueError):
            compare.summarize(report)


@pytest.mark.parametrize("field", ["Packages", "Vulnerabilities"])
@pytest.mark.parametrize("bad", [{}, False, 0, ""])
def test_os_result_list_field_that_is_not_a_list_is_an_error(field: str, bad: Any) -> None:
    report = _image("debian")
    report["Results"][0][field] = bad
    with pytest.raises(ValueError):
        compare.summarize(report)


def test_table_has_one_row_per_image(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(json.dumps(_image("debian", _vuln(pkg="libc6"))))
    b.write_text(json.dumps(_image("wolfi")))
    assert (
        compare.main(
            ["--scan", f"python:3.14-slim@sha256:ab={a}", "--scan", f"cgr.dev/x:latest={b}"]
        )
        == 0
    )
    lines = capfd.readouterr().out.splitlines()
    assert len(lines) == 4
    assert lines[2].startswith("| `python:3.14-slim@sha256:ab` | debian 13.2 | 2 | 0 | 1 |")


# --- workflow wiring -------------------------------------------------------


def _steps(workflow: str, job: str) -> list[dict[str, Any]]:
    data = yaml.safe_load((_REPO_ROOT / ".github" / "workflows" / workflow).read_text())
    return list(data["jobs"][job]["steps"])


def test_pr_python_scan_gates_on_the_vex_filter_and_plans_the_patch() -> None:
    steps = _steps("security-scan.yml", "python-deps")
    trivy = next(s for s in steps if "trivy-action" in str(s.get("uses", "")))
    assert trivy["with"]["exit-code"] == "0"
    assert trivy["with"]["format"] == "json"
    runs = [str(s.get("run", "")) for s in steps]
    gate = next(r for r in runs if "vex_filter.py" in r)
    assert "--fail-on CRITICAL,HIGH" in gate
    assert trivy["with"]["output"] in gate
    assert any("cve_patch_plan.py" in r for r in runs)


def test_weekly_issue_reads_the_filtered_report() -> None:
    runs = [str(s.get("run", "")) for s in _steps("security-weekly.yml", "scan")]
    filtered = re.search(r"--out (\S+)", next(r for r in runs if "vex_filter.py" in r))
    assert filtered is not None
    issue = next(r for r in runs if "security_weekly_issue.py" in r)
    assert f"--report {filtered.group(1)}" in issue


def test_compare_workflow_finds_the_runtime_base_image() -> None:
    lines = (_REPO_ROOT / "backend" / "Dockerfile").read_text().splitlines()
    runtime = [ln for ln in lines if re.fullmatch(r"FROM .* AS runtime", ln)]
    assert len(runtime) == 1
    assert "@sha256:" in runtime[0].split()[1]
    run = str(_steps("base-image-compare.yml", "compare")[-1]["run"])
    assert "AS runtime$" in run
    assert "base_image_compare.py" in run
