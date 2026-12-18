# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for ``.oss-scanner/hunt.py``, the offline bug-hunt helper.

Each test builds a tiny repository in ``tmp_path`` with a seeded bug (a
self-approval check that always says yes) and runs the real ``verify``
path on it with pytest. Most tests replace only the network check, so
they also run on CI runners that have network. The bubblewrap test runs
the full sandbox when this machine can start one.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / ".oss-scanner" / "hunt.py"

_VULN = """
def can_approve(requester: str, approver: str) -> bool:
    return True  # seeded bug: a person can approve their own request
"""
_REPRODUCER = """
from vuln import can_approve

def test_requester_cannot_approve_own_request():
    assert can_approve("alice", "alice") is False
"""
_PASSING = """
from vuln import can_approve

def test_other_person_can_approve():
    assert can_approve("alice", "bob") is True
"""


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("oss_hunt", _SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["oss_hunt"] = module
    spec.loader.exec_module(module)
    return module


hunt = _load()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    tests = tmp_path / "backend" / "tests"
    tests.mkdir(parents=True)
    (tmp_path / "backend" / "vuln.py").write_text(_VULN)
    (tmp_path / "backend" / "pytest.ini").write_text("[pytest]\npythonpath = .\n")
    (tests / "test_hunt_self_approval.py").write_text(_REPRODUCER)
    (tests / "test_hunt_wrong_claim.py").write_text(_PASSING)
    (tests / "test_hunt_broken.py").write_text("import not_a_module_anywhere\n")
    return tmp_path


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hunt, "ensure_offline", lambda sandbox: None)


def _sandbox(repo: Path, kind: str = "here") -> Any:
    return hunt.Sandbox(kind=kind, repo=repo, python=sys.executable, image="meho-oss-scan")


def _finding(fid: str, reproducer: object = None) -> dict[str, object]:
    found: dict[str, object] = {"id": fid, "title": "t", "promise": "3", "severity": "high"}
    if reproducer is not None:
        found["reproducer"] = reproducer
    return found


def _write(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(data))
    return path


def test_seeded_bug_is_verified_and_false_positive_rejected(repo: Path, offline: None) -> None:
    findings = [
        _finding("self-approval", "backend/tests/test_hunt_self_approval.py"),
        _finding("no-proof"),
    ]
    result = hunt.verify(_sandbox(repo), findings, runs=2, timeout=120)
    assert [f["id"] for f in result["verified"]] == ["self-approval"]
    assert "assert True is False" in result["verified"][0]["failure"]
    assert result["rejected"] == [{**findings[1], "status": "rejected", "reason": "no reproducer"}]


def test_fixed_code_makes_the_reproducer_pass_and_the_finding_rejected(
    repo: Path, offline: None
) -> None:
    (repo / "backend" / "vuln.py").write_text(
        "def can_approve(requester, approver):\n    return requester != approver\n"
    )
    findings = [_finding("self-approval", "backend/tests/test_hunt_self_approval.py")]
    result = hunt.verify(_sandbox(repo), findings, runs=1, timeout=120)
    assert result["verified"] == []
    assert result["rejected"][0]["reason"] == "reproducer passes, so it shows no bug"


@pytest.mark.parametrize(
    ("reproducer", "reason"),
    [
        ("", "no reproducer"),
        (["backend/tests/test_hunt_self_approval.py"], "must be a backend/tests/test_*.py"),
        (42, "must be a backend/tests/test_*.py"),
        ("/etc/passwd", "must be a backend/tests/test_*.py"),
        ("backend/tests/../../vuln.py", "must be a backend/tests/test_*.py"),
        ("backend/tests/conftest.py", "must be a backend/tests/test_*.py"),
        ("backend/src/test_x.py", "must be a backend/tests/test_*.py"),
        ("backend/tests/test_hunt_self_approval.py\n", "must be a backend/tests/test_*.py"),
        ("backend/tests/test_hunt_missing.py", "reproducer file not found"),
    ],
)
def test_bad_reproducer_paths_are_rejected_without_a_run(
    repo: Path, offline: None, reproducer: object, reason: str
) -> None:
    result = hunt.verify(_sandbox(repo), [_finding("f", reproducer)], runs=1, timeout=120)
    assert result["verified"] == []
    assert reason in result["rejected"][0]["reason"]


def test_symlinked_reproducer_is_rejected(repo: Path, offline: None) -> None:
    link = repo / "backend" / "tests" / "test_hunt_link.py"
    link.symlink_to(repo / "backend" / "tests" / "test_hunt_self_approval.py")
    result = hunt.verify(
        _sandbox(repo), [_finding("f", "backend/tests/test_hunt_link.py")], runs=1, timeout=120
    )
    assert result["rejected"][0]["reason"] == "reproducer file not found"


def test_symlinked_folder_under_tests_is_rejected(repo: Path, offline: None) -> None:
    outside = repo / "elsewhere"
    outside.mkdir()
    (outside / "test_hunt_x.py").write_text(_REPRODUCER)
    (repo / "backend" / "tests" / "sub").symlink_to(outside)
    result = hunt.verify(
        _sandbox(repo), [_finding("f", "backend/tests/sub/test_hunt_x.py")], runs=1, timeout=120
    )
    assert result["rejected"][0]["reason"] == "reproducer file not found"


def test_import_error_and_passing_claim_are_rejected(repo: Path, offline: None) -> None:
    findings = [
        _finding("broken", "backend/tests/test_hunt_broken.py"),
        _finding("wrong-claim", "backend/tests/test_hunt_wrong_claim.py"),
    ]
    result = hunt.verify(_sandbox(repo), findings, runs=1, timeout=120)
    assert result["verified"] == []
    reasons = {f["id"]: f["reason"] for f in result["rejected"]}
    assert reasons["broken"].startswith("reproducer did not run cleanly (pytest exit 2)")
    assert reasons["wrong-claim"] == "reproducer passes, so it shows no bug"


def test_flaky_reproducer_is_rejected(repo: Path, offline: None) -> None:
    # Fails on the first run, passes on the second: not proof of a bug.
    marker = repo / "ran-once"
    (repo / "backend" / "tests" / "test_hunt_flaky.py").write_text(
        f"from pathlib import Path\n\ndef test_flaky():\n"
        f"    m = Path({str(marker)!r})\n    first = not m.exists()\n    m.touch()\n"
        f"    assert not first\n"
    )
    result = hunt.verify(
        _sandbox(repo), [_finding("flaky", "backend/tests/test_hunt_flaky.py")], runs=2, timeout=120
    )
    assert result["verified"] == []
    assert result["rejected"][0]["reason"] == "reproducer passes, so it shows no bug"


def test_error_in_a_fixture_is_not_a_verified_failure(repo: Path, offline: None) -> None:
    (repo / "backend" / "tests" / "test_hunt_fixture_error.py").write_text(
        "import pytest\n\n@pytest.fixture\ndef boom():\n    raise RuntimeError('x')\n\n"
        "def test_a(boom):\n    pass\n\ndef test_b():\n    assert False\n"
    )
    result = hunt.verify(
        _sandbox(repo),
        [_finding("mixed", "backend/tests/test_hunt_fixture_error.py")],
        runs=1,
        timeout=120,
    )
    assert result["verified"] == []
    assert result["rejected"][0]["reason"] == "reproducer had 1 errors and 1 failures in 2 tests"


@pytest.mark.parametrize(
    ("body", "crash"),
    [
        ("    import not_a_module_anywhere\n", "ModuleNotFoundError"),
        ("    open('/nonexistent/hunt/x')\n", "FileNotFoundError"),
        ("    undefined_name\n", "NameError"),
    ],
)
def test_crash_inside_the_test_is_not_a_verified_failure(
    repo: Path, offline: None, body: str, crash: str
) -> None:
    (repo / "backend" / "tests" / "test_hunt_crash.py").write_text(f"def test_crash():\n{body}")
    result = hunt.verify(
        _sandbox(repo), [_finding("crash", "backend/tests/test_hunt_crash.py")], runs=1, timeout=120
    )
    assert result["verified"] == []
    reason = result["rejected"][0]["reason"]
    assert reason.startswith("reproducer crashed instead of failing an assertion: " + crash)


def test_did_not_raise_and_pytest_fail_are_verified(repo: Path, offline: None) -> None:
    (repo / "backend" / "tests" / "test_hunt_raises.py").write_text(
        "import pytest\nfrom vuln import can_approve\n\n"
        "def test_raises():\n    with pytest.raises(PermissionError):\n"
        "        can_approve('alice', 'alice')\n\n"
        "def test_fail():\n    pytest.fail('approved own request')\n"
    )
    findings = [_finding("raises", "backend/tests/test_hunt_raises.py")]
    result = hunt.verify(_sandbox(repo), findings, runs=1, timeout=120)
    assert result["verified"][0]["failure"] == "Failed: DID NOT RAISE PermissionError"


def test_each_run_gets_a_fresh_report_folder(
    repo: Path, offline: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A real failing run first, then a run that exits 1 but writes no
    # report: an old report must not be read again.
    sandbox = _sandbox(repo)
    assert hunt.run_once(sandbox, "backend/tests/test_hunt_self_approval.py", 120)[0]
    monkeypatch.setattr(
        hunt.subprocess, "run", lambda argv, **_: subprocess.CompletedProcess(argv, 1, b"", b"")
    )
    ok, detail = hunt.run_once(sandbox, "backend/tests/test_hunt_self_approval.py", 120)
    assert not ok
    assert detail.startswith("no readable test report")


_FAILED_SUITE = (
    '<testsuite tests="1" failures="1" errors="0">'
    '<testcase name="t"><failure message="assert False"/></testcase></testsuite>'
)


@pytest.mark.parametrize(
    "content",
    [
        b"<testsuite",
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><testsuite>&a;</testsuite>',
        b"<testsuite>" + b" " * (5 * 1024 * 1024) + b"</testsuite>",
        b'<testsuite tests="many" failures="1" errors="0"/>',
    ],
)
def test_bad_report_is_not_trusted(
    repo: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    def fake_run(argv: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        report = next(a for a in argv if a.startswith("--junitxml=")).split("=", 1)[1]
        Path(report).write_bytes(content)
        return subprocess.CompletedProcess(argv, 1, b"", b"")

    monkeypatch.setattr(hunt.subprocess, "run", fake_run)
    ok, detail = hunt.run_once(_sandbox(repo), "backend/tests/test_hunt_self_approval.py", 120)
    assert not ok
    assert detail.startswith("no readable test report")


def test_symlinked_report_is_not_read(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    planted = repo / "planted.xml"
    planted.write_text(_FAILED_SUITE)

    def fake_run(argv: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        report = next(a for a in argv if a.startswith("--junitxml=")).split("=", 1)[1]
        Path(report).symlink_to(planted)
        return subprocess.CompletedProcess(argv, 1, b"", b"")

    monkeypatch.setattr(hunt.subprocess, "run", fake_run)
    ok, detail = hunt.run_once(_sandbox(repo), "backend/tests/test_hunt_self_approval.py", 120)
    assert not ok
    assert "not a plain file" in detail


def test_slow_reproducer_is_rejected(repo: Path, offline: None) -> None:
    (repo / "backend" / "tests" / "test_hunt_slow.py").write_text(
        "import time\n\ndef test_slow():\n    time.sleep(30)\n"
    )
    result = hunt.verify(
        _sandbox(repo), [_finding("slow", "backend/tests/test_hunt_slow.py")], runs=1, timeout=2
    )
    assert result["rejected"][0]["reason"] == "reproducer ran longer than 2 s"


def test_caller_secrets_do_not_reach_the_reproducer(
    repo: Path, offline: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MEHO_HUNT_FAKE_TOKEN", "made-up-secret-7f3a")
    (repo / "backend" / "tests" / "test_hunt_env.py").write_text(
        "import os\n\ndef test_env():\n    assert 'MEHO_HUNT_FAKE_TOKEN' in os.environ\n"
    )
    result = hunt.verify(
        _sandbox(repo), [_finding("env", "backend/tests/test_hunt_env.py")], runs=1, timeout=120
    )
    # The token is not passed on, so the check inside the run fails.
    assert result["verified"][0]["id"] == "env"
    assert "made-up-secret-7f3a" not in json.dumps(result)


def test_network_in_the_sandbox_stops_the_run(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(hunt.subprocess, "run", fake_run)
    findings = [_finding("self-approval", "backend/tests/test_hunt_self_approval.py")]
    with pytest.raises(hunt.HuntError, match="has network access") as err:
        hunt.verify(_sandbox(repo), findings, runs=1, timeout=120)
    assert err.value.code == 2
    assert len(calls) == 1  # only the probe ran, no reproducer


@pytest.mark.parametrize(
    ("result", "message"),
    [
        (subprocess.CompletedProcess([], 1, b"", b"Traceback: boom"), "network check failed"),
        (FileNotFoundError("bwrap"), "did not start"),
        (subprocess.TimeoutExpired("probe", 120), "did not start"),
    ],
)
def test_sandbox_that_cannot_prove_it_is_offline_stops_the_run(
    repo: Path, monkeypatch: pytest.MonkeyPatch, result: object, message: str
) -> None:
    def fake_run(argv: list[str], **_: object) -> object:
        if isinstance(result, BaseException):
            raise result
        return result

    monkeypatch.setattr(hunt.subprocess, "run", fake_run)
    with pytest.raises(hunt.HuntError, match=message) as err:
        hunt.ensure_offline(_sandbox(repo))
    assert err.value.code == 2


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"findings": None},
        {"findings": {"id": "a"}},
        {"findings": ["a"]},
        {"findings": [{"title": "no id"}]},
        {"findings": [{"id": ""}]},
        {"findings": [{"id": "../x"}]},
        {"findings": [{"id": "a\n"}]},
        {"findings": [{"id": 7}]},
        {"findings": [{"id": "a"}, {"id": "a"}]},
    ],
)
def test_malformed_findings_file_stops_the_run(tmp_path: Path, data: object) -> None:
    with pytest.raises(hunt.HuntError) as err:
        hunt.load_findings(_write(tmp_path, data))
    assert err.value.code == 1


def test_unreadable_findings_file_stops_the_run(tmp_path: Path) -> None:
    bad = tmp_path / "findings.json"
    bad.write_bytes(b"\xff{not json")
    for path in (bad, tmp_path / "missing.json"):
        with pytest.raises(hunt.HuntError) as err:
            hunt.load_findings(path)
        assert err.value.code == 1


def test_empty_findings_list_gives_empty_verdicts(
    repo: Path, offline: None, capfd: pytest.CaptureFixture[str]
) -> None:
    path = _write(repo, {"findings": []})
    code = hunt.main(["--repo", str(repo), "verify", str(path), "--python", sys.executable])
    assert code == 0
    assert json.loads(capfd.readouterr().out) == {"verified": [], "rejected": []}


def test_main_writes_verdicts_and_returns_codes(
    repo: Path, offline: None, capfd: pytest.CaptureFixture[str]
) -> None:
    findings = _write(
        repo, {"findings": [_finding("self-approval", "backend/tests/test_hunt_self_approval.py")]}
    )
    out = repo / "verdicts.json"
    args = ["--repo", str(repo), "verify", str(findings), "--python", sys.executable]
    assert hunt.main([*args, "--out", str(out)]) == 0
    assert json.loads(out.read_text())["verified"][0]["id"] == "self-approval"
    assert "1 verified, 0 rejected" in capfd.readouterr().err
    assert hunt.main([*args, "--runs", "0"]) == 1
    assert hunt.main(["--repo", str(repo), "verify", str(repo / "missing.json")]) == 1


def test_prompt_names_the_slice_and_the_rules(repo: Path) -> None:
    (repo / "backend" / "src").mkdir()
    text = hunt.build_prompt(repo, ["backend/src", "backend/vuln.py"])
    assert "- backend/src\n- backend/vuln.py" in text
    assert "There is no network" in text
    assert "python .oss-scanner/hunt.py verify findings.json" in text
    assert "## Security promises that must always hold" in text  # the threat model


@pytest.mark.parametrize("slices", [[], ["backend/nope"], ["../outside"], ["/etc"]])
def test_prompt_refuses_unknown_or_outside_slices(repo: Path, slices: list[str]) -> None:
    with pytest.raises(hunt.HuntError) as err:
        hunt.build_prompt(repo, slices)
    assert err.value.code == 1


def test_docker_command_has_no_network_and_mounts_only_the_reproducer(repo: Path) -> None:
    sandbox = _sandbox(repo, "docker")
    argv = sandbox.argv(["python", "-m", "pytest"], repo / "out", "backend/tests/test_hunt_x.py")
    assert argv[:5] == ["docker", "run", "--rm", "--network", "none"]
    assert f"{repo}/backend/tests/test_hunt_x.py:/src/backend/tests/test_hunt_x.py:ro" in argv
    assert f"{repo / 'out'}:/hunt-out" in argv
    assert argv[argv.index("meho-oss-scan") + 1 :] == ["python", "-m", "pytest"]
    assert sandbox.python_bin() == "python"


def test_bwrap_command_cuts_the_network_and_mounts_read_only(repo: Path) -> None:
    out = repo / "out"
    argv = _sandbox(repo, "bwrap").argv(["x"], out, None)
    assert argv[:2] == ["bwrap", "--unshare-net"]
    assert argv[argv.index("--ro-bind") + 1 : argv.index("--ro-bind") + 3] == ["/", "/"]
    # The repository is mounted read-only again after the fresh /tmp, so
    # a checkout under /tmp is still there; only the report folder is
    # writable.
    tmpfs, repo_bind = argv.index("--tmpfs"), argv.index(str(repo))
    assert tmpfs < repo_bind < argv.index("--bind")
    assert argv[repo_bind - 1 : repo_bind + 2] == ["--ro-bind", str(repo), str(repo)]
    assert argv[argv.index("--bind") + 1 : argv.index("--bind") + 3] == [str(out), str(out)]
    assert argv[-2:] == ["--", "x"]


def _bwrap_works() -> bool:
    if shutil.which("bwrap") is None:
        return False
    probe = ["bwrap", "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "true"]
    return subprocess.run(probe, capture_output=True, check=False).returncode == 0


@pytest.mark.skipif(not _bwrap_works(), reason="bubblewrap cannot start a sandbox here")
def test_bwrap_sandbox_end_to_end(repo: Path) -> None:
    (repo / "backend" / "tests" / "test_hunt_writes.py").write_text(
        f"from pathlib import Path\n\ndef test_write():\n"
        f"    Path({str(repo / 'backend' / 'vuln.py')!r}).write_text('changed')\n"
    )
    findings = [
        _finding("self-approval", "backend/tests/test_hunt_self_approval.py"),
        _finding("no-proof"),
        _finding("writes", "backend/tests/test_hunt_writes.py"),
    ]
    result = hunt.verify(_sandbox(repo, "bwrap"), findings, runs=2, timeout=120)
    verdicts = {f["id"]: f for f in result["verified"] + result["rejected"]}
    assert verdicts["self-approval"]["status"] == "verified"
    assert verdicts["no-proof"]["reason"] == "no reproducer"
    # The checkout is read-only inside the sandbox: a reproducer cannot
    # change the code under test.
    assert "Read-only file system" in verdicts["writes"]["reason"]
    assert "seeded bug" in (repo / "backend" / "vuln.py").read_text()
