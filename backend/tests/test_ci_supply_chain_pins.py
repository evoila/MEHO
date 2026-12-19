# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Pull requests get no write rights in image.yml, and build tools install from pins.

Three places took code or rights they did not need:

* ``.github/workflows/image.yml`` gave ``packages: write``, ``id-token: write``
  and ``security-events: write`` to the whole workflow, so a same-repo pull
  request built its Dockerfile with a token that could push to GHCR and mint
  a signing identity. Now the workflow default is ``contents: read``, the pull
  request build is its own read-only job, and only the push-only ``build``
  job gets the write rights.
* ``clients/claude-desktop-mcpb/build.sh`` ran ``npx --yes
  @anthropic-ai/mcpb@<version>``: the top package was pinned, its
  dependencies came fresh from the registry, with install scripts, on our
  own runners. Now it installs mcpb from ``tools/package-lock.json`` with
  ``npm ci --ignore-scripts``.
* ``.github/workflows/dependency-license-check.yml`` ran ``pip install``,
  ``pip install -e ./backend`` and ``npm install -g`` with no lock. Now the
  backend comes from ``uv.lock``, pip-licenses from a hash-pinned list, and
  license-checker from a lock file.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[2]
_WORKFLOWS = _REPO / ".github" / "workflows"
_IMAGE = _WORKFLOWS / "image.yml"
_LICENSE = _WORKFLOWS / "dependency-license-check.yml"
_MCPB = _REPO / "clients" / "claude-desktop-mcpb"
_LICENSE_TOOLS = _REPO / "scripts" / "ci" / "license-tools"
_PUSH_ONLY = "github.event_name == 'push'"


def _load(path: Path) -> dict[str, Any]:
    return cast("dict[str, Any]", yaml.safe_load(path.read_text(encoding="utf-8")))


def _write_rights(permissions: object) -> list[str]:
    """Name the rights in a permissions block that are more than read.

    A missing block takes the workflow default, so it is no right of its own.
    ``write-all`` (or any string other than ``read-all``) counts as write.
    """
    if permissions is None:
        return []
    if isinstance(permissions, str):
        return [] if permissions == "read-all" else [permissions]
    if not isinstance(permissions, dict):
        return [f"unknown permissions shape: {permissions!r}"]
    return [f"{k}: {v}" for k, v in permissions.items() if v not in ("read", "none")]


def _pr_write_problems(workflow: dict[str, Any]) -> list[str]:
    """List every way a pull request run of this workflow gets write rights."""
    problems = [f"workflow: {r}" for r in _write_rights(workflow.get("permissions", "write-all"))]
    for name, job in cast("dict[str, Any]", workflow["jobs"]).items():
        rights = _write_rights(job.get("permissions"))
        if rights and job.get("if") != _PUSH_ONLY:
            problems.append(f"job {name} can run on a pull request and has {rights}")
    return problems


def test_image_workflow_gives_no_write_right_to_a_pull_request() -> None:
    assert _pr_write_problems(_load(_IMAGE)) == []


def test_image_workflow_default_is_read_only() -> None:
    assert _load(_IMAGE)["permissions"] == {"contents": "read"}


def test_image_publish_job_is_push_only_and_keeps_its_rights() -> None:
    job = _load(_IMAGE)["jobs"]["build"]
    assert job["if"] == _PUSH_ONLY
    assert job["runs-on"] == "meho-runners-ci"
    assert job["permissions"] == {
        "contents": "read",
        "packages": "write",
        "id-token": "write",
        "security-events": "write",
    }


def test_image_pr_job_builds_without_push_login_or_signing() -> None:
    job = _load(_IMAGE)["jobs"]["build-pr"]
    assert job["permissions"] == {"contents": "read"}
    assert job["runs-on"] == "ubuntu-latest"
    # Fork guard: a fork's Dockerfile never runs.
    assert "github.event.pull_request.head.repo.full_name == github.repository" in job["if"]
    assert "github.event_name == 'pull_request'" in job["if"]
    uses = [str(s.get("uses", "")) for s in job["steps"]]
    for banned in ("docker/login-action", "sigstore/cosign-installer", "anchore/sbom-action"):
        assert not any(u.startswith(banned + "@") for u in uses), banned
    build = next(s for s in job["steps"] if str(s.get("uses", "")).startswith("docker/build-push"))
    assert build["with"]["outputs"].endswith("push=false")
    assert "secrets." not in json.dumps(job)


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda w: w.update(permissions={"contents": "read", "packages": "write"}), "workflow"),
        (lambda w: w.update(permissions="write-all"), "workflow"),
        (lambda w: w.pop("permissions"), "workflow"),
        (
            lambda w: w["jobs"]["build-pr"].update(
                permissions={"contents": "read", "id-token": "write"}
            ),
            "job build-pr",
        ),
        (lambda w: w["jobs"]["build"].pop("if"), "job build"),
        (
            lambda w: w["jobs"]["build"].update({"if": "github.event_name == 'push' || true"}),
            "job build",
        ),
    ],
    ids=[
        "write-at-workflow-level",
        "write-all-string",
        "no-workflow-block-means-default-write",
        "write-on-pr-job",
        "publish-job-without-push-only-if",
        "publish-job-if-that-pr-can-pass",
    ],
)
def test_the_check_catches_a_pull_request_with_write_rights(change: Any, expected: str) -> None:
    workflow = _load(_IMAGE)
    change(workflow)
    problems = _pr_write_problems(workflow)
    assert any(p.startswith(expected) for p in problems), problems


@pytest.mark.parametrize("bad", [42, ["packages"], {"packages": "admin"}])
def test_write_rights_treats_odd_shapes_as_write(bad: object) -> None:
    assert _write_rights(bad) != []


def _lock_problems(lock: dict[str, Any]) -> list[str]:
    problems = []
    packages = cast("dict[str, Any]", lock.get("packages", {}))
    if len(packages) < 2:
        problems.append("lock has no installed packages")
    for path, entry in packages.items():
        if not path:
            continue
        if not re.fullmatch(r"sha512-[A-Za-z0-9+/=]+", str(entry.get("integrity", ""))):
            problems.append(f"{path}: no sha512 integrity")
        if not str(entry.get("resolved", "")).startswith("https://registry.npmjs.org/"):
            problems.append(f"{path}: not from registry.npmjs.org")
        if entry.get("hasInstallScript"):
            problems.append(f"{path}: has an install script")
    return problems


@pytest.mark.parametrize(
    ("folder", "package", "version"),
    [
        (_MCPB / "tools", "@anthropic-ai/mcpb", "2.1.2"),
        (_LICENSE_TOOLS, "license-checker", "25.0.1"),
    ],
)
def test_tool_lock_pins_the_tool_and_every_dependency(
    folder: Path, package: str, version: str
) -> None:
    manifest = json.loads((folder / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((folder / "package-lock.json").read_text(encoding="utf-8"))
    assert manifest["private"] is True
    assert manifest["devDependencies"] == {package: version}
    assert lock["packages"][""]["devDependencies"] == {package: version}
    assert lock["packages"][f"node_modules/{package}"]["version"] == version
    assert _lock_problems(lock) == []


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (lambda e: e.pop("integrity"), "no sha512 integrity"),
        (lambda e: e.update(integrity="sha1-abc"), "no sha512 integrity"),
        (lambda e: e.update(resolved="https://evil.example/x.tgz"), "not from registry"),
        (lambda e: e.update(hasInstallScript=True), "install script"),
    ],
)
def test_lock_check_catches_a_loose_entry(change: Any, expected: str) -> None:
    lock = json.loads((_MCPB / "tools" / "package-lock.json").read_text(encoding="utf-8"))
    change(lock["packages"]["node_modules/@anthropic-ai/mcpb"])
    assert any(expected in p for p in _lock_problems(lock))


def test_lock_check_refuses_an_empty_lock() -> None:
    assert _lock_problems({}) == ["lock has no installed packages"]
    assert _lock_problems({"packages": {"": {}}}) == ["lock has no installed packages"]


def _requirement_problems(text: str) -> list[str]:
    """Each requirement must pin `==` and carry at least one sha256 hash."""
    joined = re.sub(r"\\\n\s*", " ", text)
    problems = []
    reqs = [
        ln.strip() for ln in joined.splitlines() if ln.strip() and not ln.strip().startswith("#")
    ]
    if not reqs:
        problems.append("no requirements")
    for line in reqs:
        name = line.split()[0]
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+==[A-Za-z0-9_.\-]+", name):
            problems.append(f"{name}: not pinned with ==")
        if not re.search(r"--hash=sha256:[0-9a-f]{64}", line):
            problems.append(f"{name}: no sha256 hash")
    return problems


def test_pip_licenses_list_pins_every_package_with_a_hash() -> None:
    text = (_LICENSE_TOOLS / "requirements.txt").read_text(encoding="utf-8")
    assert _requirement_problems(text) == []
    assert re.search(r"^pip-licenses==5\.5\.5 ", re.sub(r"\\\n\s*", " ", text), re.M)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", "no requirements"),
        ("pip-licenses>=5.5.5 --hash=sha256:" + "a" * 64, "not pinned"),
        ("pip-licenses==5.5.5", "no sha256 hash"),
        ("pip-licenses==5.5.5 --hash=sha256:abc", "no sha256 hash"),
    ],
)
def test_requirement_check_catches_a_loose_line(text: str, expected: str) -> None:
    assert any(expected in p for p in _requirement_problems(text))


def _license_steps() -> dict[str, list[dict[str, Any]]]:
    jobs = cast("dict[str, Any]", _load(_LICENSE)["jobs"])
    return {name: cast("list[dict[str, Any]]", job["steps"]) for name, job in jobs.items()}


def _run_lines() -> list[str]:
    return [str(s.get("run", "")) for steps in _license_steps().values() for s in steps]


@pytest.mark.parametrize("loose", [r"(?<!uv )\bpip install\b", r"\bnpm install\b", r"\bnpx\b"])
def test_license_workflow_has_no_unpinned_install(loose: str) -> None:
    for run in _run_lines():
        assert not re.search(loose, run), run


def test_license_workflow_uv_pip_install_needs_hashes() -> None:
    installs = [run for run in _run_lines() if "uv pip install" in run]
    assert installs, "the pip-licenses install step is missing"
    for run in installs:
        assert "--require-hashes" in run, run


def test_license_workflow_installs_from_locks() -> None:
    steps = _license_steps()
    py = {s.get("name"): s for s in steps["python-licenses"]}
    assert py["Install project deps"]["run"] == "uv sync --locked --no-dev"
    assert py["Install project deps"]["working-directory"] == "backend"
    assert "--require-hashes" in py["Install pip-licenses"]["run"]
    assert "scripts/ci/license-tools/requirements.txt" in py["Install pip-licenses"]["run"]
    assert py["Verify license compatibility"]["run"].startswith("backend/.venv/bin/pip-licenses ")
    node = {s.get("name"): s for s in steps["npm-licenses"]}
    assert node["Install license-checker"]["run"] == "npm ci --ignore-scripts --no-audit --no-fund"
    assert node["Install license-checker"]["working-directory"] == "scripts/ci/license-tools"
    assert node["Verify license compatibility"]["run"].startswith(
        "scripts/ci/license-tools/node_modules/.bin/license-checker "
    )


_LOCK_FILES = ["backend/uv.lock", "scripts/ci/license-tools/requirements.txt"]


def _changed_files_pattern() -> str:
    detect = next(s for s in _license_steps()["changes"] if s.get("id") == "detect")
    found = re.search(r"grep -qE '([^']+)'", str(detect["run"]))
    assert found, "the changed-files grep is missing"
    return found.group(1)


def _starts_license_check(path: str) -> bool:
    result = subprocess.run(
        ["grep", "-qE", _changed_files_pattern()],
        input=path + "\n",
        text=True,
        check=False,
    )
    assert result.returncode in (0, 1), result
    return result.returncode == 0


@pytest.mark.parametrize("path", [*_LOCK_FILES, "scripts/ci/license-tools/package-lock.json"])
def test_a_lock_file_change_starts_the_license_check(path: str) -> None:
    # The jobs install from these files, so a change to one must run them.
    assert _starts_license_check(path)


@pytest.mark.parametrize(
    "path", ["backend/src/meho/app.py", "docs/uv.lock.md", "other/requirements.txt"]
)
def test_an_unrelated_change_does_not_start_the_license_check(path: str) -> None:
    assert not _starts_license_check(path)


def test_license_workflow_push_paths_list_the_lock_files() -> None:
    # PyYAML reads the `on:` key as True.
    paths = _load(_LICENSE)[True]["push"]["paths"]
    assert "**/uv.lock" in paths
    assert "scripts/ci/license-tools/requirements.txt" in paths


def test_build_script_has_no_npx() -> None:
    text = (_MCPB / "build.sh").read_text(encoding="utf-8")
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert "npx" not in code
    assert "MCPB_VERSION" not in code


_FAKE_NPM = """#!/usr/bin/env bash
# Stand-in npm: records each call; `ci` in the tools copy makes a stand-in mcpb.
printf '%s|%s\\n' "$PWD" "$*" >> "$NPM_LOG"
[ "${NPM_FAIL:-}" = "1" ] && { echo "npm error code EINTEGRITY" >&2; exit 1; }
if grep -q '"@anthropic-ai/mcpb"' package.json; then
  mkdir -p node_modules/.bin
  printf '#!/usr/bin/env bash\\necho "$*" > "$MCPB_LOG"\\ntouch "$3"\\n' > node_modules/.bin/mcpb
  chmod +x node_modules/.bin/mcpb
fi
"""

_FAKE_NPX = """#!/usr/bin/env bash
echo "npx must not run" >&2
exit 99
"""


def _run_build(tmp_path: Path, *, npm_fail: bool) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("npm", _FAKE_NPM), ("npx", _FAKE_NPX)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "NPM_LOG": str(tmp_path / "npm.log"),
        "MCPB_LOG": str(tmp_path / "mcpb.log"),
        "NPM_FAIL": "1" if npm_fail else "",
    }
    return subprocess.run(
        ["bash", str(_MCPB / "build.sh"), "1.2.3", str(tmp_path / "out")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )


@pytest.mark.skipif(
    shutil.which("jq") is None,
    reason="build.sh needs jq",
)
def test_build_script_installs_mcpb_from_the_lock_and_packs(tmp_path: Path) -> None:
    result = _run_build(tmp_path, npm_fail=False)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = (tmp_path / "npm.log").read_text().splitlines()
    assert len(calls) == 2, calls
    # Both installs are lock-only and run no install scripts.
    for call in calls:
        args = call.split("|", 1)[1]
        assert args.startswith("ci ") and "--ignore-scripts" in args, call
    assert "--omit=dev" in calls[0]
    assert "--omit=dev" not in calls[1]
    # The tools install runs in a temporary folder, not in the shipped stage.
    stage, tools = calls[0].split("|")[0], calls[1].split("|")[0]
    assert stage != tools
    assert str(_MCPB) not in tools
    mcpb_args = (tmp_path / "mcpb.log").read_text().split()
    assert mcpb_args[0] == "pack"
    assert mcpb_args[2] == str(tmp_path / "out" / "meho-claude-desktop-1.2.3.mcpb")
    assert Path(mcpb_args[2]).is_file()
    # Both temporary folders are gone after the build.
    assert not Path(stage).exists()
    assert not Path(tools).exists()


@pytest.mark.skipif(
    shutil.which("jq") is None,
    reason="build.sh needs jq",
)
def test_build_script_stops_when_an_install_fails(tmp_path: Path) -> None:
    result = _run_build(tmp_path, npm_fail=True)
    assert result.returncode != 0
    assert "EINTEGRITY" in result.stderr
    assert "npx must not run" not in result.stderr
    assert not (tmp_path / "mcpb.log").exists()
    assert list((tmp_path / "out").glob("*.mcpb")) == []
