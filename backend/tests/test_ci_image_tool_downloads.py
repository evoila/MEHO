# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The image workflow downloads its scan and SBOM tools with retries.

Two actions in ``.github/workflows/image.yml`` downloaded a tool with one
try: ``anchore/sbom-action`` (Syft) and ``aquasecurity/trivy-action``
(trivy). One error answer from the release site then made the run of main
red. Now a step of our own downloads each tool first, with three tries and
a sha256 check, at the version pinned in ``scripts/ci/tool-versions.env``:

* Syft goes into the runner's tool cache, where ``anchore/sbom-action``
  looks first for the version in its ``syft-version`` input.
* trivy goes on the PATH, and ``trivy-action`` runs with
  ``skip-setup-trivy``.

A failed download or a failed SBOM step still fails the run.
"""

from __future__ import annotations

import io
import os
import re
import subprocess
import tarfile
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[2]
_IMAGE_WORKFLOW = _REPO / ".github" / "workflows" / "image.yml"
_TOOL_VERSIONS = _REPO / "scripts" / "ci" / "tool-versions.env"
_PUSH_ONLY = "github.event_name != 'pull_request'"


def _job() -> dict[str, Any]:
    workflow = cast("dict[str, Any]", yaml.safe_load(_IMAGE_WORKFLOW.read_text(encoding="utf-8")))
    return cast("dict[str, Any]", workflow["jobs"]["build"])


def _steps() -> list[dict[str, Any]]:
    return cast("list[dict[str, Any]]", _job()["steps"])


def _index(steps: list[dict[str, Any]], *, uses: str = "", step_id: str = "") -> int:
    for i, step in enumerate(steps):
        if uses and str(step.get("uses", "")).startswith(uses + "@"):
            return i
        if step_id and step.get("id") == step_id:
            return i
    raise AssertionError(f"no step with uses={uses!r} id={step_id!r} in image.yml")


def _pins() -> dict[str, str]:
    pins: dict[str, str] = {}
    for line in _TOOL_VERSIONS.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            pins[key] = value
    return pins


@pytest.mark.parametrize("tool", ["SYFT", "TRIVY"])
def test_the_tool_is_pinned_with_a_sha256(tool: str) -> None:
    pins = _pins()
    assert re.fullmatch(r"v\d+\.\d+\.\d+", pins[f"{tool}_VER"])
    assert re.fullmatch(r"[0-9a-f]{64}", pins[f"{tool}_SHA"])


def test_the_sbom_step_uses_the_syft_of_our_own_install_step() -> None:
    steps = _steps()
    sbom = steps[_index(steps, uses="anchore/sbom-action")]
    install = _index(steps, step_id="syft")
    assert install < _index(steps, uses="anchore/sbom-action")
    assert sbom["with"]["syft-version"] == "${{ steps.syft.outputs.version }}"
    # The whole job is push-only; the two steps run under the same condition.
    assert _job()["if"] == _PUSH_ONLY
    assert steps[install].get("if") == sbom.get("if")

    script = steps[install]["run"]
    assert "scripts/ci/fetch_with_retry.sh" in script
    assert '"${SYFT_SHA}"' in script
    assert "set -euo pipefail" in script
    assert 'echo "version=${SYFT_VER}" >> "${GITHUB_OUTPUT}"' in script


def test_the_scan_step_uses_the_trivy_of_our_own_install_step() -> None:
    steps = _steps()
    scan_index = _index(steps, uses="aquasecurity/trivy-action")
    scan = steps[scan_index]
    assert scan["with"]["skip-setup-trivy"] is True

    install = steps[scan_index - 1]
    assert _job()["if"] == _PUSH_ONLY
    assert install.get("if") == scan.get("if")
    assert "scripts/ci/install_tool.sh" in install["run"]
    assert '"${TRIVY_SHA}"' in install["run"]


@pytest.mark.parametrize("uses", ["anchore/sbom-action", "aquasecurity/trivy-action"])
def test_a_failed_tool_step_fails_the_run(uses: str) -> None:
    steps = _steps()
    index = _index(steps, uses=uses)
    for step in (steps[index - 1], steps[index]):
        assert "continue-on-error" not in step, step["name"]


def _syft_tarball() -> bytes:
    body = b'#!/bin/sh\necho "syft stand-in $*"\n'
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo("syft")
        info.size = len(body)
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(body))
    return buffer.getvalue()


def _run_syft_step(
    tmp_path: Path, *, fetch_ok: bool, arch: str = "X64"
) -> subprocess.CompletedProcess[str]:
    """Run the lines of the Syft install step with a stand-in download script."""
    workspace = tmp_path / "workspace"
    ci = workspace / "scripts" / "ci"
    ci.mkdir(parents=True)
    (ci / "tool-versions.env").write_text("SYFT_VER=v1.2.3\nSYFT_SHA=" + "a" * 64 + "\n")
    tarball = tmp_path / "syft.tar.gz"
    tarball.write_bytes(_syft_tarball())
    fetch = ci / "fetch_with_retry.sh"
    download = f'cp "{tarball}" "$2"\n' if fetch_ok else "echo 'Download failed.' >&2\nexit 1\n"
    fetch.write_text(
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "{tmp_path}/fetch-args"\n{download}'
    )
    fetch.chmod(0o755)
    steps = _steps()
    script = steps[_index(steps, step_id="syft")]["run"]
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_WORKSPACE": str(workspace),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "RUNNER_TOOL_CACHE": str(tmp_path / "toolcache"),
        "RUNNER_ARCH": arch,
    }
    return subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False, env=env
    )


def test_the_syft_step_fills_the_tool_cache_the_action_reads(tmp_path: Path) -> None:
    result = _run_syft_step(tmp_path, fetch_ok=True)
    assert result.returncode == 0, result.stdout + result.stderr

    # @actions/tool-cache find("syft", "v1.2.3") reads <cache>/syft/1.2.3/<os.arch()>
    # and needs the marker file next to it; os.arch() is "x64" on an X64 runner.
    folder = tmp_path / "toolcache" / "syft" / "1.2.3" / "x64"
    assert (folder / "syft").stat().st_mode & 0o111
    assert (tmp_path / "toolcache" / "syft" / "1.2.3" / "x64.complete").is_file()
    assert "syft stand-in version" in result.stdout
    assert (tmp_path / "output").read_text() == "version=v1.2.3\n"

    args = (tmp_path / "fetch-args").read_text().splitlines()
    assert (
        args[0]
        == "https://github.com/anchore/syft/releases/download/v1.2.3/syft_1.2.3_linux_amd64.tar.gz"
    )
    assert args[2] == "a" * 64


def test_the_syft_step_fails_when_the_download_fails(tmp_path: Path) -> None:
    result = _run_syft_step(tmp_path, fetch_ok=False)
    assert result.returncode != 0
    assert not (tmp_path / "toolcache" / "syft" / "1.2.3" / "x64.complete").exists()
    assert not (tmp_path / "output").exists()


def test_the_syft_step_fails_on_a_runner_that_is_not_x64(tmp_path: Path) -> None:
    result = _run_syft_step(tmp_path, fetch_ok=True, arch="ARM64")
    assert result.returncode != 0
    assert "This runner is ARM64" in result.stderr
    assert not (tmp_path / "toolcache").exists()
