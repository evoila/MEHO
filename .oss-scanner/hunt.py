#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Offline bug-hunt helper for AI seats (Claude, Codex, Gemini, ...).

Two commands:

``prompt``
    Prints the hunting brief for one slice of the code: the threat model
    in this folder, the paths to read, and the rules for a report. Any
    seat can take the same brief.

``verify``
    Reads a findings file from a seat and keeps only the findings whose
    pytest reproducer fails, offline, every time it runs. A finding with
    no reproducer, a reproducer that passes, or a reproducer that breaks
    for another reason (import error, timeout, a flaky result) is
    rejected. Before any run, the sandbox must prove that it has no
    network; when it cannot, nothing is verified.

Sandboxes for ``verify``:

``docker``
    ``docker run --network none`` on the image built from
    ``.oss-scanner/Dockerfile``. The image holds the code under test
    at ``/src``; only the reproducer file goes in, read-only.
``bwrap``
    bubblewrap on this machine: no network, a read-only view of the
    file system, a fresh ``/tmp``. Uses ``backend/.venv``.
``here``
    No wrapper, for a seat that already runs inside the offline image.
    The network check still runs.

Findings file (JSON)::

    {"findings": [{"id": "self-approval", "title": "...",
                   "promise": "3", "severity": "critical",
                   "reproducer": "backend/tests/test_hunt_self_approval.py"}]}

A reproducer asserts the promised safe behaviour, so it fails while the
bug exists and passes after the fix. Exit codes: 0 the run finished
(read the verdicts), 1 the findings file or a slice is wrong, 2 the
sandbox is not offline or does not start.

This is a maintainer tool, not part of the product.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_THREAT_MODEL = _HERE / "threat_model.md"
_IMAGE_SRC = "/src"
_OUT = "/hunt-out"
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_REPRODUCER_RE = re.compile(r"^backend/tests/(?:[a-z0-9_]+/)*test_[a-z0-9_]+\.py$")
_EXCERPT = 2000

# Exit 0 only when a connection could be opened: the sandbox has network.
_NETWORK_PROBE = """
import socket, sys
for addr in (("1.1.1.1", 53), ("8.8.8.8", 53), ("2606:4700:4700::1111", 53)):
    try:
        socket.create_connection(addr, timeout=3).close()
    except OSError:
        continue
    sys.exit(0)
try:
    socket.getaddrinfo("example.com", 443)
except OSError:
    sys.exit(3)
sys.exit(0)
"""


class HuntError(Exception):
    """A wrong findings file, slice or sandbox; the run stops."""

    def __init__(self, message: str, code: int) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Sandbox:
    kind: str
    repo: Path
    python: str
    image: str

    def argv(self, inner: list[str], out_dir: Path, reproducer: str | None) -> list[str]:
        """The full command that runs ``inner`` with no network."""
        if self.kind == "docker":
            mounts = ["-v", f"{out_dir}:{_OUT}"]
            if reproducer:
                mounts += ["-v", f"{self.repo / reproducer}:{_IMAGE_SRC}/{reproducer}:ro"]
            return [
                "docker", "run", "--rm", "--network", "none",
                *mounts, "-w", f"{_IMAGE_SRC}/backend", self.image, *inner,
            ]  # fmt: skip
        if self.kind == "bwrap":
            return [
                "bwrap", "--unshare-net", "--unshare-pid", "--die-with-parent",
                "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                "--tmpfs", "/tmp", "--bind", str(out_dir), str(out_dir),
                "--chdir", str(self.repo / "backend"), *inner,
            ]  # fmt: skip
        return inner

    def out_path(self, out_dir: Path) -> str:
        """Where the sandboxed command writes into ``out_dir``."""
        return _OUT if self.kind == "docker" else str(out_dir)

    def python_bin(self) -> str:
        return "python" if self.kind == "docker" else self.python


def build_prompt(repo: Path, slices: list[str]) -> str:
    """The hunting brief for ``slices`` (paths relative to the repo)."""
    if not slices:
        raise HuntError("give at least one --slice", 1)
    for item in slices:
        path = (repo / item).resolve()
        if not path.is_relative_to(repo.resolve()) or not path.exists():
            raise HuntError(f"slice not found in the repository: {item}", 1)
    threat_model = _THREAT_MODEL.read_text(encoding="utf-8")
    listed = "\n".join(f"- {item}" for item in slices)
    return f"""You hunt for security bugs in MEHO, offline. There is no network.

Read only this slice of the code:
{listed}

Rules:
- Report a finding only when it breaks a promise in the threat model below.
- Every finding needs a pytest reproducer: a new file
  backend/tests/test_hunt_<id>.py. It asserts the safe behaviour that the
  promise names, so it FAILS while the bug exists and passes after a fix.
  Use the in-process app and the helpers named in "How to exercise it".
- A finding without a reproducer that fails is dropped. Do not report
  guesses, style points or missing hardening.
- Never put a real secret, host name or e-mail address in a reproducer.
- Write the findings to findings.json in this form (ids: lower case,
  digits, - and _):
  {{"findings": [{{"id": "<id>", "title": "<one line>", "promise": "<number>",
    "severity": "critical|high|medium|low",
    "reproducer": "backend/tests/test_hunt_<id>.py"}}]}}
- Then run: python .oss-scanner/hunt.py verify findings.json
  Only the findings it marks "verified" count.

{threat_model}"""


def load_findings(path: Path) -> list[dict[str, object]]:
    """Read and check the findings file; a wrong shape stops the run."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HuntError(f"cannot read findings file {path}: {exc}", 1) from exc
    findings = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(findings, list):
        raise HuntError('findings file needs a "findings" list', 1)
    seen: set[str] = set()
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise HuntError(f"finding {index} is not an object", 1)
        fid = finding.get("id")
        if not isinstance(fid, str) or not _ID_RE.match(fid):
            raise HuntError(f"finding {index} has no valid id", 1)
        if fid in seen:
            raise HuntError(f"finding id used twice: {fid}", 1)
        seen.add(fid)
    return findings


def check_reproducer(repo: Path, value: object) -> str | None:
    """The reason the reproducer path cannot run, or ``None`` when it can."""
    if value is None or value == "":
        return "no reproducer"
    if not isinstance(value, str) or not _REPRODUCER_RE.match(value):
        return "reproducer must be a backend/tests/test_*.py path"
    path = repo / value
    if path.is_symlink() or not path.is_file():
        return "reproducer file not found"
    return None


def ensure_offline(sandbox: Sandbox, out_dir: Path) -> None:
    """Stop unless the sandbox starts and cannot reach the network."""
    argv = sandbox.argv([sandbox.python_bin(), "-I", "-c", _NETWORK_PROBE], out_dir, None)
    try:
        result = subprocess.run(
            argv, env=_base_env(), capture_output=True, timeout=120, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HuntError(f"sandbox did not start: {exc}", 2) from exc
    if result.returncode == 0:
        raise HuntError("sandbox has network access; nothing verified", 2)
    if result.returncode != 3:
        err = result.stderr.decode(errors="replace")[-500:]
        raise HuntError(f"sandbox network check failed: {err}", 2)


def _read_junit(path: Path) -> tuple[int, int, int, str]:
    """Tests, failures, errors and the first failure text from a JUnit file."""
    root = ET.parse(path).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    tests = sum(int(s.get("tests", "0")) for s in suites)
    failures = sum(int(s.get("failures", "0")) for s in suites)
    errors = sum(int(s.get("errors", "0")) for s in suites)
    first = next(root.iter("failure"), None)
    text = "" if first is None else (first.get("message") or first.text or "")
    return tests, failures, errors, text[:_EXCERPT]


def run_once(sandbox: Sandbox, reproducer: str, out_dir: Path, timeout: int) -> tuple[bool, str]:
    """Run the reproducer once: (it failed on an assertion, detail)."""
    junit = out_dir / "junit.xml"
    junit.unlink(missing_ok=True)
    inner = [
        sandbox.python_bin(), "-m", "pytest", "-p", "no:cacheprovider", "-p", "no:randomly",
        "-q", "-o", "addopts=", f"--junitxml={sandbox.out_path(out_dir)}/junit.xml",
        reproducer.removeprefix("backend/"),
    ]  # fmt: skip
    argv = sandbox.argv(inner, out_dir, reproducer)
    cwd = sandbox.repo / "backend" if sandbox.kind == "here" else None
    try:
        result = subprocess.run(
            argv, cwd=cwd, env=_base_env(), capture_output=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return False, f"reproducer ran longer than {timeout} s"
    except OSError as exc:
        return False, f"reproducer did not start: {exc}"
    if result.returncode == 0:
        return False, "reproducer passes, so it shows no bug"
    if result.returncode != 1:
        tail = result.stdout.decode(errors="replace")[-_EXCERPT:]
        return False, f"reproducer did not run cleanly (pytest exit {result.returncode}): {tail}"
    try:
        tests, failures, errors, text = _read_junit(junit)
    except (OSError, ET.ParseError, ValueError) as exc:
        return False, f"no readable test report: {exc}"
    if errors or not tests or not failures:
        return False, f"reproducer had {errors} errors and {failures} failures in {tests} tests"
    return True, text


def _base_env() -> dict[str, str]:
    """A small, fixed environment, so no token or key of the caller gets in."""
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "DOCKER_HOST", "MEHO_REDACTION_SPACY_MODEL")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["MEHO_SKIP_SPEC_INGEST_TESTS"] = "1"
    return env


def verify(
    sandbox: Sandbox, findings: list[dict[str, object]], runs: int, timeout: int
) -> dict[str, list[dict[str, object]]]:
    """Split the findings into verified and rejected, with a reason each."""
    verified: list[dict[str, object]] = []
    rejected: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="meho-hunt-") as tmp:
        out_dir = Path(tmp)
        ensure_offline(sandbox, out_dir)
        for finding in findings:
            reason = check_reproducer(sandbox.repo, finding.get("reproducer"))
            detail = ""
            if reason is None:
                for _ in range(runs):
                    ok, detail = run_once(sandbox, str(finding["reproducer"]), out_dir, timeout)
                    if not ok:
                        reason = detail
                        break
            if reason is None:
                verified.append({**finding, "status": "verified", "failure": detail})
            else:
                rejected.append({**finding, "status": "rejected", "reason": reason})
    return {"verified": verified, "rejected": rejected}


def _sandbox_from(args: argparse.Namespace) -> Sandbox:
    repo = Path(args.repo).resolve()
    if args.sandbox == "bwrap" and shutil.which("bwrap") is None:
        raise HuntError("bwrap is not installed", 2)
    if args.sandbox == "docker" and shutil.which("docker") is None:
        raise HuntError("docker is not installed", 2)
    python = args.python or str(repo / "backend" / ".venv" / "bin" / "python")
    return Sandbox(kind=args.sandbox, repo=repo, python=python, image=args.image)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=str(_HERE.parent), help="repository root")
    sub = parser.add_subparsers(dest="command", required=True)
    p_prompt = sub.add_parser("prompt", help="print the hunting brief for a slice")
    p_prompt.add_argument("--slice", action="append", default=[], dest="slices")
    p_verify = sub.add_parser("verify", help="keep only findings with a failing reproducer")
    p_verify.add_argument("findings")
    p_verify.add_argument("--sandbox", choices=("docker", "bwrap", "here"), default="here")
    p_verify.add_argument("--image", default="meho-oss-scan")
    p_verify.add_argument("--python", help="Python with pytest (default: backend/.venv)")
    p_verify.add_argument("--runs", type=int, default=2, help="each run must fail")
    p_verify.add_argument("--timeout", type=int, default=600, help="seconds per run")
    p_verify.add_argument("--out", help="write the verdicts here as JSON")
    args = parser.parse_args(argv)
    try:
        if args.command == "prompt":
            print(build_prompt(Path(args.repo), args.slices))
            return 0
        if args.runs < 1 or args.timeout < 1:
            raise HuntError("--runs and --timeout must be at least 1", 1)
        findings = load_findings(Path(args.findings))
        result = verify(_sandbox_from(args), findings, args.runs, args.timeout)
    except HuntError as exc:
        print(f"hunt: {exc}", file=sys.stderr)
        return exc.code
    text = json.dumps(result, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    print(
        f"hunt: {len(result['verified'])} verified, {len(result['rejected'])} rejected",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
