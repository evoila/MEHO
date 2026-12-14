# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Unit tests for scripts/pre-pr.sh covering happy and failing paths."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "pre-pr.sh"
PRIVATE_CHECK = REPO_ROOT / "scripts" / "ci" / "check_private_names.py"


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )


def _write_exe(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _init_temp_repo(tmp_dir: Path) -> Path:
    repo = tmp_dir / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Author")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "scripts" / "ci").mkdir(parents=True)
    shutil.copy2(SCRIPT, repo / "scripts" / "pre-pr.sh")
    shutil.copy2(PRIVATE_CHECK, repo / "scripts" / "ci" / "check_private_names.py")
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    (repo / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-s", "-m", "chore: initial commit")
    _git(repo, "branch", "base-ref")
    return repo


def _run_pre_pr(
    repo: Path,
    *args: str,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "PRIVATE_NAME_LIST"}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["bash", str(repo / "scripts" / "pre-pr.sh"), *args],
        cwd=repo,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )


class PrePrScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = _init_temp_repo(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_help_unknown_flag_and_missing_base_arg(self) -> None:
        ok = _run_pre_pr(self.repo, "--help")
        self.assertEqual(ok.returncode, 0)
        self.assertIn("Usage:", ok.stdout)

        bad = _run_pre_pr(self.repo, "--nope")
        self.assertEqual(bad.returncode, 2)
        self.assertIn("unknown option", bad.stderr)

        missing = _run_pre_pr(self.repo, "--base")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("--base requires an argument", missing.stderr)

    def test_invalid_base_ref_fails_closed(self) -> None:
        res = _run_pre_pr(self.repo, "--base", "does-not-exist", "--skip-backend")
        self.assertEqual(res.returncode, 2)
        self.assertIn("base revision not found", res.stderr)

    def test_strict_base_fails_when_head_is_behind(self) -> None:
        _git(self.repo, "checkout", "-b", "feature")
        _git(self.repo, "checkout", "base-ref")
        (self.repo / "README.md").write_text("base moved\n", encoding="utf-8")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-s", "-m", "chore: advance base")
        _git(self.repo, "checkout", "feature")

        res = _run_pre_pr(
            self.repo, "--base", "base-ref", "--skip-backend", "--strict-base"
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("is behind base-ref", res.stderr)

    def test_clean_signed_commit_passes(self) -> None:
        (self.repo / "README.md").write_text("updated\n", encoding="utf-8")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-s", "-m", "docs: update readme")

        res = _run_pre_pr(
            self.repo, "--base", "base-ref", "--skip-backend", "--strict-base"
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PRE-PR PASS", res.stdout)

    def test_missing_dco_signoff_fails(self) -> None:
        (self.repo / "README.md").write_text("unsigned\n", encoding="utf-8")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-m", "docs: unsigned commit")

        res = _run_pre_pr(self.repo, "--base", "base-ref", "--skip-backend")
        self.assertEqual(res.returncode, 1)
        self.assertIn("missing DCO sign-off", res.stderr)

    def test_changelog_edit_rejected_unless_allowed(self) -> None:
        (self.repo / "CHANGELOG.md").write_text(
            "# Changelog\n- item\n", encoding="utf-8"
        )
        _git(self.repo, "add", "CHANGELOG.md")
        _git(self.repo, "commit", "-s", "-m", "docs: touch changelog")

        denied = _run_pre_pr(self.repo, "--base", "base-ref", "--skip-backend")
        self.assertEqual(denied.returncode, 1)
        self.assertIn("CHANGELOG.md must not be edited", denied.stderr)

        allowed = _run_pre_pr(
            self.repo, "--base", "base-ref", "--skip-backend", "--allow-changelog"
        )
        self.assertEqual(allowed.returncode, 0, allowed.stderr)

    def test_private_name_list_hit_and_empty_export_fail_without_echo(self) -> None:
        secret_marker = "secret-internal-token-98765"
        (self.repo / "README.md").write_text(
            f"leaked {secret_marker}\n", encoding="utf-8"
        )
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-s", "-m", "docs: add note")

        res = _run_pre_pr(
            self.repo,
            "--base",
            "base-ref",
            "--skip-backend",
            env_extra={"PRIVATE_NAME_LIST": secret_marker},
        )
        self.assertEqual(res.returncode, 1)
        self.assertNotIn(secret_marker, res.stdout)
        self.assertNotIn(secret_marker, res.stderr)

        empty_export = _run_pre_pr(
            self.repo,
            "--base",
            "base-ref",
            "--skip-backend",
            env_extra={"PRIVATE_NAME_LIST": ""},
        )
        self.assertNotEqual(empty_export.returncode, 0)

    def test_shellcheck_pass_and_fail_on_changed_shell_script(self) -> None:
        fake_bin = Path(self._tmp.name) / "fake-bin"
        log_file = Path(self._tmp.name) / "shellcheck.log"
        _write_exe(
            fake_bin / "shellcheck",
            f'#!/usr/bin/env bash\necho "$@" >> "{log_file}"\nexit "${{FAKE_SC_EXIT:-0}}"\n',
        )
        (self.repo / "scripts" / "sample.sh").write_text(
            "#!/usr/bin/env bash\necho ok\n", encoding="utf-8"
        )
        _git(self.repo, "add", "scripts/sample.sh")
        _git(self.repo, "commit", "-s", "-m", "chore: add sample script")

        path_env = f"{fake_bin}:{os.environ.get('PATH', '')}"
        ok = _run_pre_pr(
            self.repo,
            "--base",
            "base-ref",
            "--skip-backend",
            env_extra={"PATH": path_env, "FAKE_SC_EXIT": "0"},
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("-- scripts/sample.sh", log_file.read_text(encoding="utf-8"))

        fail = _run_pre_pr(
            self.repo,
            "--base",
            "base-ref",
            "--skip-backend",
            env_extra={"PATH": path_env, "FAKE_SC_EXIT": "1"},
        )
        self.assertEqual(fail.returncode, 1)

    def test_backend_changed_without_venv_or_uv_fails_closed(self) -> None:
        (self.repo / "backend" / "src").mkdir(parents=True)
        (self.repo / "backend" / "src" / "app.py").write_text(
            "x = 1\n", encoding="utf-8"
        )
        _git(self.repo, "add", "backend/src/app.py")
        _git(self.repo, "commit", "-s", "-m", "feat: add backend file")

        # Build a minimal PATH with standard POSIX tools + git/python3, but no uv.
        minimal_bin = Path(self._tmp.name) / "no-uv-bin"
        minimal_bin.mkdir()
        for tool in ("bash", "git", "grep", "sort", "python3", "mktemp", "tar", "rm"):
            found = shutil.which(tool)
            if found:
                (minimal_bin / tool).symlink_to(found)

        res = _run_pre_pr(
            self.repo,
            "--base",
            "base-ref",
            env_extra={"PATH": str(minimal_bin)},
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("neither backend/.venv nor uv is available", res.stderr)

    def test_backend_gates_run_ruff_mypy_migrations_with_main_and_snapshots(
        self,
    ) -> None:
        # Add base alembic dir + CI scripts + snapshot test on base-ref first
        (self.repo / "backend" / "alembic" / "versions").mkdir(parents=True)
        (self.repo / "backend" / "alembic" / "versions" / "0001_init.py").write_text(
            "revision = '0001'\n", encoding="utf-8"
        )
        (self.repo / "backend" / "src").mkdir(parents=True)
        (self.repo / "backend" / "tests").mkdir(parents=True)
        (
            self.repo / "backend" / "tests" / "test_mcp_tools_snapshot_drift.py"
        ).write_text("def test_ok(): pass\n", encoding="utf-8")
        (self.repo / "scripts" / "ci" / "check_migration_heads.py").write_text(
            "# stub\n", encoding="utf-8"
        )
        (self.repo / "scripts" / "ci" / "check_migration_compat.py").write_text(
            "# stub\n", encoding="utf-8"
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-s", "-m", "chore: add backend skeleton")
        _git(self.repo, "branch", "-f", "base-ref")

        # Now change backend/src/ on HEAD
        (self.repo / "backend" / "src" / "mod.py").write_text(
            "x = 2\n", encoding="utf-8"
        )
        _git(self.repo, "add", "backend/src/mod.py")
        _git(self.repo, "commit", "-s", "-m", "feat: update backend")

        # Wire fake backend/.venv/bin executables to record every call
        call_log = Path(self._tmp.name) / "backend-calls.log"
        venv_bin = self.repo / "backend" / ".venv" / "bin"
        for tool in ("python", "ruff", "mypy", "pytest"):
            _write_exe(
                venv_bin / tool,
                (
                    "#!/usr/bin/env bash\n"
                    f'echo "{tool}: $*" >> "{call_log}"\n'
                    f'if [ "${{FAIL_TOOL:-}}" = "{tool}" ]; then exit 1; fi\n'
                ),
            )

        ok = _run_pre_pr(self.repo, "--base", "base-ref")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("PRE-PR PASS", ok.stdout)
        calls = call_log.read_text(encoding="utf-8")
        self.assertIn("ruff: format --check src/ tests/", calls)
        self.assertIn("ruff: check src/ tests/", calls)
        self.assertIn("mypy: src/", calls)
        self.assertIn(
            "python: scripts/ci/check_migration_heads.py backend/alembic/versions --main ",
            calls,
        )
        self.assertIn("python: scripts/ci/check_migration_compat.py", calls)
        self.assertIn("pytest: tests/test_mcp_tools_snapshot_drift.py -q", calls)

        for failing_tool in ("ruff", "mypy", "python", "pytest"):
            fail = _run_pre_pr(
                self.repo,
                "--base",
                "base-ref",
                env_extra={"FAIL_TOOL": failing_tool},
            )
            self.assertEqual(
                fail.returncode,
                1,
                f"expected exit 1 when {failing_tool} fails",
            )


if __name__ == "__main__":
    unittest.main()
