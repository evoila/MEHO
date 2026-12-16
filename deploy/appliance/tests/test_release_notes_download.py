#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of release-notes-download.sh, run with a stand-in gh that keeps the
release notes in a file."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

APPLIANCE = Path(__file__).resolve().parents[1]
SCRIPT = APPLIANCE / "release-notes-download.sh"
WORKFLOWS = APPLIANCE.parents[1] / ".github" / "workflows"

STUB_GH = """#!/usr/bin/env bash
case "$1 $2" in
  "release view") cat "$NOTES" ;;
  "release edit") while [[ $1 != --notes-file ]]; do shift; done; cp "$2" "$NOTES" ;;
  *) exit 3 ;;
esac
"""


class ReleaseNotesDownloadTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "bin").mkdir()
        gh = self.tmp / "bin" / "gh"
        gh.write_text(STUB_GH)
        gh.chmod(0o755)
        self.notes = self.tmp / "notes"
        self.notes.write_text("**A release.**\n")

    def run_script(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}",
            "NOTES": str(self.notes),
            "GITHUB_REPOSITORY": "evoila/meho",
        }
        return subprocess.run(
            ["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, check=False, timeout=30
        )

    def test_form_1_adds_the_bucket_links_once(self) -> None:
        for _ in range(2):
            self.assertEqual(0, self.run_script("v0.50.1", "form-1", "some-bucket").returncode)
        notes = self.notes.read_text()
        self.assertTrue(notes.startswith("**A release.**\n"))
        self.assertEqual(1, notes.count("<!-- meho-download:form-1 -->"))
        base = "https://storage.googleapis.com/some-bucket/0.50.1/"
        for name in (
            "meho-appliance-0.50.1.ova",
            "meho-appliance-0.50.1-os-packages.tar",
            "SHA256SUMS",
            "SHA256SUMS.cosign.bundle",
        ):
            self.assertIn(f"]({base}{name})", notes)

    def test_form_2_adds_the_release_links_next_to_form_1(self) -> None:
        self.run_script("v0.50.1", "form-1", "some-bucket")
        self.assertEqual(0, self.run_script("v0.50.1", "form-2").returncode)
        notes = self.notes.read_text()
        self.assertIn("<!-- meho-download:form-1 -->", notes)
        self.assertIn(
            "](https://github.com/evoila/meho/releases/download/v0.50.1/meho-linux-0.50.1-amd64.tar)", notes
        )

    def test_wrong_usage_is_exit_2_and_changes_nothing(self) -> None:
        for args in (("v0.50.1", "form-1"), ("v0.50.1", "form-2", "x"), ("v0.50.1", "form-3")):
            self.assertEqual(2, self.run_script(*args).returncode, args)
        self.assertEqual("**A release.**\n", self.notes.read_text())

    def test_the_workflows_run_it_after_the_files_are_there(self) -> None:
        build = (WORKFLOWS / "appliance-build.yml").read_text()
        self.assertLess(
            build.index("deploy/appliance/upload-release.sh"),
            build.index('release-notes-download.sh "${TAG}" form-1 "${MEHO_RELEASE_BUCKET}"'),
        )
        linux = (WORKFLOWS / "linux-download.yml").read_text()
        self.assertLess(
            linux.index("- name: Attach the download to the release"),
            linux.index('release-notes-download.sh "${TAG}" form-2'),
        )


if __name__ == "__main__":
    unittest.main()
