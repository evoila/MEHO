#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of the connector package check of the update: an update whose
download does not have a connector package of the install stops before any
change, unless the person gives --confirm-connector-removal. Only the
package names count, not the versions.

The install record lists the packages of the install (connector_packages,
from the VERSION file of its download). The fake download of
UpdateTestCase is a public download; a test adds a CONNECTOR_PACKAGES line
to its VERSION file to make it a download with an overlay image.
"""

from __future__ import annotations

import json
import re
import shlex
import unittest

from harness import InstallTestCase
from update_harness import INSTALL_RECORD, UpdateTestCase, run_update_lib

FLAG = "--confirm-connector-removal"
VMWARE = "vmware-connectors 0.3.0"
NSX = "nsx-connectors 1.2.0"
PROMPT = "Did you take a VM snapshot or a backup of this machine? Type yes to go on: "
STOP = "This download does not have these connector packages of the install: "
FIX = (
    "Fix: use the download that has these connector packages. To update without them, run"
    " install.sh again with --confirm-connector-removal."
)
RESULT_LINE = "  Connector packages:    removed "
EMPTY_RECORD_LINE = '  "connector_packages": "",\n'
RECORD_STOP = (
    "The install record /etc/meho/install.json does not list the connector packages in the"
    " form that install.sh writes, so install.sh cannot check whether this download has the"
    " connector packages of the install. Nothing was changed."
)


class ConnectorPackagesTestCase(UpdateTestCase):
    def installed_packages(self, packages: str) -> None:
        """The install record lists these packages, as install.sh writes
        it after an install from a download with an overlay image."""
        record = self.machine.host_path(INSTALL_RECORD)
        text = record.read_text()
        self.assertIn(EMPTY_RECORD_LINE, text)
        record.write_text(
            text.replace(EMPTY_RECORD_LINE, f'  "connector_packages": "{packages}",\n')
        )

    def download_packages(self, packages: str) -> None:
        """The download has an overlay image with these packages."""
        version = self.machine.download / "VERSION"
        version.write_text(version.read_text() + f"CONNECTOR_PACKAGES={packages}\n")

    def recorded_packages(self) -> str:
        record = json.loads(self.host_text(INSTALL_RECORD))
        packages = record["connector_packages"]
        assert isinstance(packages, str)
        return packages


class KeptPackagesTests(ConnectorPackagesTestCase):
    """Updates that keep or add packages run as before."""

    def test_public_to_public_runs(self) -> None:
        result = self.machine.run("--confirm-backup")

        self.assert_succeeds(result)
        self.assertIn(
            "[ok]   no connector packages are installed, so the update removes none",
            result.stdout,
        )
        self.assertNotIn(RESULT_LINE, result.stdout)
        self.assertEqual("", self.recorded_packages())

    def test_the_same_packages_run(self) -> None:
        self.installed_packages(f"{VMWARE}, {NSX}")
        self.download_packages(f"{NSX}, {VMWARE}")

        result = self.machine.run("--confirm-backup")

        self.assert_succeeds(result)
        self.assertIn(
            f"[ok]   this download has every connector package of the install. Installed:"
            f" {VMWARE}, {NSX}. In this download: {NSX}, {VMWARE}.",
            result.stdout,
        )
        self.assertNotIn(RESULT_LINE, result.stdout)

    def test_newer_versions_of_the_same_packages_run(self) -> None:
        self.installed_packages(f"{VMWARE}, {NSX}")
        self.download_packages("vmware-connectors 0.4.0, nsx-connectors 2.0.0")

        result = self.machine.run("--confirm-backup")

        self.assert_succeeds(result)
        self.assertEqual("vmware-connectors 0.4.0, nsx-connectors 2.0.0", self.recorded_packages())
        self.assertNotIn(RESULT_LINE, result.stdout)

    def test_more_packages_run(self) -> None:
        self.installed_packages(VMWARE)
        self.download_packages(f"{VMWARE}, {NSX}")

        self.assert_succeeds(self.machine.run("--confirm-backup"))

        self.assertEqual(f"{VMWARE}, {NSX}", self.recorded_packages())

    def test_the_flag_changes_nothing_when_no_package_goes_away(self) -> None:
        self.installed_packages(VMWARE)
        self.download_packages("vmware-connectors 0.4.0")

        result = self.machine.run("--confirm-backup", FLAG)

        self.assert_succeeds(result)
        self.assertIn("this download has every connector package of the install.", result.stdout)
        self.assertNotIn(RESULT_LINE, result.stdout)

    def test_the_key_name_as_a_value_of_another_key_runs(self) -> None:
        # USER_NAME_RE accepts these admin users. Only the key counts, not
        # the same word in a value.
        record = self.machine.host_path(INSTALL_RECORD)
        original = record.read_text()
        for user in ("connector_packages", "connector_packages@example.com"):
            with self.subTest(user=user):
                text, count = re.subn(
                    r'^    "admin_user": "[^"]*",$',
                    f'    "admin_user": "{user}",',
                    original,
                    flags=re.MULTILINE,
                )
                self.assertEqual(1, count)
                record.write_text(text)

                result = self.machine.run("--confirm-backup")

                self.assert_succeeds(result)
                self.assertIn(
                    "no connector packages are installed, so the update removes none",
                    result.stdout,
                )
                record.write_text(original)

    def test_a_record_of_an_older_install_sh_without_the_line_runs(self) -> None:
        record = self.machine.host_path(INSTALL_RECORD)
        record.write_text(record.read_text().replace(EMPTY_RECORD_LINE, ""))
        self.assertNotIn("connector_packages", record.read_text())

        result = self.machine.run("--confirm-backup")

        self.assert_succeeds(result)
        self.assertIn(
            "[note] the install record does not list the connector packages, because an older"
            " install.sh wrote it. So install.sh cannot check whether this download has the"
            " connector packages of the install. When this MEHO has evoila's connector"
            " packages, use the download that has them.\n",
            result.stdout,
        )
        self.assertEqual("", self.recorded_packages())


class RemovedPackagesTests(ConnectorPackagesTestCase):
    """Updates that would remove a package stop, unless the person confirms."""

    def test_overlay_to_public_stops_before_any_change(self) -> None:
        self.installed_packages(f"{VMWARE}, {NSX}")
        before = self.snapshot()

        result = self.machine.run("--confirm-backup")

        self.assert_stopped_before_any_change(
            result,
            before,
            f"{STOP}{VMWARE}, {NSX}. The update would remove them from MEHO, and their operations"
            " would be hidden until the packages are installed again. Nothing was changed.",
            FIX,
        )
        self.assertNotIn("== Update step 2", result.stdout)

    def test_the_stop_comes_before_the_backup_question(self) -> None:
        self.installed_packages(VMWARE)
        before = self.snapshot()

        result = self.machine.run(terminal_input="yes\n")

        self.assert_stopped_before_any_change(result, before, f"{STOP}{VMWARE}.")
        self.assertNotIn(PROMPT, result.stdout)
        self.assertNotIn("== Update step 2", result.stdout)

    def test_fewer_packages_stop_and_name_only_the_missing_one(self) -> None:
        self.installed_packages(f"{VMWARE}, {NSX}")
        self.download_packages("vmware-connectors 0.4.0")
        before = self.snapshot()

        line = self.assert_stopped_before_any_change(
            self.machine.run("--confirm-backup"), before, f"{STOP}{NSX}. The update would"
        )

        self.assertNotIn("vmware-connectors", line)

    def test_another_package_does_not_replace_a_missing_one(self) -> None:
        self.installed_packages(VMWARE)
        self.download_packages(NSX)
        before = self.snapshot()

        self.assert_stopped_before_any_change(
            self.machine.run("--confirm-backup"), before, f"{STOP}{VMWARE}."
        )

    def test_with_the_flag_the_update_runs_and_names_the_removed_packages(self) -> None:
        self.installed_packages(f"{VMWARE}, {NSX}")

        result = self.machine.run("--confirm-backup", FLAG)

        self.assert_succeeds(result)
        self.assertIn(
            f"[ok]   --confirm-connector-removal: the update removes the connector packages"
            f" {VMWARE}, {NSX}",
            result.stdout,
        )
        self.assertIn(
            f"{RESULT_LINE}{VMWARE}, {NSX} (--confirm-connector-removal). Their operations are"
            " hidden until the packages are installed again.\n",
            result.stdout,
        )
        self.assertIn("helm upgrade --install meho", self.machine.calls())
        # The record lists the packages of the new download, so the console
        # banner and meho-host check show the new state.
        self.assertEqual("", self.recorded_packages())

    def test_a_record_written_by_an_update_stops_the_next_update(self) -> None:
        self.download_packages(VMWARE)
        self.assert_succeeds(self.machine.run("--confirm-backup"))
        self.assertEqual(VMWARE, self.recorded_packages())
        self.machine.set_download_version("0.38.0")
        self.machine.answer("calls.log", "")
        before = self.snapshot()

        self.assert_stopped_before_any_change(
            self.machine.run("--confirm-backup"), before, f"{STOP}{VMWARE}."
        )

    def test_a_record_value_that_install_sh_cannot_read_stops(self) -> None:
        for value in ("vmware-connectors", "vmware-connectors 0.3.0,nsx 1.0", 'a"b 1.0'):
            with self.subTest(value=value):
                record = self.machine.host_path(INSTALL_RECORD)
                original = record.read_text()
                self.installed_packages(value)
                before = self.snapshot()

                self.assert_stopped_before_any_change(
                    self.machine.run("--confirm-backup", FLAG),
                    before,
                    RECORD_STOP,
                    "Fix: run 'meho-host support-bundle' and send the file to support.",
                )
                record.write_text(original)

    def test_a_record_line_in_another_layout_stops(self) -> None:
        # Valid JSON with the package in it, but not the one line that
        # render_install_record writes. It is no record of an older
        # install.sh, and no record without packages, so the check must
        # not pass.
        layouts = {
            "no space after the colon": '  "connector_packages":"vmware-connectors 0.3.0",\n',
            "a space before the colon": '  "connector_packages" : "vmware-connectors 0.3.0",\n',
            "a tab after the colon": '  "connector_packages":\t"vmware-connectors 0.3.0",\n',
            "a line break before the colon": (
                '  "connector_packages"\n  : "vmware-connectors 0.3.0",\n'
            ),
            "a line break after the colon": (
                '  "connector_packages": \n  "vmware-connectors 0.3.0",\n'
            ),
            "a second line with the key": (
                '  "connector_packages": "vmware-connectors 0.3.0",\n'
                '  "connector_packages": "",\n'
            ),
        }
        record = self.machine.host_path(INSTALL_RECORD)
        original = record.read_text()
        for layout, line in layouts.items():
            for args in (("--confirm-backup",), ("--confirm-backup", FLAG)):
                with self.subTest(layout=layout, args=args):
                    record.write_text(original.replace(EMPTY_RECORD_LINE, line))
                    json.loads(record.read_text())
                    before = self.snapshot()

                    result = self.machine.run(*args)

                    self.assert_stopped_before_any_change(result, before, RECORD_STOP)
                    self.assertNotIn("an older install.sh wrote it", result.stdout)
                    self.assertNotIn("no connector packages are installed", result.stdout)
                    record.write_text(original)

    def test_a_key_only_in_the_options_stops(self) -> None:
        record = self.machine.host_path(INSTALL_RECORD)
        original = record.read_text()
        moved = original.replace(EMPTY_RECORD_LINE, "").replace(
            '  "options": {\n',
            '  "options": {\n    "connector_packages": "vmware-connectors 0.3.0",\n',
        )
        self.assertIn('    "connector_packages": ', moved)
        record.write_text(moved)
        json.loads(record.read_text())
        before = self.snapshot()

        result = self.machine.run("--confirm-backup")

        self.assert_stopped_before_any_change(result, before, RECORD_STOP)
        self.assertNotIn("an older install.sh wrote it", result.stdout)


class RecordReadTests(InstallTestCase):
    """check_connector_removal on its own, with no install."""

    def write_record(self, meho_version: str) -> None:
        """A record in the layout of render_install_record, without the
        connector_packages line."""
        record = self.machine.host_path(INSTALL_RECORD)
        record.parent.mkdir(parents=True, exist_ok=True)
        record.write_text(
            "{\n"
            f'  "meho_version": "{meho_version}",\n'
            '  "chart_version": "0.1.0",\n'
            '  "installed_at": "2026-12-01T10:00:00Z",\n'
            '  "options": {\n'
            '    "from_disk": false\n'
            "  }\n"
            "}\n"
        )

    def test_a_record_that_grep_cannot_read_stops(self) -> None:
        # RECORD has no key, and the record file is not there: grep exits 2.
        result = run_update_lib(self.machine, "RECORD=()\ncheck_connector_removal 1\n")

        self.assert_fails_once(result, RECORD_STOP)
        self.assertNotIn("[note]", result.stdout)

    def test_a_record_of_meho_0_50_or_newer_without_the_line_stops(self) -> None:
        # install.sh writes the line since MEHO 0.50.0, so such a record
        # was changed after the install. The version decides, not the
        # missing key.
        for version in ("0.50.0", "0.51.0-rc.1", "1.0.0"):
            with self.subTest(version=version):
                self.write_record(version)

                result = run_update_lib(
                    self.machine, "read_install_record\ncheck_connector_removal 1\n"
                )

                self.assert_fails_once(result, RECORD_STOP)
                self.assertNotIn("[note]", result.stdout)

    def test_a_record_older_than_meho_0_50_without_the_line_gets_the_note(self) -> None:
        for version in ("0.49.0", "0.50.0-rc.1"):
            with self.subTest(version=version):
                self.write_record(version)

                result = run_update_lib(
                    self.machine, "read_install_record\ncheck_connector_removal 0\n"
                )

                self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertIn("because an older install.sh wrote it", result.stdout)


class FlagUsageTests(InstallTestCase):
    """The flag on a machine without MEHO."""

    def test_the_flag_stops_a_first_install(self) -> None:
        self.assert_fails_once(
            self.machine.run(FLAG),
            "MEHO is not installed on this machine, so there is nothing to update."
            " --confirm-backup, --confirm-connector-removal and --os-packages are only for an"
            " update.",
            "for a first install, leave them out.",
        )
        self.assertEqual([], self.written_files())

    def test_the_flag_with_from_disk_is_wrong_usage(self) -> None:
        self.assert_usage_error(
            self.machine.run("--from-disk", FLAG),
            "--from-disk installs the core again and updates nothing, so --confirm-backup,"
            " --confirm-connector-removal and --os-packages have no effect.",
        )
        self.assertEqual("", self.machine.calls())

    def test_the_flag_takes_no_value(self) -> None:
        self.assert_usage_error(self.machine.run(f"{FLAG}=yes"), f"unknown option: {FLAG}")


class RemovedListTests(InstallTestCase):
    """removed_connector_packages compares the names as Python compares
    package names (PEP 503). It needs no install, only the fake machine."""

    def removed(self, installed: str, new: str) -> list[str]:
        snippet = f"removed_connector_packages {shlex.quote(installed)} {shlex.quote(new)}\n"
        result = run_update_lib(self.machine, snippet)
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout.splitlines()

    def test_the_names_decide(self) -> None:
        cases = {
            "nothing installed": ("", VMWARE, []),
            "both empty": ("", "", []),
            "all go away": (f"{VMWARE}, {NSX}", "", [VMWARE, NSX]),
            "a new version stays": (VMWARE, "vmware-connectors 1.0.0", []),
            "upper and lower case do not count": (VMWARE, "VMware-Connectors 0.3.0", []),
            "- _ and . are the same": ("vmware_connectors 0.3.0", "VMware.-Connectors 0.4.0", []),
            "a run of them is one -": ("VMware__Connectors 0.3.0", "vmware-connectors 0.4.0", []),
            "a longer name is another package": (VMWARE, "vmware-connectors-extra 0.3.0", [VMWARE]),
            "a shorter name is another package": (VMWARE, "vmware 0.3.0", [VMWARE]),
            "the order does not count": (f"{VMWARE}, {NSX}", f"{NSX}, {VMWARE}", []),
            "one of two goes away": (f"{VMWARE}, {NSX}", "nsx-connectors 1.3.0", [VMWARE]),
        }
        for case, (installed, new, removed) in cases.items():
            with self.subTest(case=case):
                self.assertEqual(removed, self.removed(installed, new))


if __name__ == "__main__":
    unittest.main()
