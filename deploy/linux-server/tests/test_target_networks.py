#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of the target networks on form 2 (#6828), on the side of
install.sh: --target-networks goes to the install record and, as
config.targetSsrfAllowlist, to values-place.yaml; the update writes the
same list again; the chart puts it into MEHO_TARGET_SSRF_ALLOWLIST of the
ConfigMap meho-settings. The same block holds the pod range and the service
range of the install as config.targetSsrfProtectedRanges, which the chart
puts into MEHO_TARGET_SSRF_PROTECTED_RANGES (#6869). The rule of the list
is lib/targets.sh, which meho-host uses too
(test_meho_host_target_networks.py)."""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import stat
import subprocess
import unittest

from harness import (
    HOST_LOCK,
    LINUX_SERVER,
    LOCK_HELD_LINE,
    LOCK_NOT_A_FOLDER_LINE,
    LOCK_UNSAFE_FOLDER_LINE,
    InstallTestCase,
    held_lock,
    stat_of_another_owner,
)
from test_core_install import CHART_DIR, INSTALL_RECORD, PLACE_VALUES, place_values, target_values
from update_harness import INSTALLER, NEW_VERSION, run_update_lib

LIST = "10.20.0.0/16,10.30.0.5:443,10.40.0.0/24"
NO_LIST_LINE = (
    "  Target networks:       none, so MEHO accepts no target on a private address. Name the "
    "networks of the systems it manages with: sudo meho-host target-networks <list>"
)


OWN_RANGES = ("--cluster-cidr", "172.30.0.0/16", "--service-cidr", "172.31.0.0/20")


def target_block(target_list: str = LIST) -> str:
    """The last block of values-place.yaml with a list, and the default
    ranges of the install."""
    return target_values(target_list)


def parse(target_list: str, pod_range: str = "10.42.0.0/16") -> tuple[bool, str]:
    """parse_target_networks of lib/targets.sh with lib/net.sh, as install.sh
    sources them: (accepted, the list or the problem)."""
    script = (
        f'source "{LINUX_SERVER}/lib/net.sh"\nsource "{LINUX_SERVER}/lib/targets.sh"\n'
        'if parse_target_networks "$1" "$2" 10.43.0.0/16; then printf "%s" "$TARGET_NETWORKS"; '
        'else printf "%s" "$TARGET_NETWORKS_PROBLEM"; exit 1; fi\n'
    )
    result = subprocess.run(
        ["bash", "-c", "set -Eeuo pipefail\n" + script, "parse", target_list, pod_range],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if result.returncode not in (0, 1) or result.stderr:
        raise AssertionError(result.stderr)
    return result.returncode == 0, result.stdout


class RuleTests(unittest.TestCase):
    """The rule of lib/targets.sh."""

    def test_good_lists_are_kept_in_lower_case_without_spaces(self) -> None:
        cases = {
            "10.20.0.0/16": "10.20.0.0/16",
            "10.20.0.0/16, 10.30.0.5:443 ,10.40.0.0/24": LIST,
            "10.30.0.6:8443,10.30.0.7:65535,10.30.0.8:1": "10.30.0.6:8443,10.30.0.7:65535,10.30.0.8:1",
            "10.20.0.0/16,,": "10.20.0.0/16",
            "none": "",
            "NONE": "",
        }
        for given, kept in cases.items():
            with self.subTest(given=given):
                self.assertEqual((True, kept), parse(given))

    def test_a_wrong_entry_is_refused_with_its_problem(self) -> None:
        cases = {
            "10.20.0.7/24": "10.20.0.7/24 does not start at the first address of its range.",
            "10.20.0.0/33": "10.20.0.0/33 is not an IPv4 range such as 10.20.0.0/16.",
            "10.20.0.0/16:443": "10.20.0.0/16:443 has a port, which only one address",
            "10.1.2.300": "10.1.2.300 is not an IPv4 address such as 10.20.0.5.",
            "10.30.0.5:0": "10.30.0.5:0 has a port that is not a number from 1 to 65535.",
            "10.30.0.5:65536": "10.30.0.5:65536 has a port that is not a number from 1 to 65535.",
            "10.30.0.5:08080": "10.30.0.5:08080 has a port that is not a number from 1 to 65535.",
            "fd00::/64": "fd00::/64 is not an IPv4 entry.",
            "[fd00::5]:443": "[fd00::5]:443 is not an IPv4 entry.",
            "v_center": "v_center is not an IPv4 range or an IPv4 address.",
            "-vcenter": "-vcenter is not an IPv4 range or an IPv4 address.",
            "10.20.0.0/16 10.30.0.0/16": "'10.20.0.0/16 10.30.0.0/16' holds a space. Put a comma",
            "none,10.20.0.0/16": "none stands alone: it empties the list.",
            ",": "the list is empty.",
            "10.20.0.0/16,\n10.30.0.0/16": "the list holds a line break. Give it on one line",
            "10.20.0.0/16\r": "the list holds a line break.",
            "none\n": "the list holds a line break.",
        }
        for given, problem in cases.items():
            with self.subTest(given=given):
                accepted, text = parse(given)
                self.assertFalse(accepted, text)
                self.assertIn(problem, text)

    def test_no_entry_opens_meho_itself(self) -> None:
        others = "Name only the networks of the systems that MEHO manages"
        cases = {
            "10.0.0.0/8": "overlaps 10.42.0.0/16, the pod range of the built-in Kubernetes.",
            "0.0.0.0/0": "overlaps 10.42.0.0/16, the pod range of the built-in Kubernetes.",
            "10.43.0.1": "overlaps 10.43.0.0/16, the service range of the built-in Kubernetes.",
            "127.0.0.1:8000": "overlaps 127.0.0.0/8, the addresses of the MEHO pod itself.",
            "0.0.0.0": "overlaps 0.0.0.0/8, the addresses of the MEHO pod itself.",
            "169.254.169.254:80": "overlaps 169.254.0.0/16, the link-local range.",
        }
        for given, problem in cases.items():
            with self.subTest(given=given):
                accepted, text = parse(given)
                self.assertFalse(accepted, text)
                self.assertIn(problem, text)
                self.assertIn(others, text)

    def test_a_host_name_is_refused(self) -> None:
        # The list names the systems by their ranges and addresses. A target
        # with a host name works through them, so the list takes no name.
        for given in (
            "vcenter.example.com",
            "VCenter.Example.com:443",
            "nsx",
            "localhost",
            "kubernetes.default",
            "meho-postgres",
            "meho-vault.meho.svc.cluster.local",
            "10.20.0.0/16,vcenter.example.com",
        ):
            with self.subTest(given=given):
                accepted, text = parse(given)
                self.assertFalse(accepted, text)
                self.assertIn(" is a host name. ", text)
                self.assertIn("the list takes only ranges and addresses", text)
                self.assertIn("for example 10.20.0.0/16", text)

    def test_the_pod_range_of_the_install_is_the_one_checked(self) -> None:
        self.assertEqual((True, "10.42.0.0/16"), parse("10.42.0.0/16", pod_range="172.30.0.0/16"))
        accepted, text = parse("172.30.5.0/24", pod_range="172.30.0.0/16")
        self.assertFalse(accepted)
        self.assertIn("overlaps 172.30.0.0/16, the pod range", text)


class InstallTargetNetworksTests(InstallTestCase):
    def record_options(self) -> dict[str, object]:
        record = json.loads(self.machine.host_path(INSTALL_RECORD).read_text())
        options: dict[str, object] = record["options"]
        return options

    def test_the_list_goes_to_the_record_and_the_values(self) -> None:
        result = self.machine.run("--target-networks", "10.20.0.0/16, 10.30.0.5:443,10.40.0.0/24")

        self.assert_succeeds(result)
        self.assertEqual(LIST, self.record_options()["target_networks"])
        self.assertEqual(
            place_values(target_list=LIST), self.machine.host_path(PLACE_VALUES).read_text()
        )
        self.assertIn(f"  Target networks:       {LIST}\n", result.stdout)

    def test_the_values_hold_the_two_ranges_of_the_install(self) -> None:
        # The target guard never lets a listed host name point into them.
        self.assert_succeeds(self.machine.run(*OWN_RANGES, "--target-networks", "10.20.0.0/16"))

        values = self.machine.host_path(PLACE_VALUES).read_text()
        expected = (
            "config:\n"
            '  targetSsrfAllowlist: "10.20.0.0/16"\n'
            '  targetSsrfProtectedRanges: "172.30.0.0/16,172.31.0.0/20"\n'
        )
        self.assertTrue(values.endswith(expected), values)
        self.assertEqual(1, values.count("\nconfig:\n"), values)

    def test_without_a_list_the_values_still_hold_the_two_ranges(self) -> None:
        self.assert_succeeds(self.machine.run(*OWN_RANGES))

        values = self.machine.host_path(PLACE_VALUES).read_text()
        expected = 'config:\n  targetSsrfProtectedRanges: "172.30.0.0/16,172.31.0.0/20"\n'
        self.assertTrue(values.endswith(expected), values)
        self.assertNotIn("targetSsrfAllowlist", values)

    def test_without_the_option_the_list_is_empty(self) -> None:
        result = self.machine.run()

        self.assert_succeeds(result)
        self.assertEqual("", self.record_options()["target_networks"])
        self.assertEqual(place_values(), self.machine.host_path(PLACE_VALUES).read_text())
        self.assertIn(NO_LIST_LINE, result.stdout)

    def test_none_is_the_empty_list(self) -> None:
        self.assert_succeeds(self.machine.run("--target-networks=none"))

        self.assertEqual("", self.record_options()["target_networks"])
        self.assertEqual(place_values(), self.machine.host_path(PLACE_VALUES).read_text())

    def test_a_wrong_entry_stops_before_any_change(self) -> None:
        cases = {
            "10.20.0.7/24": "--target-networks: 10.20.0.7/24 does not start at the first address",
            "10.0.0.0/8": "--target-networks: 10.0.0.0/8 overlaps 10.42.0.0/16, the pod range",
            "10.20.0.0/16,\n10.30.0.0/16": "--target-networks: the list holds a line break.",
            "": "--target-networks needs a value.",
        }
        for value, message in cases.items():
            with self.subTest(value=value):
                result = self.machine.run("--target-networks", value)

                self.assert_usage_error(result, message)
                self.assertEqual([], self.written_files())
                self.assertEqual("", self.machine.calls())

    def test_the_list_is_checked_against_the_ranges_of_the_install(self) -> None:
        result = self.machine.run(
            "--cluster-cidr", "172.30.0.0/16", "--target-networks", "172.30.8.0/24"
        )

        self.assert_usage_error(result, "172.30.8.0/24 overlaps 172.30.0.0/16, the pod range")
        self.assertEqual([], self.written_files())


class FromDiskTargetNetworksTests(InstallTestCase):
    def setUp(self) -> None:
        super().setUp()
        shutil.rmtree(self.machine.download / "rke2")
        shutil.rmtree(self.machine.download / "images")
        self.machine.install_rke2_files()

    def test_from_disk_writes_the_list_it_is_given(self) -> None:
        self.assert_succeeds(self.machine.run("--from-disk", "--target-networks", LIST))

        values = self.machine.host_path(PLACE_VALUES).read_text()
        self.assertTrue(values.endswith(target_block()), values)
        record = json.loads(self.machine.host_path(INSTALL_RECORD).read_text())
        self.assertEqual(LIST, record["options"]["target_networks"])

    def test_a_held_lock_stops_from_disk_before_any_change(self) -> None:
        with held_lock(self.machine.host_path(HOST_LOCK)):
            result = self.machine.run("--from-disk", "--target-networks", LIST)

        line = self.assert_fails_once(result)
        self.assertEqual(LOCK_HELD_LINE.format(command="install.sh"), line)
        self.assertEqual([], self.written_files())


class HostLockTests(InstallTestCase):
    """install.sh holds the lock of lib/common.sh for its whole run."""

    def test_a_held_lock_stops_a_first_install_before_any_change(self) -> None:
        with held_lock(self.machine.host_path(HOST_LOCK)):
            result = self.machine.run("--target-networks", LIST)

        line = self.assert_fails_once(result)
        self.assertEqual(LOCK_HELD_LINE.format(command="install.sh"), line)
        self.assertEqual([], self.written_files())
        self.assertNotIn("helm", self.machine.calls())

    def run_with_umask(self, mask: int) -> subprocess.CompletedProcess[str]:
        old = os.umask(mask)
        try:
            return self.machine.run("--target-networks", LIST)
        finally:
            os.umask(old)

    def assert_new_lock_folder_is_private(self, mask: int) -> None:
        # flock takes a lock on a folder that is open only for reading, so
        # no other account may open it. mkdir gives it mode 0700 itself.
        self.assert_succeeds(self.run_with_umask(mask))

        lock = self.machine.host_path(HOST_LOCK)
        self.assertEqual(0o700, stat.S_IMODE(lock.stat().st_mode))
        self.assertEqual([], os.listdir(lock))

    def test_a_new_lock_folder_is_private_with_umask_022(self) -> None:
        self.assert_new_lock_folder_is_private(0o022)

    def test_a_new_lock_folder_is_private_with_umask_000(self) -> None:
        self.assert_new_lock_folder_is_private(0o000)

    def test_a_lock_folder_that_others_may_open_stops_the_run(self) -> None:
        lock = self.machine.host_path(HOST_LOCK)
        lock.mkdir(parents=True)
        lock.chmod(0o755)

        line = self.assert_fails_once(self.run_with_umask(0o022))

        self.assertEqual(
            LOCK_UNSAFE_FOLDER_LINE.format(problem="has mode 755", command="install.sh"), line
        )
        self.assertNotIn("sudo rm ", line)
        self.assertIn("'sudo rmdir /run/meho'", line)
        self.assertEqual(0o755, stat.S_IMODE(lock.stat().st_mode))
        self.assertEqual([], self.written_files())

    def test_a_lock_folder_of_another_user_stops_the_run(self) -> None:
        lock = self.machine.host_path(HOST_LOCK)
        lock.mkdir(parents=True, mode=0o700)
        lock.chmod(0o700)
        self.machine.add_stub("stat", stat_of_another_owner())

        line = self.assert_fails_once(self.run_with_umask(0o022))

        self.assertEqual(
            LOCK_UNSAFE_FOLDER_LINE.format(
                problem="belongs to the user nobody", command="install.sh"
            ),
            line,
        )
        self.assertNotIn("sudo rm ", line)
        self.assertTrue(lock.is_dir())
        self.assertEqual([], self.written_files())

    def test_a_link_at_the_lock_folder_stops_the_run(self) -> None:
        other = self.machine.host_path("/var/another-folder")
        other.mkdir(parents=True)
        other.chmod(0o700)
        lock = self.machine.host_path(HOST_LOCK)
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.symlink_to(other)

        line = self.assert_fails_once(self.run_with_umask(0o022))

        self.assertEqual(
            LOCK_NOT_A_FOLDER_LINE.format(problem="is a link", command="install.sh"), line
        )
        self.assertNotIn("sudo rm ", line)
        self.assertIn("'sudo mv -n /run/meho /run/meho.old'", line)
        self.assertTrue(lock.is_symlink())
        self.assertEqual([], os.listdir(other))
        self.assertEqual([], self.written_files())

    def test_a_file_at_the_lock_folder_stops_the_run(self) -> None:
        lock = self.machine.host_path(HOST_LOCK)
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text("another program's file\n")

        line = self.assert_fails_once(self.run_with_umask(0o022))

        self.assertEqual(
            LOCK_NOT_A_FOLDER_LINE.format(problem="is not a folder", command="install.sh"), line
        )
        self.assertNotIn("sudo rm ", line)
        self.assertIn("'sudo mv -n /run/meho /run/meho.old'", line)
        self.assertEqual("another program's file\n", lock.read_text())
        # The file at /run/meho is the only one, and it was there before.
        self.assertEqual(["run/meho"], self.written_files())

    def test_a_file_in_the_lock_folder_does_not_hold_the_lock(self) -> None:
        # An older run left a lock file, and another account keeps a second
        # name of it elsewhere and holds a lock on it. That does not stop
        # the run: the lock is the folder, not a file in it.
        lock = self.machine.host_path(HOST_LOCK)
        lock.mkdir(parents=True, mode=0o700)
        lock.chmod(0o700)
        old_file = lock / "host.lock"
        old_file.write_text("")
        second_name = self.machine.host_path("/var/tmp/second-name")
        second_name.parent.mkdir(parents=True, exist_ok=True)
        os.link(old_file, second_name)
        with second_name.open("a") as file:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)

            self.assert_succeeds(self.run_with_umask(0o022))

    def test_the_lock_ends_with_the_run(self) -> None:
        self.assert_succeeds(self.machine.run("--target-networks", LIST))

        # The run ended, so the lock is free again.
        with held_lock(self.machine.host_path(HOST_LOCK)):
            pass


class UpdateTargetNetworksTests(InstallTestCase):
    """An install with a list, updated to MEHO 0.37.0."""

    def setUp(self) -> None:
        super().setUp()
        self.assert_succeeds(self.machine.run("--target-networks", LIST))
        self.machine.mark_installed()
        self.machine.set_download_version(NEW_VERSION)
        self.machine.answer("calls.log", "")

    def options(self) -> dict[str, object]:
        record = json.loads(self.machine.host_path(INSTALL_RECORD).read_text())
        options: dict[str, object] = record["options"]
        return options

    def test_the_update_keeps_the_list(self) -> None:
        # The values file of an older install.sh has no config block.
        values = self.machine.host_path(PLACE_VALUES)
        values.write_text(place_values(target_list=None))

        self.assert_succeeds(self.machine.run("--confirm-backup"))

        self.assertEqual(place_values(target_list=LIST), values.read_text())
        self.assertEqual(LIST, self.options()["target_networks"])

    def test_a_record_of_an_older_install_sh_gives_the_empty_list(self) -> None:
        record = self.machine.host_path(INSTALL_RECORD)
        record.write_text(record.read_text().replace(f'    "target_networks": "{LIST}",\n', ""))

        self.assert_succeeds(self.machine.run("--confirm-backup"))

        self.assertEqual(place_values(), self.machine.host_path(PLACE_VALUES).read_text())
        self.assertEqual("", self.options()["target_networks"])

    def test_the_update_result_names_the_list_after_what_it_kept(self) -> None:
        result = self.machine.run("--confirm-backup")

        self.assert_succeeds(result)
        lines = result.stdout.splitlines()
        kept = lines.index(
            "  Kept as they were:     the firewall, the data, the passwords and the keys"
        )
        self.assertEqual(f"  Target networks:       {LIST}", lines[kept + 1])

    def test_the_update_result_of_a_record_without_the_key_names_the_command(self) -> None:
        record = self.machine.host_path(INSTALL_RECORD)
        record.write_text(record.read_text().replace(f'    "target_networks": "{LIST}",\n', ""))

        result = self.machine.run("--confirm-backup")

        self.assert_succeeds(result)
        self.assertIn(NO_LIST_LINE + "\n", result.stdout)
        self.assertNotIn(LIST, result.stdout)

    def test_the_update_result_of_an_empty_list_names_the_command(self) -> None:
        record = self.machine.host_path(INSTALL_RECORD)
        record.write_text(
            record.read_text().replace(f'"target_networks": "{LIST}"', '"target_networks": ""')
        )

        result = self.machine.run("--confirm-backup")

        self.assert_succeeds(result)
        self.assertIn(NO_LIST_LINE + "\n", result.stdout)

    def test_the_update_refuses_the_option_and_names_the_command(self) -> None:
        line = self.assert_fails_once(
            self.machine.run("--confirm-backup", "--target-networks", "10.50.0.0/16"),
            "only for a first install: --target-networks.",
            "To change the target networks, run 'meho-host target-networks <list>'.",
        )

        self.assertIn("To change the SSH range", line)
        self.assertNotIn(INSTALLER, self.machine.calls())
        self.assertEqual(LIST, self.options()["target_networks"])

    def test_a_held_lock_stops_the_update_before_it_reads_the_record(self) -> None:
        # A list that breaks the rule would stop the update with a message
        # about the record. The lock comes first, so the update never reads it.
        record = self.machine.host_path(INSTALL_RECORD)
        record.write_text(record.read_text().replace(LIST, "10.0.0.0/8"))
        before = (record.read_text(), self.machine.host_path(PLACE_VALUES).read_text())

        with held_lock(self.machine.host_path(HOST_LOCK)):
            result = self.machine.run("--confirm-backup")

        line = self.assert_fails_once(result)
        self.assertEqual(LOCK_HELD_LINE.format(command="install.sh"), line)
        self.assertNotIn("Update step", result.stdout)
        self.assertEqual(
            before, (record.read_text(), self.machine.host_path(PLACE_VALUES).read_text())
        )
        self.assertNotIn("helm", self.machine.calls())

    def test_meho_host_cannot_change_the_list_while_the_update_runs(self) -> None:
        # While Helm updates the core, the admin empties the list with
        # meho-host. The update read the list at its start and writes it
        # again at its end. So meho-host must stop and say that it changed
        # nothing, instead of a success that the update then undoes.
        helm = self.machine.download / "bin" / "helm"
        stub = helm.with_name("helm-stub")
        helm.rename(stub)
        helm.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = upgrade ]; then\n'
            f'    "{self.machine.download}/meho-host" target-networks none '
            '> "$MEHO_FAKE/meho-host.out" 2>&1\n'
            '    echo "exit code $?" >> "$MEHO_FAKE/meho-host.out"\n'
            "fi\n"
            f'exec "{stub}" "$@"\n'
        )
        helm.chmod(0o755)

        self.assert_succeeds(self.machine.run("--confirm-backup"))

        self.assertEqual(
            LOCK_HELD_LINE.format(command="the command") + "\nexit code 1\n",
            (self.machine.fake / "meho-host.out").read_text(),
        )
        self.assertEqual(LIST, self.options()["target_networks"])
        self.assertEqual(
            place_values(target_list=LIST), self.machine.host_path(PLACE_VALUES).read_text()
        )

    def test_a_list_changed_by_hand_stops_the_update(self) -> None:
        record = self.machine.host_path(INSTALL_RECORD)
        record.write_text(record.read_text().replace(LIST, "10.0.0.0/8"))

        self.assert_fails_once(
            self.machine.run("--confirm-backup"),
            "has values that install.sh cannot use: target_networks.",
            "run 'meho-host support-bundle'",
        )
        self.assertNotIn(INSTALLER, self.machine.calls())


class UpdateProtectedRangesTests(InstallTestCase):
    """An install with its own ranges, updated to MEHO 0.37.0."""

    def test_the_update_writes_the_two_ranges_of_the_record(self) -> None:
        self.assert_succeeds(self.machine.run(*OWN_RANGES, "--target-networks", "10.20.0.0/16"))
        self.machine.mark_installed()
        self.machine.set_download_version(NEW_VERSION)
        values = self.machine.host_path(PLACE_VALUES)
        values.write_text(place_values(target_list=None))

        self.assert_succeeds(self.machine.run("--confirm-backup"))

        expected = target_values(
            "10.20.0.0/16", pod_range="172.30.0.0/16", service_range="172.31.0.0/20"
        )
        self.assertTrue(values.read_text().endswith(expected), values.read_text())


class RecordReadTests(InstallTestCase):
    def test_read_install_record_reads_the_list(self) -> None:
        self.assert_succeeds(self.machine.run("--target-networks", LIST))

        result = run_update_lib(self.machine, "read_install_record\nrecord_value target_networks\n")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(LIST, result.stdout)


@unittest.skipUnless(
    shutil.which("helm") or os.environ.get("MEHO_REQUIRE_HELM") == "1",
    "helm is not on PATH; set MEHO_REQUIRE_HELM=1 to fail instead",
)
class TargetNetworksChartRenderTests(InstallTestCase):
    def meho_config(self, *args: str) -> str:
        """The ConfigMap meho-settings, from helm template with the two values
        files of install_core."""
        self.assert_succeeds(self.machine.run(*args))
        result = subprocess.run(
            [
                "helm",
                "template",
                "meho",
                str(CHART_DIR),
                "--namespace",
                "meho",
                "--set",
                "image.tag=test",
                "-f",
                str(LINUX_SERVER / "values-single-node.yaml"),
                "-f",
                str(self.machine.host_path(PLACE_VALUES)),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        configmaps = [
            document
            for document in result.stdout.split("\n---\n")
            if "kind: ConfigMap\n" in document and "\n  name: meho-settings\n" in document
        ]
        self.assertEqual(1, len(configmaps), result.stdout)
        return configmaps[0]

    def test_the_list_reaches_the_configmap_of_meho(self) -> None:
        config = self.meho_config("--target-networks", LIST)

        self.assertIn(f'  MEHO_TARGET_SSRF_ALLOWLIST: "{LIST}"\n', config)

    def test_without_a_list_the_guard_stays_fully_on(self) -> None:
        config = self.meho_config()

        self.assertIn('  MEHO_TARGET_SSRF_ALLOWLIST: ""\n', config)
        self.assertIn(
            '  MEHO_TARGET_SSRF_PROTECTED_RANGES: "10.42.0.0/16,10.43.0.0/16"\n', config
        )

    def test_the_ranges_of_the_install_reach_the_configmap_of_meho(self) -> None:
        config = self.meho_config(*OWN_RANGES, "--target-networks", LIST)

        self.assertIn(f'  MEHO_TARGET_SSRF_ALLOWLIST: "{LIST}"\n', config)
        self.assertIn(
            '  MEHO_TARGET_SSRF_PROTECTED_RANGES: "172.30.0.0/16,172.31.0.0/20"\n', config
        )


if __name__ == "__main__":
    unittest.main()
