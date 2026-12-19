#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of the lock of install.sh in meho-host (#6870).

Every command that changes the machine takes the lock right after its root
check: admin-network, target-networks, log-server, uninstall, certificate,
keyholder, reset-second-factor and keycloak-console. While install.sh or another meho-host
command holds it, the command stops with one [FAIL] line and changes
nothing. unseal takes no lock, so a keyholder can unseal OpenBao while an
update waits for it. check, support-bundle and --help only read. The lock
of target-networks has more tests in test_meho_host_target_networks.py, and
the lock of install.sh in test_target_networks.py."""

from __future__ import annotations

import os
import stat
import subprocess
import unittest
from pathlib import Path
from typing import Any

from cluster_harness import UNSEAL_KEY, ClusterHost, ClusterTestCase
from harness import (
    FAIL_LINE,
    HOST_LOCK,
    LOCK_HELD_LINE,
    LOCK_NOT_A_FOLDER_LINE,
    LOCK_UNSAFE_FOLDER_LINE,
    _write_script,
    held_lock,
    stat_of_another_owner,
)
from host_harness import INSTALL_RECORD, HostTestCase, certificate_with_key
from test_core_install import place_values
from test_meho_host import RKE2_UNINSTALL, RKE2_UNINSTALL_STUB, RULES, RULES_FIXTURE

# The calls of a run that stops at the lock, all of them read only: bash and
# dirname start meho-host, the id stub of the root check reads its answer
# with cat, and the lock asks stat and flock.
LOCK_CALLS = ("bash", "dirname", "cat", "id", "stat", "flock")


def machine_state(host: ClusterHost) -> dict[str, Any]:
    """Every file, folder and link below the fake root, with its mode and
    its content, and the state of the fake cluster."""
    found: dict[str, Any] = {}
    for folder, folders, files in os.walk(host.root):
        for name in folders + files:
            path = Path(folder) / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                content: Any = os.readlink(path)
            elif stat.S_ISDIR(info.st_mode):
                content = None
            else:
                content = path.read_bytes()
            found[path.relative_to(host.root).as_posix()] = (info.st_mode, content)
    return {"files": found, "cluster": host.state()}


class LockTestCase(ClusterTestCase):
    """A machine on which each command below would change something: the
    firewall file of install.sh, the appliance (for log-server), RKE2's
    uninstall script, the files of a certificate for the host name, OpenBao
    that unseals itself, and the values file of install.sh with the Keycloak
    admin console closed."""

    def setUp(self) -> None:
        super().setUp()
        self.host.host_file(RULES, RULES_FIXTURE.read_text())
        self.host.make_appliance()
        uninstall = self.host.host_path(RKE2_UNINSTALL)
        uninstall.write_text(RKE2_UNINSTALL_STUB)
        uninstall.chmod(0o755)
        chain, ca, key = certificate_with_key()
        self.chain_file = self.host.fake / "chain.pem"
        self.key_file = self.host.fake / "key.pem"
        self.chain_file.write_text(chain + ca)
        self.key_file.write_text(key)
        self.host.host_file("/etc/meho/values-place.yaml", place_values())

    def calls_besides_the_lock(self) -> list[str]:
        """The calls of this run that are not the root check or the lock."""
        return [
            line
            for line in self.host.calls().splitlines()
            if line.split(" ", 1)[0] not in LOCK_CALLS
        ]


class HeldLockTests(LockTestCase):
    def assert_stops_unchanged(self, *args: str, stdin: str = "") -> None:
        """Run the command while another run holds the lock: one [FAIL] line
        of the lock, exit code 1, no other output, no file and no cluster
        object changed, and no command run besides the lock's own."""
        lock = self.host.host_path(HOST_LOCK)
        lock.mkdir(mode=0o700, parents=True, exist_ok=True)
        before = machine_state(self.host)
        (self.host.fake / "calls.log").write_text("")

        with held_lock(lock):
            result = self.host.run(*args, stdin=stdin)

        self.assert_one_fail_line(result, LOCK_HELD_LINE.format(command="the command"))
        self.assertEqual("", result.stdout)
        self.assertEqual(before, machine_state(self.host))
        self.assertEqual([], self.calls_besides_the_lock())

    def test_admin_network_stops_while_the_lock_is_held(self) -> None:
        self.assert_stops_unchanged("admin-network", "192.0.2.0/24")

    def test_log_server_stops_while_the_lock_is_held(self) -> None:
        self.assert_stops_unchanged("log-server", "logs.example.com")

    def test_uninstall_stops_before_it_asks_while_the_lock_is_held(self) -> None:
        self.assert_stops_unchanged("uninstall", stdin="yes\nyes\n")

    def test_certificate_stops_while_the_lock_is_held(self) -> None:
        self.assert_stops_unchanged(
            "certificate", "--cert", str(self.chain_file), "--key", str(self.key_file)
        )

    def test_keyholder_on_stops_while_the_lock_is_held(self) -> None:
        self.assert_stops_unchanged("keyholder", "on", stdin=UNSEAL_KEY + "\n")

    def test_keyholder_off_stops_while_the_lock_is_held(self) -> None:
        self.host.keyholder_mode(sealed=False)

        self.assert_stops_unchanged("keyholder", "off", stdin=UNSEAL_KEY + "\n")

    def test_reset_second_factor_stops_while_the_lock_is_held(self) -> None:
        self.assert_stops_unchanged("reset-second-factor", "admin")

    def test_keycloak_console_on_stops_while_the_lock_is_held(self) -> None:
        self.assert_stops_unchanged("keycloak-console", "on")

    def test_keycloak_console_off_stops_while_the_lock_is_held(self) -> None:
        self.assertEqual(0, self.host.run("keycloak-console", "on").returncode)

        self.assert_stops_unchanged("keycloak-console", "off")


class UnsafeLockFolderTests(LockTestCase):
    """The checks of the lock folder in meho-host, with admin-network. The
    folder with mode 755 and the link are in test_meho_host_target_networks.py."""

    def assert_refused(self, line: str) -> None:
        before = machine_state(self.host)
        (self.host.fake / "calls.log").write_text("")

        result = self.host.run("admin-network", "192.0.2.0/24")

        self.assert_one_fail_line(result, line)
        self.assertNotIn("sudo rm ", result.stderr)
        self.assertEqual(before, machine_state(self.host))
        self.assertEqual([], self.calls_besides_the_lock())

    def test_a_lock_folder_of_another_user_changes_nothing(self) -> None:
        self.host.host_path(HOST_LOCK).mkdir(mode=0o700, parents=True)
        _write_script(self.host.stubs / "stat", stat_of_another_owner())

        self.assert_refused(
            LOCK_UNSAFE_FOLDER_LINE.format(
                problem="belongs to the user nobody", command="the command"
            )
        )

    def test_a_file_at_the_lock_folder_changes_nothing(self) -> None:
        self.host.host_file(HOST_LOCK, "another program's file\n")

        self.assert_refused(
            LOCK_NOT_A_FOLDER_LINE.format(problem="is not a folder", command="the command")
        )


class UnsealTakesNoLockTests(ClusterTestCase):
    """In keyholder mode, an update that restarts OpenBao holds the lock
    while it waits for the unseal, and a keyholder runs unseal meanwhile."""

    def setUp(self) -> None:
        super().setUp()
        self.host.keyholder_mode(sealed=True)

    def test_unseal_runs_while_the_lock_is_held(self) -> None:
        with held_lock(self.host.host_path(HOST_LOCK)):
            result = self.host.run("unseal", stdin=UNSEAL_KEY + "\n")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual("", result.stderr)
        self.assertEqual(
            "[ok]   unsealed: OpenBao is open again, and MEHO is ready within a minute. Check it "
            "with: sudo meho-host check\n",
            result.stdout,
        )
        self.assertFalse(self.host.state()["openbao"]["sealed"])

    def test_unseal_never_makes_the_lock_folder(self) -> None:
        result = self.host.run("unseal", stdin=UNSEAL_KEY + "\n")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertFalse(self.host.host_path(HOST_LOCK).exists())
        self.assertNotIn("flock", self.host.calls())


class ReadingCommandsTakeNoLockTests(HostTestCase):
    """check, support-bundle and --help only read, on a healthy machine."""

    COMMANDS = (("check",), ("check", "--json"), ("support-bundle",), ("--help",))

    def setUp(self) -> None:
        super().setUp()
        self.host.host_file("/etc/meho/install.json", INSTALL_RECORD)

    def assert_runs(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual([], FAIL_LINE.findall(self.output(result)))
        self.assertNotIn(HOST_LOCK, self.output(result))

    def test_they_run_while_the_lock_is_held(self) -> None:
        for args in self.COMMANDS:
            with self.subTest(args=args), held_lock(self.host.host_path(HOST_LOCK)):
                self.assert_runs(self.host.run(*args))

    def test_they_never_make_the_lock_folder(self) -> None:
        for args in self.COMMANDS:
            with self.subTest(args=args):
                self.assert_runs(self.host.run(*args))

        self.assertFalse(self.host.host_path(HOST_LOCK).exists())
        self.assertNotIn("flock", self.host.calls())


if __name__ == "__main__":
    unittest.main()
