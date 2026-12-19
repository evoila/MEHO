#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of meho-host keycloak-console: on routes the Keycloak admin console
on the MEHO address at once, with a JSON patch of the Ingress meho, writes
the open console to the install record and to values-place.yaml, and copies
the login of the console admin to a file for root only. off undoes all
three. check warns while the console is open. The lock of install.sh is in
test_meho_host_lock.py, and the update that keeps the state in
test_update.py."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import unittest
from typing import Any

from cluster_harness import (
    CLOSED_PATHS,
    CONSOLE_ADMIN_PASSWORD,
    CONSOLE_ADMIN_SECRET,
    CONSOLE_PATHS,
    ClusterTestCase,
    ingress,
    ingress_path,
)
from harness import LINUX_SERVER
from test_core_install import CHART_DIR, place_values
from test_meho_host_target_networks import install_record

RECORD_PATH = "/etc/meho/install.json"
VALUES_PATH = "/etc/meho/values-place.yaml"
ADMIN_FILE = "/var/lib/meho/console-admin-password"
SUPPORT_HINT = "run 'meho-host support-bundle' and send the file to support."
ADDRESS = "https://meho.example.com/auth/admin/master/console/#/meho"
OFF = "sudo meho-host keycloak-console off"
ADMIN_LOGIN = f"username=console-admin\npassword={CONSOLE_ADMIN_PASSWORD}\n"
OPEN_LINES = (
    "[ok]   wrote the open console to /etc/meho/install.json and "
    "/etc/meho/values-place.yaml, so an update keeps it open\n"
    f"[ok]   the Keycloak admin console is open: {ADDRESS}\n"
)
ADMIN_LINES = (
    f"[ok]   wrote the user name and the temporary password of the console admin to "
    f"{ADMIN_FILE}, for root only. Read it with: sudo cat {ADMIN_FILE}\n"
    "[note] the temporary password works only until the first login of the console admin, "
    f"which sets a new password and an authenticator code. Close the console when you are "
    f"done: {OFF}\n"
)
CLOSED_LINES = (
    "[ok]   wrote the closed console to /etc/meho/install.json and "
    "/etc/meho/values-place.yaml, so an update keeps it closed\n"
)
CLOSED_LINE = (
    "[ok]   the Keycloak admin console is closed: the MEHO address no longer routes "
    "/auth/admin and /auth/realms/master\n"
)
CLOSED_CHECK = (
    "[ok]   keycloak-console: closed: the MEHO address does not route the Keycloak admin "
    "console. To add people, open it with: sudo meho-host keycloak-console on"
)
OPEN_CHECK = (
    "[WARN] keycloak-console: open: the MEHO address routes /auth/admin and "
    "/auth/realms/master to Keycloak, so the Keycloak admin console answers there. Keep it "
    f"open only while an admin needs it. Fix: close it when you are done: {OFF}"
)
NOT_IN_FORM = (
    "[FAIL] {path} is not in the form install.sh writes, so meho-host cannot change it. "
    f"Nothing was changed. Fix: {SUPPORT_HINT}"
)
READ_FIX = "check the node and pods lines: sudo meho-host check. Then run the command again."


def with_console(value: bool | None) -> str:
    """The install record with the key keycloak_console. None is the record
    of an older install.sh, without the key."""
    record = install_record()
    if value is None:
        return record
    line = f'    "keycloak_console": {str(value).lower()},\n'
    return record.replace('    "from_disk": false\n', line + '    "from_disk": false\n')


class KeycloakConsoleTestCase(ClusterTestCase):
    """A machine as after a fresh install: the console is closed."""

    def setUp(self) -> None:
        super().setUp()
        self.host.host_file(RECORD_PATH, with_console(False))
        self.host.host_file(VALUES_PATH, place_values())
        for path in (RECORD_PATH, VALUES_PATH):
            self.host.host_path(path).chmod(0o600)

    def text(self, path: str) -> str | None:
        """The text of a file on the machine, or None when it does not exist."""
        file = self.host.host_path(path)
        return file.read_text() if file.exists() else None

    def files(self) -> dict[str, Any]:
        """The two files, the login file, the names in both folders and the Ingress."""
        return {
            "record": self.text(RECORD_PATH),
            "values": self.text(VALUES_PATH),
            "admin": self.text(ADMIN_FILE),
            "names": sorted(
                os.listdir(self.host.host_path("/etc/meho"))
                + os.listdir(self.host.host_path("/var/lib/meho"))
            ),
            "ingress": self.host.state()["ingress"],
        }

    def assert_nothing_changed(self, before: dict[str, Any]) -> None:
        self.assertEqual(before, self.files())
        self.assertEqual([], self.kubectl_calls(" patch "))

    def check_line(self) -> str:
        """The keycloak-console line of 'meho-host check'."""
        result = self.host.run("check")
        found = [line for line in result.stdout.splitlines() if " keycloak-console: " in line]
        self.assertEqual(1, len(found), self.output(result))
        return found[0]

    def mode(self, path: str) -> int:
        return stat.S_IMODE(self.host.host_path(path).stat().st_mode)


class KeycloakConsoleTests(KeycloakConsoleTestCase):
    def test_on_routes_the_console_and_writes_the_files_and_the_login(self) -> None:
        result = self.host.run("keycloak-console", "on")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual("", result.stderr)
        self.assertEqual(OPEN_LINES + ADMIN_LINES, result.stdout)
        self.assertEqual(with_console(True), self.text(RECORD_PATH))
        self.assertTrue(json.loads(self.text(RECORD_PATH) or "")["options"]["keycloak_console"])
        self.assertEqual(place_values(console=True), self.text(VALUES_PATH))
        self.assertEqual(ingress(CLOSED_PATHS + CONSOLE_PATHS), self.host.state()["ingress"])
        self.assertEqual(ADMIN_LOGIN, self.text(ADMIN_FILE))
        for path in (RECORD_PATH, VALUES_PATH, ADMIN_FILE):
            with self.subTest(path=path):
                self.assertEqual(0o600, self.mode(path))
        # The password goes from kubectl into the file, and nowhere else.
        self.assertNotIn(CONSOLE_ADMIN_PASSWORD, self.host.calls())
        self.assertEqual(
            ["/etc/meho/install.json", "/etc/meho/values-place.yaml"],
            sorted(f"/etc/meho/{name}" for name in os.listdir(self.host.host_path("/etc/meho"))),
        )
        self.assertEqual(
            ["console-admin-password"], os.listdir(self.host.host_path("/var/lib/meho"))
        )

    def test_off_closes_the_console_and_deletes_the_login(self) -> None:
        self.assertEqual(0, self.host.run("keycloak-console", "on").returncode)

        result = self.host.run("keycloak-console", "off")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual("", result.stderr)
        self.assertEqual(
            CLOSED_LINES + f"[ok]   deleted {ADMIN_FILE}\n" + CLOSED_LINE, result.stdout
        )
        self.assertEqual(with_console(False), self.text(RECORD_PATH))
        self.assertEqual(place_values(console=False), self.text(VALUES_PATH))
        self.assertEqual(ingress(CLOSED_PATHS), self.host.state()["ingress"])
        self.assertIsNone(self.text(ADMIN_FILE))

    def test_check_warns_only_while_the_console_is_open(self) -> None:
        self.assertEqual(CLOSED_CHECK, self.check_line())

        self.assertEqual(0, self.host.run("keycloak-console", "on").returncode)
        self.assertEqual(OPEN_CHECK, self.check_line())

        self.assertEqual(0, self.host.run("keycloak-console", "off").returncode)
        self.assertEqual(CLOSED_CHECK, self.check_line())

    def test_a_second_on_or_off_changes_the_ingress_only_once(self) -> None:
        for value, paths in (("on", CLOSED_PATHS + CONSOLE_PATHS), ("off", CLOSED_PATHS)):
            with self.subTest(value=value):
                self.assertEqual(0, self.host.run("keycloak-console", value).returncode)
                patches = len(self.kubectl_calls(" patch ingress "))

                result = self.host.run("keycloak-console", value)

                self.assertEqual(0, result.returncode, self.output(result))
                self.assertEqual(ingress(paths), self.host.state()["ingress"])
                self.assertEqual(patches, len(self.kubectl_calls(" patch ingress ")))
        # One patch opened the console, and one closed it.
        self.assertEqual(2, len(self.kubectl_calls(" patch ingress ")))

    def test_on_adds_only_the_missing_path_and_off_removes_every_copy(self) -> None:
        admin, master = CONSOLE_PATHS
        state = self.host.state()
        state["ingress"] = ingress([*CLOSED_PATHS, master])
        self.host.save(state)

        self.assertEqual(0, self.host.run("keycloak-console", "on").returncode)
        self.assertEqual(ingress([*CLOSED_PATHS, master, admin]), self.host.state()["ingress"])

        state = self.host.state()
        state["ingress"] = ingress([*CLOSED_PATHS, admin, master, admin])
        self.host.save(state)
        self.assertEqual(0, self.host.run("keycloak-console", "off").returncode)
        self.assertEqual(ingress(CLOSED_PATHS), self.host.state()["ingress"])

    def test_the_files_of_an_older_install_sh_get_the_key(self) -> None:
        self.host.host_file(RECORD_PATH, with_console(None))
        self.host.host_file(VALUES_PATH, place_values(console=None))

        result = self.host.run("keycloak-console", "on")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual(with_console(True), self.text(RECORD_PATH))
        self.assertEqual(place_values(console=True), self.text(VALUES_PATH))

    def test_values_with_the_target_networks_keep_them(self) -> None:
        values = place_values(target_list="10.20.0.0/16")
        self.host.host_file(VALUES_PATH, values)

        self.assertEqual(0, self.host.run("keycloak-console", "on").returncode)
        self.assertEqual(
            place_values(target_list="10.20.0.0/16", console=True), self.text(VALUES_PATH)
        )
        self.assertEqual(0, self.host.run("target-networks", "none").returncode)
        self.assertEqual(place_values(console=True), self.text(VALUES_PATH))

    def test_an_install_without_a_console_admin_opens_the_console_with_a_warning(self) -> None:
        state = self.host.state()
        del state["objects"][CONSOLE_ADMIN_SECRET]
        self.host.save(state)
        self.host.host_file(ADMIN_FILE, "username=old\npassword=old\n")

        result = self.host.run("keycloak-console", "on")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual(OPEN_LINES, result.stdout)
        self.assertEqual(
            "[WARN] this install has no console admin: the Secret meho-core-console-admin does "
            "not exist or does not hold a user name and a password, because MEHO was installed "
            "before version 0.44.0. Make a console admin by hand: https://evoila.github.io/meho/"
            "latest/install/keycloak-realm/#console-admin-on-an-older-install. Close the console "
            f"when you are done: {OFF}\n",
            result.stderr,
        )
        self.assertIsNone(self.text(ADMIN_FILE))
        self.assertEqual(ingress(CLOSED_PATHS + CONSOLE_PATHS), self.host.state()["ingress"])

    def test_a_secret_without_the_password_counts_as_no_console_admin(self) -> None:
        state = self.host.state()
        del state["objects"][CONSOLE_ADMIN_SECRET]["data"]["password"]
        self.host.save(state)

        result = self.host.run("keycloak-console", "on")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn("[WARN] this install has no console admin:", result.stderr)
        self.assertIsNone(self.text(ADMIN_FILE))
        self.assertEqual([], os.listdir(self.host.host_path("/var/lib/meho")))

    def test_the_help_names_the_command(self) -> None:
        self.host.answer("uid", "1000")

        result = self.host.run("--help")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("  keycloak-console on\n  keycloak-console off\n", result.stdout)
        self.assertIn("  sudo meho-host keycloak-console on\n", result.stdout)
        self.assertIn("or keycloak-console does not run as root", result.stdout)


class KeycloakConsoleCheckTests(KeycloakConsoleTestCase):
    def test_a_record_that_says_open_while_nothing_is_routed_warns(self) -> None:
        self.host.host_file(RECORD_PATH, with_console(True))

        self.assertEqual(
            "[WARN] keycloak-console: closed now, but /etc/meho/install.json says open, so the "
            "next update opens the Keycloak admin console. Fix: run sudo meho-host "
            "keycloak-console on or sudo meho-host keycloak-console off again.",
            self.check_line(),
        )

    def test_an_ingress_that_cannot_be_read_warns(self) -> None:
        self.host.fail("get ingress")

        self.assertEqual(
            "[WARN] keycloak-console: the Ingress meho of MEHO cannot be read, so meho-host "
            "cannot tell whether the Keycloak admin console is open. Fix: check the node and "
            "pods lines first. Then run the check again.",
            self.check_line(),
        )

    def test_one_routed_path_counts_as_open(self) -> None:
        state = self.host.state()
        state["ingress"] = ingress([*CLOSED_PATHS, CONSOLE_PATHS[1]])
        self.host.save(state)

        self.assertIn(
            "[WARN] keycloak-console: open: the MEHO address routes /auth/realms/master to "
            "Keycloak,",
            self.check_line(),
        )


class KeycloakConsoleFailureTests(KeycloakConsoleTestCase):
    def test_wrong_usage(self) -> None:
        for args in ((), ("yes",), ("on", "off"), ("--on",)):
            with self.subTest(args=args):
                before = self.files()

                self.assert_usage_error(
                    self.host.run("keycloak-console", *args),
                    "keycloak-console takes one value: on or off.",
                )
                self.assert_nothing_changed(before)

    def test_not_root_exits_2_and_changes_nothing(self) -> None:
        self.host.answer("uid", "1000")
        for value in ("on", "off"):
            with self.subTest(value=value):
                before = self.files()

                result = self.host.run("keycloak-console", value)

                self.assertEqual(2, result.returncode, self.output(result))
                self.assertEqual(
                    "[FAIL] meho-host does not run as root. Nothing was changed. Fix: run it "
                    f"with sudo: sudo meho-host keycloak-console {value}\n",
                    result.stderr,
                )
                self.assert_nothing_changed(before)
                self.assertFalse(self.host.host_path("/run/meho").exists())

    def test_values_in_another_form_change_nothing(self) -> None:
        values = place_values()
        block = '  firstLogin:\n    adminUsername: "admin"\n'
        cases = {
            "an empty line in the block": values.replace(block, block + "\n"),
            "a comment in the block": values.replace(block, block + "# by hand\n"),
            "another key under ingress": values.replace(
                "    exposeAdmin: false\n", "    exposeAdmin: false\n    tls: true\n"
            ),
            "ingress without exposeAdmin": values.replace("    exposeAdmin: false\n", ""),
            "a quoted value": values.replace("exposeAdmin: false", 'exposeAdmin: "false"'),
            "ingress twice": values.replace(
                "    exposeAdmin: false\n",
                "    exposeAdmin: false\n  ingress:\n    exposeAdmin: true\n",
            ),
            "a tab": values.replace('  hostname: "meho', '\thostname: "meho'),
            "a value on the heading": values.replace("coreKeycloak:\n", "coreKeycloak: {}\n"),
            "no block coreKeycloak": values.replace("coreKeycloak:\n", "keycloak:\n"),
            "the block twice": values + "coreKeycloak:\n  tenantName: main\n",
            "a quoted heading": values.replace("coreKeycloak:\n", '"coreKeycloak":\n'),
            "indented top-level keys": "".join(
                line if line.startswith("#") else f"  {line}"
                for line in values.splitlines(keepends=True)
            ),
        }
        for name, content in cases.items():
            for value in ("on", "off"):
                with self.subTest(file=name, value=value):
                    self.host.host_file(VALUES_PATH, content)
                    before = self.files()

                    result = self.host.run("keycloak-console", value)

                    self.assert_one_fail_line(result, NOT_IN_FORM.format(path=VALUES_PATH))
                    self.assert_nothing_changed(before)

    def test_a_record_in_another_form_changes_nothing(self) -> None:
        record = with_console(None)
        cases = {
            "no from_disk": record.replace('    "from_disk": false\n', "").replace(
                '"target_networks": "",', '"target_networks": ""'
            ),
            "the key in another form": record.replace(
                '    "from_disk"', '    "keycloak_console":true,\n    "from_disk"'
            ),
        }
        for name, content in cases.items():
            with self.subTest(record=name):
                self.host.host_file(RECORD_PATH, content)
                before = self.files()

                result = self.host.run("keycloak-console", "on")

                self.assert_one_fail_line(result, NOT_IN_FORM.format(path=RECORD_PATH))
                self.assert_nothing_changed(before)

    def test_a_record_without_the_host_name_changes_nothing(self) -> None:
        self.host.host_file(RECORD_PATH, with_console(False).replace("meho.example.com", ""))
        before = self.files()

        result = self.host.run("keycloak-console", "on")

        self.assert_one_fail_line(
            result,
            "[FAIL] /etc/meho/install.json names no host name, so meho-host cannot name the "
            f"address of the console. Nothing was changed. Fix: {SUPPORT_HINT}",
        )
        self.assert_nothing_changed(before)

    def test_a_missing_file_changes_nothing(self) -> None:
        for path in (RECORD_PATH, VALUES_PATH):
            for value in ("on", "off"):
                with self.subTest(path=path, value=value):
                    self.host.host_file(RECORD_PATH, with_console(False))
                    self.host.host_file(VALUES_PATH, place_values())
                    self.host.host_path(path).unlink()
                    before = self.files()

                    result = self.host.run("keycloak-console", value)

                    self.assert_one_fail_line(
                        result,
                        f"[FAIL] {path} does not exist, so meho-host cannot change it. Nothing "
                        f"was changed. Fix: {SUPPORT_HINT}",
                    )
                    self.assert_nothing_changed(before)

    def test_rke2_that_does_not_answer_changes_nothing(self) -> None:
        state = self.host.state()
        state["down"] = True
        self.host.save(state)
        for value, verb in (("on", "opened"), ("off", "closed")):
            with self.subTest(value=value):
                before = self.files()

                result = self.host.run("keycloak-console", value)

                self.assert_one_fail_line(
                    result,
                    f"[FAIL] the Ingress meho of MEHO cannot be read, so the console cannot be "
                    f"{verb}. Nothing was changed. Fix: {READ_FIX}",
                )
                self.assert_nothing_changed(before)

    def test_a_secret_that_cannot_be_read_changes_nothing(self) -> None:
        self.host.fail("get secret")
        before = self.files()

        result = self.host.run("keycloak-console", "on")

        self.assert_one_fail_line(
            result,
            "[FAIL] the Secret meho-core-console-admin with the login of the console admin "
            f"cannot be read. Nothing was changed. Fix: {READ_FIX}",
        )
        self.assert_nothing_changed(before)

    def test_an_ingress_without_the_realm_path_changes_nothing(self) -> None:
        cases = {
            "no realm path": [CLOSED_PATHS[0], CLOSED_PATHS[2]],
            "a Service name with a quote": [
                CLOSED_PATHS[0],
                ingress_path("/auth/realms/meho", service='meho"keycloak'),
            ],
        }
        for name, paths in cases.items():
            with self.subTest(ingress=name):
                state = self.host.state()
                state["ingress"] = ingress(paths)
                self.host.save(state)
                before = self.files()

                result = self.host.run("keycloak-console", "on")

                self.assert_one_fail_line(
                    result,
                    "[FAIL] the Ingress meho of MEHO has no path /auth/realms/meho in the form "
                    "the chart writes, so meho-host cannot add the console next to it. Nothing "
                    f"was changed. Fix: {SUPPORT_HINT}",
                )
                self.assert_nothing_changed(before)

    def test_a_failed_patch_of_on_leaves_no_login_file(self) -> None:
        self.host.fail("patch ingress")

        result = self.host.run("keycloak-console", "on")

        self.assertEqual(1, result.returncode, self.output(result))
        self.assertEqual(OPEN_LINES.splitlines(keepends=True)[0], result.stdout)
        self.assertEqual(
            "[FAIL] the paths of the console could not be added to the Ingress meho. The two "
            "files say open, so the next update opens the console. Fix: run the command again, "
            f"or close the console with: {OFF}\n",
            result.stderr,
        )
        self.assertEqual(with_console(True), self.text(RECORD_PATH))
        self.assertEqual(ingress(CLOSED_PATHS), self.host.state()["ingress"])
        self.assertEqual([], os.listdir(self.host.host_path("/var/lib/meho")))
        self.host.fail()
        self.assertIn("[WARN] keycloak-console: closed now, but", self.check_line())

    def test_a_failed_patch_of_off_still_deletes_the_login_file(self) -> None:
        self.assertEqual(0, self.host.run("keycloak-console", "on").returncode)
        self.host.fail("patch ingress")

        result = self.host.run("keycloak-console", "off")

        self.assertEqual(1, result.returncode, self.output(result))
        self.assertEqual(CLOSED_LINES + f"[ok]   deleted {ADMIN_FILE}\n", result.stdout)
        self.assertEqual(
            "[FAIL] the paths of the console could not be removed from the Ingress meho, so the "
            "console is still open. The two files say closed, so the next update closes it. "
            "Fix: run the command again.\n",
            result.stderr,
        )
        self.assertEqual(with_console(False), self.text(RECORD_PATH))
        self.assertIsNone(self.text(ADMIN_FILE))
        self.assertEqual(ingress(CLOSED_PATHS + CONSOLE_PATHS), self.host.state()["ingress"])

    def test_an_ingress_that_changes_after_the_read_is_not_patched(self) -> None:
        # Someone puts a path first between the read and the patch, so every
        # index that meho-host read is one too low. The test operations of
        # the patch fail, and the Ingress keeps the other change only.
        other = ingress_path("/other", service="other")
        for value, paths in (("on", CLOSED_PATHS), ("off", CLOSED_PATHS + CONSOLE_PATHS)):
            with self.subTest(value=value):
                state = self.host.state()
                state["ingress"] = ingress(paths)
                state["ingress_changes_after_read"] = other
                self.host.save(state)

                result = self.host.run("keycloak-console", value)

                self.assertEqual(1, result.returncode, self.output(result))
                self.assertIn("Fix: run the command again", result.stderr)
                self.assertEqual(ingress([other, *paths]), self.host.state()["ingress"])


@unittest.skipUnless(
    shutil.which("helm") or os.environ.get("MEHO_REQUIRE_HELM") == "1",
    "helm is not on PATH; set MEHO_REQUIRE_HELM=1 to fail instead",
)
class KeycloakConsoleChartTests(KeycloakConsoleTestCase):
    """The paths that on adds are the ones the chart renders from the values
    file that on writes, so an update changes nothing on an open console."""

    def rendered_paths(self) -> str:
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
                "--show-only",
                "templates/ingress.yaml",
                "-f",
                str(LINUX_SERVER / "values-single-node.yaml"),
                "-f",
                str(self.host.host_path(VALUES_PATH)),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout

    @staticmethod
    def rendered(path: dict[str, Any]) -> str:
        service = path["backend"]["service"]
        return (
            f"- path: {path['path']}\n"
            f"            pathType: {path['pathType']}\n"
            "            backend:\n"
            "              service:\n"
            f"                name: {service['name']}\n"
            "                port:\n"
            f"                  number: {service['port']['number']}\n"
        )

    def test_the_chart_renders_the_paths_that_on_adds_and_off_removes(self) -> None:
        for value, routed in (("on", True), ("off", False)):
            with self.subTest(value=value):
                self.assertEqual(0, self.host.run("keycloak-console", value).returncode)

                rendered = self.rendered_paths()

                for path in self.host.state()["ingress"]["spec"]["rules"][0]["http"]["paths"]:
                    self.assertIn(self.rendered(path), rendered)
                for path in CONSOLE_PATHS:
                    self.assertEqual(routed, self.rendered(path) in rendered, rendered)


if __name__ == "__main__":
    unittest.main()
