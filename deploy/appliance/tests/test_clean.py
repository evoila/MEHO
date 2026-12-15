#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of clean.sh: what it deletes, what it keeps, the order of the
steps, and the check that fails the build when anything is left."""

from __future__ import annotations

import hashlib
import shutil
import unittest

from clean_harness import BUILD_HOSTNAME, BUILD_USER, LABEL, RKE2, CleanTestCase

GONE = (
    "/var/lib/meho/first-login-passwords",
    "/var/lib/meho/unseal-key",
    "/var/lib/meho/volumes",
    f"{RKE2}/server/db",
    f"{RKE2}/server/tls",
    f"{RKE2}/server/cred",
    f"{RKE2}/server/token",
    f"{RKE2}/server/agent-token",
    f"{RKE2}/agent/containerd",
    f"{RKE2}/agent/client-ca.crt",
    f"{RKE2}/agent/kubelet.kubeconfig",
    "/etc/rancher/node/password",
    "/etc/rancher/rke2/rke2.yaml",
    "/var/lib/kubelet",
    "/etc/cni",
    "/var/lib/cni",
    "/var/log/pods",
    "/var/log/containers",
    "/etc/meho/values-place.yaml",
    "/etc/meho/install.json",
    "/root/.ssh/authorized_keys",
    "/etc/ssh/ssh_host_ed25519_key",
    "/etc/ssh/ssh_host_ed25519_key.pub",
    "/etc/netplan/60-meho-build.yaml",
    "/etc/sudoers.d/90-cloud-init-users",
    "/var/lib/cloud",
    "/var/log/cloud-init.log",
    "/root/.bash_history",
    f"/home/{BUILD_USER}",
)

KEPT = (
    "/var/lib/meho",
    f"{RKE2}/server/manifests/local-path-storage.yaml",
    f"{RKE2}/server/manifests/rke2-traefik-config.yaml",
    f"{RKE2}/agent/images/meho-images.linux-amd64.tar.zst",
    f"{RKE2}/agent/images/rke2-images.linux-amd64.tar.zst",
    "/etc/rancher/rke2/config.yaml",
    "/etc/rancher/rke2/meho-pss.yaml",
    "/etc/systemd/system-preset/10-meho-appliance.preset",
    "/etc/ssh/sshd_config",
    "/etc/cloud/cloud-init.disabled",
    "/opt/meho/appliance/download/install.sh",
    "/opt/meho/appliance/download/VERSION",
    "/opt/meho/appliance/firststart/firststart.sh",
    "/opt/meho/appliance/firststart/banner.sh",
    "/etc/systemd/system/meho-firststart.service",
    "/etc/systemd/system/meho-banner.service",
    "/opt/meho/appliance/cis/ssg-ubuntu2404-ds.xml",
    "/opt/meho/appliance/cis/tailoring.xml",
    "/etc/nftables.conf",
    "/etc/systemd/system/nftables.service.d/meho-no-flush.conf",
)


class CleanTests(CleanTestCase):
    def test_it_deletes_what_must_differ_and_keeps_the_rest(self) -> None:
        result = self.vm.run()

        self.assert_succeeds(result)
        for path in GONE:
            with self.subTest(gone=path):
                self.assertFalse(self.vm.host_path(path).exists(), path)
        for path in KEPT:
            with self.subTest(kept=path):
                self.assertTrue(self.vm.host_path(path).exists(), path)
        self.assertEqual(["sh.helm.release.v1.meho.v1"], self.vm.secrets())
        self.assertEqual("uninitialized\n", self.vm.host_path("/etc/machine-id").read_text())
        self.assertEqual(0, self.vm.host_path("/var/log/syslog").stat().st_size)
        self.assertIn("[ok]   nothing that must differ between appliances is left", result.stdout)

    def test_rke2_stays_off_at_the_first_boot(self) -> None:
        self.assert_succeeds(self.vm.run())

        self.assertEqual(
            "disable rke2-server.service\ndisable rke2-agent.service\n",
            self.vm.host_path("/etc/systemd/system-preset/10-meho-appliance.preset").read_text(),
        )

    def test_a_kubectl_that_cannot_list_the_secrets_stops_before_anything_is_removed(self) -> None:
        self.vm.answer("secrets_get_rc", "1")

        result = self.vm.run()

        self.assert_fails_once(result, "kubectl cannot list the Secrets", "Nothing was removed")
        self.assertTrue(self.vm.host_path("/var/lib/meho/unseal-key").exists())
        self.assertTrue(self.vm.host_path(f"{RKE2}/server/db").exists())
        self.assertNotIn("rke2-killall.sh", "\n".join(self.vm.calls()))
        self.assertNotIn("systemctl poweroff", self.vm.calls())

    def test_the_steps_run_in_the_order_of_the_design(self) -> None:
        self.assert_succeeds(self.vm.run())

        calls = self.vm.calls()
        expected = [
            f"-n meho delete secret -l {LABEL}",
            "-n meho delete secret meho-core-tls",
            "systemctl disable --now rke2-server",
            "rke2-killall.sh",
            f"loginctl terminate-user {BUILD_USER}",
            f"userdel -r {BUILD_USER}",
            "cloud-init clean --logs --machine-id",
            "meho-host admin-network none",
            "journalctl --rotate",
            "journalctl --vacuum-time=1s",
            "fstrim -av",
            "systemctl poweroff",
        ]
        positions = [
            next(i for i, call in enumerate(calls) if call.rstrip().endswith(line))
            for line in expected
        ]
        self.assertEqual(sorted(positions), positions, "\n".join(calls))
        self.assertEqual("systemctl poweroff", calls[-1])

    def test_a_secret_that_survives_the_delete_stops_before_anything_is_removed(self) -> None:
        self.vm.answer("secrets_stick", "1")

        result = self.vm.run()

        self.assert_fails_once(result, "meho-core-postgres-superuser", "Nothing was removed")
        self.assertTrue(self.vm.host_path("/var/lib/meho/unseal-key").exists())
        self.assertTrue(self.vm.host_path(f"{RKE2}/server/tls").exists())
        self.assertNotIn("systemctl poweroff", self.vm.calls())

    def test_a_failed_admin_network_none_stops_without_power_off(self) -> None:
        self.vm.answer("meho_host_rc", "1")

        result = self.vm.run()

        self.assertEqual(1, result.returncode, self.output(result))
        self.assertIn("[FAIL] clean.sh stopped at line", result.stderr)
        self.assertNotIn("systemctl poweroff", self.vm.calls())

    def test_the_build_user_name_is_an_option(self) -> None:
        self.vm.answer(
            "passwd", "root:x:0:0::/root:/bin/bash\nbuilder:x:1000:1000::/home/builder:/bin/bash\n"
        )
        shutil.rmtree(self.vm.host_path(f"/home/{BUILD_USER}"))
        self.vm.host_file("/home/builder/.ssh/authorized_keys", "fake key\n")

        result = self.vm.run("--build-user", "builder")

        self.assert_succeeds(result)
        self.assertIn("userdel -r builder", self.vm.calls())
        self.assertFalse(self.vm.host_path("/home/builder").exists())

    def test_the_build_host_name_is_replaced(self) -> None:
        self.assert_succeeds(self.vm.run())

        self.assertEqual("meho-appliance\n", self.vm.host_path("/etc/hostname").read_text())
        self.assertEqual(
            'tls-san:\n  - "meho-appliance"\nprofile: cis\n',
            self.vm.host_path("/etc/rancher/rke2/config.yaml").read_text(),
        )

    def test_os_packages_of_the_build_that_are_left_stop_the_clean(self) -> None:
        """Step 3 of the build copies the OS packages and removes their
        folder. When it stopped before that and the build goes on from step
        4, the clean stops, so the packages are never in the OVA."""
        self.vm.host_file("/var/lib/meho-os-debs/bash_5.2.21-2ubuntu4_amd64.deb", "a package\n")

        # The clean with its own check at the end, then the check alone.
        for arguments in ((), ("--check",)):
            with self.subTest(arguments=arguments):
                result = self.vm.run(*arguments)

                fail_line = self.assert_fails_once(result)
                self.assertEqual(
                    [
                        "[LEFT] /var/lib/meho-os-debs, the OS packages of the build, "
                        "which build.sh removes after its copy in step 3"
                    ],
                    self.left_lines(result),
                )
                self.assertIn(
                    "Destroy the build VM and run the build again from step 1.", fail_line
                )
                self.assertNotIn("fix clean.sh", fail_line)
                self.assertNotIn("systemctl poweroff", self.vm.calls())
                # The clean does not remove them: this build has no packages.
                self.assertTrue(self.vm.host_path("/var/lib/meho-os-debs").is_dir())

    def test_wrong_usage_is_exit_2(self) -> None:
        result = self.vm.run("--wrong")

        self.assertEqual(2, result.returncode)
        self.assertIn("unknown option: --wrong", result.stderr)


class CheckTests(CleanTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.assert_succeeds(self.vm.run())
        self.vm.answer("calls.log", "")

    def test_a_clean_machine_passes_and_is_not_powered_off(self) -> None:
        result = self.vm.run("--check")

        self.assert_succeeds(result)
        self.assertEqual([], self.left_lines(result))
        self.assertNotIn("systemctl poweroff", self.vm.calls())

    def test_each_leftover_is_found_and_named(self) -> None:
        # Planted file, what to remove after the check, the [LEFT] line.
        leftovers = {
            "a file under /var/lib/meho": (
                "/var/lib/meho/unseal-key",
                "/var/lib/meho/unseal-key",
                "files under /var/lib/meho",
            ),
            "the etcd database": (
                f"{RKE2}/server/db/etcd/db",
                f"{RKE2}/server/db",
                f"{RKE2}/server/db is still there",
            ),
            "the server certificates": (
                f"{RKE2}/server/tls/ca.key",
                f"{RKE2}/server/tls",
                f"{RKE2}/server/tls is still there",
            ),
            "the secrets key": (
                f"{RKE2}/server/cred/enc.json",
                f"{RKE2}/server/cred",
                f"{RKE2}/server/cred is still there",
            ),
            "a token file": (
                f"{RKE2}/server/node-token",
                f"{RKE2}/server/node-token",
                f"{RKE2}/server/node-token is still there",
            ),
            "agent state": (
                f"{RKE2}/agent/kubelet.kubeconfig",
                f"{RKE2}/agent/kubelet.kubeconfig",
                f"RKE2 state under {RKE2}/agent/ other than images/",
            ),
            "the node password": (
                "/etc/rancher/node/password",
                "/etc/rancher/node/password",
                "/etc/rancher/node/password is still there",
            ),
            "the kubeconfig": (
                "/etc/rancher/rke2/rke2.yaml",
                "/etc/rancher/rke2/rke2.yaml",
                "/etc/rancher/rke2/rke2.yaml is still there",
            ),
            "an SSH host key": (
                "/etc/ssh/ssh_host_rsa_key",
                "/etc/ssh/ssh_host_rsa_key",
                "SSH host keys under /etc/ssh",
            ),
            "the build's network file": (
                "/etc/netplan/60-meho-build.yaml",
                "/etc/netplan/60-meho-build.yaml",
                "/etc/netplan/60-meho-build.yaml is still there",
            ),
            "the kubelet's pod folders": (
                "/var/lib/kubelet/pods/uid-1/volumes/x",
                "/var/lib/kubelet",
                "/var/lib/kubelet is still there",
            ),
            "Canal's settings": (
                "/etc/cni/net.d/calico-kubeconfig",
                "/etc/cni",
                "/etc/cni is still there",
            ),
            "Canal's address state": (
                "/var/lib/cni/networks/x",
                "/var/lib/cni",
                "/var/lib/cni is still there",
            ),
            "the pods' log folders": (
                "/var/log/pods/x/0.log",
                "/var/log/pods",
                "/var/log/pods is still there",
            ),
            "the pods' log links": (
                "/var/log/containers/x.log",
                "/var/log/containers",
                "/var/log/containers is still there",
            ),
            "the install's answers": (
                "/etc/meho/values-place.yaml",
                "/etc/meho/values-place.yaml",
                "/etc/meho/values-place.yaml is still there",
            ),
            "the install record": (
                "/etc/meho/install.json",
                "/etc/meho/install.json",
                "/etc/meho/install.json is still there",
            ),
            "the build key in root's file": (
                "/root/.ssh/authorized_keys",
                "/root/.ssh/authorized_keys",
                "/root/.ssh/authorized_keys is still there",
            ),
            "the build user's home": (
                f"/home/{BUILD_USER}/x",
                f"/home/{BUILD_USER}",
                f"/home/{BUILD_USER} is still there",
            ),
        }
        for name, (planted, remove, line) in leftovers.items():
            with self.subTest(leftover=name):
                self.vm.host_file(planted, "left\n")
                try:
                    result = self.vm.run("--check")

                    self.assert_fails_once(result, "1 thing(s) are still on the machine")
                    self.assertEqual([f"[LEFT] {line}"], self.left_lines(result))
                finally:
                    target = self.vm.host_path(remove)
                    shutil.rmtree(target) if target.is_dir() else target.unlink()

    def test_the_build_host_name_is_found(self) -> None:
        self.vm.host_file("/etc/hostname", "meho-build\n")
        self.vm.host_file("/etc/hosts", f"127.0.1.1 {BUILD_HOSTNAME.upper()} meho-build\n")

        result = self.vm.run("--check")

        self.assert_fails_once(result, "2 thing(s) are still on the machine")
        self.assertEqual(
            [
                "[LEFT] /etc/hostname does not say meho-appliance",
                f"[LEFT] the build's host name {BUILD_HOSTNAME} in /etc/hosts",
            ],
            self.left_lines(result),
        )

    def test_a_machine_id_is_found(self) -> None:
        self.vm.host_file("/etc/machine-id", "0123456789abcdef0123456789abcdef\n")

        result = self.vm.run("--check")

        self.assert_fails_once(result)
        self.assertEqual(["[LEFT] a machine-id in /etc/machine-id"], self.left_lines(result))

    def test_the_build_user_is_found(self) -> None:
        self.vm.answer("passwd", f"{BUILD_USER}:x:1000:1000::/home/{BUILD_USER}:/bin/bash\n")

        result = self.vm.run("--check")

        self.assert_fails_once(result)
        self.assertEqual([f"[LEFT] the build user {BUILD_USER}"], self.left_lines(result))

    def test_rke2_that_starts_at_boot_is_found(self) -> None:
        self.vm.answer("rke2_enabled", "enabled\n")

        result = self.vm.run("--check")

        self.assert_fails_once(result)
        self.assertEqual(["[LEFT] rke2-server starts at boot"], self.left_lines(result))

    def test_a_pod_that_still_runs_is_found(self) -> None:
        self.vm.answer("pods_running", "1")

        result = self.vm.run("--check")

        self.assert_fails_once(result)
        self.assertEqual(
            ["[LEFT] a pod of RKE2 still runs (a containerd-shim process)"], self.left_lines(result)
        )

    def test_a_core_secret_is_found_while_the_database_exists(self) -> None:
        self.vm.host_file(f"{RKE2}/server/db/etcd/db", "left\n")
        self.vm.answer("secrets", "meho-core-tls -\nother -\n")

        result = self.vm.run("--check")

        self.assert_fails_once(result)
        self.assertEqual(
            [
                "[LEFT] Secrets of the core: secret/meho-core-tls",
                f"[LEFT] {RKE2}/server/db is still there",
            ],
            self.left_lines(result),
        )

    def test_a_kubectl_that_cannot_answer_is_found_while_the_database_exists(self) -> None:
        self.vm.host_file(f"{RKE2}/server/db/etcd/db", "left\n")
        self.vm.answer("secrets_get_rc", "1")

        result = self.vm.run("--check")

        self.assert_fails_once(result)
        self.assertEqual(
            [
                f"[LEFT] the Kubernetes database {RKE2}/server/db,"
                " and kubectl cannot list its Secrets",
                f"[LEFT] {RKE2}/server/db is still there",
            ],
            self.left_lines(result),
        )

    def test_what_must_stay_is_checked_too(self) -> None:
        must_stay = (
            f"{RKE2}/agent/images",
            f"{RKE2}/server/manifests",
            "/etc/systemd/system-preset/10-meho-appliance.preset",
            "/etc/rancher/rke2/config.yaml",
            "/etc/rancher/rke2/meho-pss.yaml",
            "/opt/meho/appliance/download/install.sh",
            "/etc/cloud/cloud-init.disabled",
            "/opt/meho/appliance/firststart/firststart.sh",
            "/etc/systemd/system/meho-banner.service",
            "/opt/meho/appliance/cis/ssg-ubuntu2404-ds.xml",
            "/etc/nftables.conf",
        )
        link = "/etc/systemd/system/multi-user.target.wants/meho-firststart.service"
        nftables = "/etc/systemd/system/sysinit.target.wants/nftables.service"
        expected = {path: f"{path} is missing; it must stay" for path in must_stay}
        expected[link] = f"{link} is missing, so first start would not run at the first boot"
        expected[nftables] = (
            f"{nftables} is missing, so nftables.service would not load the MEHO firewall at boot"
        )
        for path, line in expected.items():
            with self.subTest(path=path):
                target = self.vm.host_path(path)
                moved = self.vm.root / "moved"
                target.rename(moved)
                try:
                    result = self.vm.run("--check")

                    self.assert_fails_once(result)
                    self.assertEqual([f"[LEFT] {line}"], self.left_lines(result))
                finally:
                    moved.rename(target)

    def test_all_leftovers_are_listed_in_one_run(self) -> None:
        self.vm.host_file("/etc/ssh/ssh_host_rsa_key", "left\n")
        self.vm.host_file("/etc/rancher/node/password", "left\n")

        result = self.vm.run("--check")

        self.assert_fails_once(result, "2 thing(s) are still on the machine")
        self.assertEqual(2, len(self.left_lines(result)))


KEYRING = "/etc/apt/keyrings/meho-os-packages.gpg"
KEY = b"fake binary keyring\n"
KEY_SHA256 = hashlib.sha256(KEY).hexdigest()


class OsPackagesKeyCheckTests(CleanTestCase):
    """The check reads evoila's public key for the OS-package file once more,
    right before the power-off and the export."""

    def setUp(self) -> None:
        super().setUp()
        key = self.vm.host_path(KEYRING)
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_bytes(KEY)
        key.chmod(0o644)

    def clean(self) -> None:
        self.assert_succeeds(self.vm.run("--os-packages-key-sha256", KEY_SHA256))
        self.vm.answer("calls.log", "")

    def check(self):
        return self.vm.run("--check", "--os-packages-key-sha256", KEY_SHA256)

    def test_the_clean_keeps_the_key_and_the_check_passes(self) -> None:
        result = self.vm.run("--os-packages-key-sha256", KEY_SHA256)

        self.assert_succeeds(result)
        self.assertEqual(KEY, self.vm.host_path(KEYRING).read_bytes())
        self.assertIn("systemctl poweroff", self.vm.calls())

    def test_a_key_changed_after_the_first_read_back_stops_before_the_power_off(self) -> None:
        self.vm.host_path(KEYRING).write_bytes(b"another key\n")

        result = self.vm.run("--os-packages-key-sha256", KEY_SHA256)

        self.assert_fails_once(result)
        self.assertEqual(
            [
                f"[LEFT] {KEYRING} is not the key the build put there (owner root:root,"
                f" mode 0644, sha256 {KEY_SHA256})"
            ],
            self.left_lines(result),
        )
        self.assertNotIn("systemctl poweroff", self.vm.calls())

    def test_a_key_with_another_mode_is_found(self) -> None:
        self.clean()
        self.vm.host_path(KEYRING).chmod(0o666)

        result = self.check()

        self.assert_fails_once(result)
        self.assertEqual(1, len(self.left_lines(result)))

    def test_a_missing_key_is_found(self) -> None:
        self.clean()
        self.vm.host_path(KEYRING).unlink()

        result = self.check()

        self.assert_fails_once(result)
        self.assertEqual(
            [f"[LEFT] {KEYRING} is missing, so the appliance could not take OS updates"],
            self.left_lines(result),
        )

    def test_without_the_option_the_key_is_not_checked(self) -> None:
        self.vm.host_path(KEYRING).unlink()

        self.assert_succeeds(self.vm.run())

    def test_a_value_that_is_not_a_sha256_is_wrong_usage(self) -> None:
        result = self.vm.run("--os-packages-key-sha256", "not-a-sha256")

        self.assertEqual(2, result.returncode, self.output(result))
        self.assertIn("needs a sha256", result.stderr)


if __name__ == "__main__":
    unittest.main()
