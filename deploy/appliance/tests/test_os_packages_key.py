#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of evoila's public key for the OS-package file in build.sh.

build.sh runs against the stub govc of test_build.py, and against a stub
ssh and scp that keep the build VM's files in a local folder. The keys are
made fresh in each run, as in test_release_files.py. The stub dpkg -i
unpacks the package meho-os-packages-keyring into the "image". One test then signs an
OS-package file with the test key (os-packages.sh) and lets the checks of
install.sh --os-packages read it with the keyring the build put into the
"image". They need gpg, apt-ftparchive, dpkg-deb and apt-get; the CI job
sets MEHO_REQUIRE_APT_CHECK=1, which turns a skip into a failure.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

# Modules, not names: a TestCase class imported by name would run twice.
import test_build
import test_release_files as release_files

KEYRING = "/etc/apt/keyrings/meho-os-packages.gpg"
# The key in deploy/appliance/os-packages-key.asc. A change of that file
# must change this line too.
REAL_FINGERPRINT = "9890C588F75999F409F9F0417177C597B4C114E5"
INSTALL = "sudo dpkg -i meho-os-packages-keyring.deb"

# The build VM's files are under $VM_ROOT. scp of the keyring package lands
# in the build user's home; dpkg -i unpacks it into $VM_ROOT and notes it
# as installed; the read-back answers from there, or $VM_STAT when a test
# sets it.
STUB_SCP = """#!/usr/bin/env bash
printf 'scp %s\\n' "$*" >>"$SSH_LOG"
args=("$@")
case ${args[-1]} in
    *:meho-os-packages-keyring.deb) mkdir -p "$VM_ROOT/home" && cp "${args[-2]}" "$VM_ROOT/home/meho-os-packages-keyring.deb" ;;
esac
"""

STUB_SSH = """#!/usr/bin/env bash
printf '%s\\n' "$*" >>"$SSH_LOG"
key=$VM_ROOT/etc/apt/keyrings/meho-os-packages.gpg
case "$*" in
    *"dpkg -i meho-os-packages-keyring.deb"*)
        dpkg-deb -x "$VM_ROOT/home/meho-os-packages-keyring.deb" "$VM_ROOT" &&
            rm "$VM_ROOT/home/meho-os-packages-keyring.deb" && touch "$VM_ROOT/installed" ;;
    *"dpkg-query"*)
        [[ -z ${VM_STAT:-} ]] || { printf '%s\\n' "$VM_STAT"; exit 0; }
        [[ -e $VM_ROOT/installed ]] || exit 1
        printf 'install ok installed\\nroot:root 644\\n%s  /etc/apt/keyrings/meho-os-packages.gpg\\n' "$(sha256sum <"$key" | cut -d ' ' -f 1)" ;;
esac
"""


def setUpModule() -> None:
    release_files.setUpModule()


class OsPackagesKeyTest(unittest.TestCase):
    # The setup and the run of test_build.py, borrowed, not inherited, so
    # its tests do not run again here.
    build_setup = test_build.BuildWithoutVmInfoTest.setUp
    run_build = test_build.BuildWithoutVmInfoTest.run_build
    gpg: release_files.Gpg
    keys_dir: tempfile.TemporaryDirectory[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.keys_dir = tempfile.TemporaryDirectory(prefix="meho-gpg-")
        cls.gpg = release_files.Gpg(Path(cls.keys_dir.name))
        cls.secret = {
            "test": cls.gpg.make_key("test", release_files.TEST_UID)[0],
            # A key like the real one: sign only, no expiry date. Without
            # "never", gpg gives the key a default expiry date.
            "real": cls.gpg.make_key("real", release_files.OTHER_UID, "sign", "never")[0],
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls.gpg.stop()
        cls.keys_dir.cleanup()

    def setUp(self) -> None:
        self.build_setup()
        for name, body in (("scp", STUB_SCP), ("ssh", STUB_SSH)):
            stub = self.root / "bin" / name
            stub.write_text(body)
            stub.chmod(0o755)
        self.vm = self.root / "vm"
        self.env["VM_ROOT"] = str(self.vm)

    def key_file(self, name: str, text: str | bytes | None = None) -> Path:
        """An armored public key in a file, as os-packages-key.asc holds it."""
        path = self.root / f"{name}.asc"
        if text is None:
            text = self.gpg.run(name, "--armor", "--export")
        path.write_bytes(text.encode() if isinstance(text, str) else text)
        self.env["MEHO_OS_PACKAGES_PUBLIC_KEY_FILE"] = str(path)
        return path

    def release(self, fingerprint: str) -> None:
        self.env["MEHO_RELEASE"] = "1"
        self.env["MEHO_OS_PACKAGES_KEY_FINGERPRINT"] = fingerprint

    def image_keyring(self) -> Path:
        return self.vm / KEYRING.lstrip("/")

    def ssh_lines(self) -> str:
        return self.ssh_log.read_text() if self.ssh_log.exists() else ""

    def assert_stopped_before_the_build_vm(
        self, result: subprocess.CompletedProcess[str], words: str
    ) -> None:
        self.assertEqual(1, result.returncode, result.stdout)
        self.assertIn(words, result.stderr)
        self.assertFalse(self.log.exists(), "build.sh called govc")
        self.assertEqual("", self.ssh_lines())

    # Step 3 stops later at the CIS content, which the stub curl does not
    # fetch; the key is in place before that.

    def test_a_test_build_puts_the_key_into_the_image_and_apt_accepts_a_file_signed_with_it(
        self,
    ) -> None:
        self.key_file("test")

        result = self.run_build("--from-step", "3")

        fingerprint = self.gpg.fingerprint("test")
        self.assertIn(
            f"[ok]   meho-os-packages-keyring {test_build.VERSION} holds the public key(s) {fingerprint}",
            result.stdout,
        )
        self.assertIn(
            f"[ok]   evoila's public key for the OS-package file is in {KEYRING} (root:root, 0644), "
            "from the package meho-os-packages-keyring",
            result.stdout,
        )
        self.assertIn(INSTALL, self.ssh_lines())
        keyring = self.image_keyring().read_bytes()
        # Binary, as signed-by reads a .gpg file, not the armored text.
        self.assertFalse(keyring.startswith(b"-----BEGIN"))
        self.assertEqual(self.gpg.run("test", "--export"), keyring)

        package_file = self.sign_os_packages("test")
        check = self.installer_key_check(package_file)

        self.assertEqual(0, check.returncode, check.stdout + check.stderr)
        self.assertIn(
            f"[ok]   apt checked the signature of the OS-package file with {KEYRING}",
            check.stdout,
        )

    def test_apt_refuses_a_file_signed_with_another_key(self) -> None:
        self.key_file("test")
        self.run_build("--from-step", "3")

        check = self.installer_key_check(self.sign_os_packages("real"))

        self.assertEqual(1, check.returncode, check.stdout)
        self.assertIn("apt could not read the OS-package file", check.stderr)

    def sign_os_packages(self, signer: str) -> Path:
        """An OS-package file with one package, made by os-packages.sh and
        signed with the key of the home <signer>."""
        tree = self.root / "deb-tree"
        (tree / "DEBIAN").mkdir(parents=True)
        (tree / "DEBIAN" / "control").write_text(
            "Package: meho-test\nVersion: 1.0\nArchitecture: all\n"
            "Maintainer: MEHO tests <tests@example.invalid>\nDescription: a package for the test\n"
        )
        debs = self.root / "debs"
        debs.mkdir()
        subprocess.run(
            ["dpkg-deb", "--build", str(tree), str(debs / "meho-test_1.0_all.deb")],
            check=True,
            capture_output=True,
        )
        out = self.root / "os-packages"
        env = {k: v for k, v in self.env.items() if not k.startswith("MEHO_")}
        env["MEHO_OS_PACKAGES_SIGNING_KEY"] = self.secret[signer]
        env["MEHO_OS_PACKAGES_PUBLIC_KEY_FILE"] = str(
            self.gpg.public_file(self.root / f"{signer}-public.asc", signer)
        )
        subprocess.run(
            [str(release_files.OS_PACKAGES), test_build.VERSION, str(debs), str(out)],
            env=env, check=True, capture_output=True, timeout=120,
        )  # fmt: skip
        return out / f"meho-appliance-{test_build.VERSION}-os-packages.tar"

    def installer_key_check(self, package_file: Path) -> subprocess.CompletedProcess[str]:
        """The checks of install.sh --os-packages up to apt's signature
        check, on the "image" as the machine."""
        script = (
            "set -Eeuo pipefail\n"
            "source lib/common.sh && source lib/update.sh\n"
            'check_os_packages "$1"\n'
            'unpack_os_packages "$1"\n'
            'read_os_packages_index "$OS_PACKAGES_WORK"\n'
        )
        return subprocess.run(
            ["bash", "-c", script, "check", str(package_file)],
            cwd=release_files.LINUX_SERVER,
            env={"PATH": os.environ["PATH"], "MEHO_TEST_ROOT": str(self.vm), "LC_ALL": "C"},
            capture_output=True, text=True, timeout=120, check=False,
        )  # fmt: skip

    def test_a_build_without_the_key_file_goes_on_without_the_key(self) -> None:
        result = self.run_build("--from-step", "3")

        self.assertIn(
            "[note] there is no public key for the OS-package file at "
            f"{self.root / 'no-key.asc'}. This OVA gets no {KEYRING}, so install.sh "
            "--os-packages will not run on it.",
            result.stdout,
        )
        self.assertIn("meho-firststart.service", self.ssh_lines())
        self.assertNotIn("meho-os-packages", self.ssh_lines())
        self.assertFalse(self.image_keyring().exists())

    def test_a_release_build_without_the_key_file_stops_before_the_build_vm(self) -> None:
        self.release(self.gpg.fingerprint("real"))

        result = self.run_build()

        self.assert_stopped_before_the_build_vm(
            result, "There is no public key for the OS-package file at"
        )
        self.assertIn("the release owner adds evoila's public key there", result.stderr)

    def test_a_release_build_with_the_test_key_stops_before_the_build_vm(self) -> None:
        self.key_file("test")
        # Even when the fingerprint variable names the test key.
        self.release(self.gpg.fingerprint("test"))

        result = self.run_build()

        self.assert_stopped_before_the_build_vm(result, "is a test key")

    def test_a_release_build_with_the_real_key_goes_on(self) -> None:
        self.key_file("real")
        fingerprint = self.gpg.fingerprint("real")
        spaced = " ".join(fingerprint.lower()[i : i + 4] for i in range(0, 40, 4))
        self.release(spaced)
        # The build then stops at the next check, before any change.
        self.found.write_text(f"/dc/vm/meho-appliance/{test_build.VM}\n")

        result = self.run_build()

        self.assertIn(f"holds the public key(s) {fingerprint}", result.stdout)
        self.assertIn(f"The VM {test_build.VM} already exists in vCenter.", result.stderr)

    def test_a_release_build_with_a_key_that_expires_stops(self) -> None:
        self.gpg.run(
            "expiring", "--quick-generate-key", release_files.OTHER_UID, "ed25519", "sign", "1y"
        )
        self.key_file("expiring")
        self.release(self.gpg.fingerprint("expiring"))

        result = self.run_build()

        self.assert_stopped_before_the_build_vm(result, "has an expiry date")

    def test_the_key_file_in_the_repository_passes_a_release_build(self) -> None:
        del self.env["MEHO_OS_PACKAGES_PUBLIC_KEY_FILE"]
        self.release(REAL_FINGERPRINT)
        # The build then stops at the next check, before any change.
        self.found.write_text(f"/dc/vm/meho-appliance/{test_build.VM}\n")

        result = self.run_build()

        self.assertIn(f"holds the public key(s) {REAL_FINGERPRINT}", result.stdout)
        self.assertIn(f"The VM {test_build.VM} already exists in vCenter.", result.stderr)

    def test_a_release_build_without_the_fingerprint_stops(self) -> None:
        self.key_file("real")
        for value in ("", "not a fingerprint"):
            with self.subTest(value=value):
                self.release(value)

                result = self.run_build()

                self.assert_stopped_before_the_build_vm(
                    result, "The fingerprint of the real signing key is not set up."
                )

    def test_a_key_with_another_fingerprint_stops_also_in_a_test_build(self) -> None:
        self.key_file("test")
        self.env["MEHO_OS_PACKAGES_KEY_FINGERPRINT"] = self.gpg.fingerprint("real")

        result = self.run_build()

        self.assert_stopped_before_the_build_vm(result, "does not hold the signing key")

    def test_a_secret_key_in_the_file_stops_without_printing_it(self) -> None:
        self.key_file("secret", self.secret["test"])

        result = self.run_build()

        self.assert_stopped_before_the_build_vm(result, "holds a secret key")
        body = self.secret["test"].splitlines()[2]
        self.assertNotIn(body, result.stdout + result.stderr)

    def test_two_keys_for_a_key_change_go_into_the_image(self) -> None:
        self.env["MEHO_OS_PACKAGES_PUBLIC_KEY_FILE"] = str(
            self.gpg.public_file(self.root / "both.asc", "test", "real")
        )
        self.env["MEHO_OS_PACKAGES_KEY_FINGERPRINT"] = self.gpg.fingerprint("real")

        result = self.run_build("--from-step", "3")

        self.assertIn(INSTALL, self.ssh_lines())
        self.assertEqual(
            sorted([self.gpg.fingerprint("test"), self.gpg.fingerprint("real")]),
            self.gpg.fingerprints(self.image_keyring()),
            result.stdout + result.stderr,
        )

    def test_three_keys_in_the_file_stop(self) -> None:
        self.gpg.run("third", "--quick-generate-key", release_files.OTHER_UID, "ed25519")
        self.env["MEHO_OS_PACKAGES_PUBLIC_KEY_FILE"] = str(
            self.gpg.public_file(self.root / "three.asc", "test", "real", "third")
        )

        result = self.run_build()

        self.assert_stopped_before_the_build_vm(result, "holds 3 keys")

    def test_a_file_that_is_not_a_key_stops(self) -> None:
        self.key_file("garbage", "not a key\n")

        result = self.run_build()

        self.assert_stopped_before_the_build_vm(result, "gpg cannot read the public key")

    def test_a_keyring_package_that_is_not_installed_stops(self) -> None:
        self.key_file("test")
        self.env["VM_STAT"] = "unknown ok not-installed"

        result = self.run_build("--from-step", "3")

        self.assertEqual(1, result.returncode, result.stdout)
        self.assertIn("the package meho-os-packages-keyring must be installed", result.stderr)
        self.assertNotIn("harden.sh", self.ssh_lines())

    def test_a_key_that_is_not_right_on_the_build_vm_stops(self) -> None:
        self.key_file("test")
        self.env["VM_STAT"] = "root:root 600"

        result = self.run_build("--from-step", "3")

        self.assertEqual(1, result.returncode, result.stdout)
        self.assertIn("The public key on the build VM is not as sent", result.stderr)
        self.assertNotIn("harden.sh", self.ssh_lines())


if __name__ == "__main__":
    unittest.main()
