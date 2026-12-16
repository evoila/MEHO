#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of os-packages.sh, os-packages-keyring.sh and upload-release.sh.

os-packages.sh runs for real with gpg, apt-ftparchive and apt-get. The test
keys are made fresh in each run and never leave the temporary folder. The
test key's user id says it is a test key; the release path refuses it.
KeyChangeTests run the checks of install.sh --os-packages and the real apt
on a machine folder through a key change.
upload-release.sh runs against a stand-in for gcloud that keeps its
"bucket" in a local folder. They need gpg, apt-ftparchive, dpkg-deb and
apt-get; the CI job sets MEHO_REQUIRE_APT_CHECK=1, which turns a skip into
a failure.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

APPLIANCE = Path(__file__).resolve().parents[1]
OS_PACKAGES = APPLIANCE / "os-packages.sh"
KEYRING_SCRIPT = APPLIANCE / "os-packages-keyring.sh"
KEYRING = "/etc/apt/keyrings/meho-os-packages.gpg"
KEYRING_PACKAGE = "meho-os-packages-keyring"
UPLOAD = APPLIANCE / "upload-release.sh"
WORKFLOW = APPLIANCE.parents[1] / ".github" / "workflows" / "appliance-build.yml"
LINUX_SERVER = APPLIANCE.parent / "linux-server"
VERSION = "0.38.0"
TEST_UID = "MEHO TEST KEY - NEVER FOR A RELEASE <test-key@example.invalid>"
OTHER_UID = "MEHO other signer <signer@example.invalid>"
REQUIRED = os.environ.get("MEHO_REQUIRE_APT_CHECK") == "1"
TOOLS = ("gpg", "apt-ftparchive", "dpkg-deb", "apt-get")

STUB_GCLOUD = """#!/usr/bin/env bash
# A stand-in for "gcloud storage": the bucket is the folder $STORE.
echo "$*" >>"$GCLOUD_LOG"
[[ $1 == storage ]] || exit 2
shift
case $1 in
    ls)
        [[ -z ${GCLOUD_FAIL:-} ]] || {
            echo "ERROR: (gcloud.storage.ls) [sa@example.invalid] does not have permission" >&2
            exit 1
        }
        path=${2#gs://}
        [[ -d $STORE/${path%%/*} ]] || {
            echo "ERROR: (gcloud.storage.ls) gs://${path%%/*} not found: 404." >&2
            exit 1
        }
        [[ -e $STORE/$path ]] || {
            echo "ERROR: (gcloud.storage.ls) One or more URLs matched no objects." >&2
            exit 1
        }
        echo "$2" ;;
    cp)
        shift
        clobber=1
        [[ $1 == --no-clobber ]] && { clobber=0; shift; }
        src=$1 dst=$2
        if [[ $src == gs://* ]]; then
            cp "$STORE/${src#gs://}" "$dst"
        else
            target=$STORE/${dst#gs://}
            mkdir -p "$(dirname "$target")"
            if [[ ( -e $target || -n ${GCLOUD_SKIP:-} ) && $clobber == 0 ]]; then
                echo "Skipping existing destination item (no-clobber): $dst" >&2
                exit 0
            fi
            cp "$src" "$target"
        fi ;;
    *) exit 2 ;;
esac
"""


def missing_tools() -> list[str]:
    return [tool for tool in TOOLS if shutil.which(tool) is None]


def setUpModule() -> None:
    missing = missing_tools()
    if missing:
        reason = f"{', '.join(missing)} not on PATH"
        if REQUIRED:
            raise AssertionError(f"MEHO_REQUIRE_APT_CHECK=1, but {reason}")
        raise unittest.SkipTest(reason)


class Gpg:
    """Keys in their own home folders, made fresh for the test."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def home(self, name: str) -> Path:
        return self.root / name

    def run(self, name: str, *args: str) -> bytes:
        home = self.home(name)
        home.mkdir(mode=0o700, exist_ok=True)
        result = subprocess.run(
            [
                "gpg",
                "--batch",
                "--quiet",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                *args,
            ],
            env={**os.environ, "GNUPGHOME": str(home)},
            capture_output=True,
            check=True,
            timeout=60,
        )
        return result.stdout

    def fingerprint(self, name: str) -> str:
        lines = self.run(name, "--list-secret-keys", "--with-colons").decode()
        return next(
            line.split(":")[9] for line in lines.splitlines() if line.startswith("fpr:")
        )

    def make_key(self, name: str, uid: str, *usage: str) -> tuple[str, bytes]:
        self.run(name, "--quick-generate-key", uid, "ed25519", *usage)
        return self.run(name, "--armor", "--export-secret-keys").decode(), self.run(
            name, "--export"
        )

    def public_file(self, path: Path, *names: str) -> Path:
        """The armored public keys of the homes <names> in one file,
        exported with one command, as os-packages-key.asc holds them."""
        together = "+".join(names)
        for name in names:
            path.write_bytes(self.run(name, "--export"))
            self.run(together, "--import", str(path))
        path.write_bytes(self.run(together, "--armor", "--export"))
        return path

    def fingerprints(self, keyring: Path) -> list[str]:
        """The fingerprints of the primary keys in a binary keyring."""
        lines = self.run("show", "--show-keys", "--with-colons", str(keyring)).decode()
        fingerprints, primary = [], False
        for line in lines.splitlines():
            fields = line.split(":")
            if fields[0] == "pub":
                primary = True
            elif fields[0] == "fpr" and primary:
                fingerprints.append(fields[9])
                primary = False
        return sorted(fingerprints)

    def stop(self) -> None:
        for home in self.root.iterdir():
            subprocess.run(
                ["gpgconf", "--kill", "gpg-agent"],
                env={**os.environ, "GNUPGHOME": str(home)},
                capture_output=True,
                check=False,
            )


class ReleaseFilesCase(unittest.TestCase):
    gpg: Gpg
    keys: dict[str, tuple[str, bytes]]
    keys_dir: tempfile.TemporaryDirectory[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.keys_dir = tempfile.TemporaryDirectory(prefix="meho-gpg-")
        cls.gpg = Gpg(Path(cls.keys_dir.name))
        cls.keys = {
            "test": cls.gpg.make_key("test", TEST_UID),
            # Like the real key: a release refuses a key with an expiry date.
            "real": cls.gpg.make_key("real", OTHER_UID, "sign", "never"),
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls.gpg.stop()
        cls.keys_dir.cleanup()

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.debs = self.root / "debs"
        self.out = self.root / "out"
        self.debs.mkdir()


class OsPackagesTests(ReleaseFilesCase):
    def make_deb(
        self, name: str = "meho-test", version: str = "1.0", file_name: str = ""
    ) -> Path:
        tree = self.root / f"{name}-tree"
        (tree / "DEBIAN").mkdir(parents=True)
        (tree / "DEBIAN" / "control").write_text(
            f"Package: {name}\nVersion: {version}\nArchitecture: all\n"
            "Maintainer: MEHO tests <tests@example.invalid>\nDescription: a package for the test\n"
        )
        (tree / "payload.txt").write_text("payload\n")
        deb = self.debs / (file_name or f"{name}_{version}_all.deb")
        subprocess.run(
            ["dpkg-deb", "--build", str(tree), str(deb)],
            check=True,
            capture_output=True,
        )
        return deb

    def run_script(
        self, key: str | None, release: bool = False, **extra: str
    ) -> subprocess.CompletedProcess[str]:
        """A release run gets the fingerprint of the "real" key, unless the
        test gives MEHO_OS_PACKAGES_KEY_FINGERPRINT itself. The public key
        file holds the public key of the signing key (of the test key when
        the key is not one of self.keys), unless the test gives
        MEHO_OS_PACKAGES_PUBLIC_KEY_FILE itself."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("MEHO_")}
        signer = next((n for n, (secret, _) in self.keys.items() if secret == key), "test")
        env["MEHO_OS_PACKAGES_PUBLIC_KEY_FILE"] = str(
            self.gpg.public_file(self.root / f"{signer}.asc", signer)
        )
        if key is not None:
            env["MEHO_OS_PACKAGES_SIGNING_KEY"] = key
        if release:
            env["MEHO_RELEASE"] = "1"
            env["MEHO_OS_PACKAGES_KEY_FINGERPRINT"] = self.gpg.fingerprint("real")
        env.update(extra)
        return subprocess.run(
            [str(OS_PACKAGES), VERSION, str(self.debs), str(self.out)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    @property
    def package_file(self) -> Path:
        return self.out / f"meho-appliance-{VERSION}-os-packages.tar"

    def unpack(self, folder: Path) -> Path:
        with tarfile.open(self.package_file) as archive:
            archive.extractall(folder, filter="data")
        return folder

    def apt_update(
        self, repo: Path, public_key: bytes
    ) -> subprocess.CompletedProcess[str]:
        """Read the repository with the real apt, as install.sh does it: a
        sources list of its own and signed-by with the public key."""
        keyring = self.root / "keyring.gpg"
        keyring.write_bytes(public_key)
        lists = self.root / "lists"
        (lists / "partial").mkdir(parents=True, exist_ok=True)
        sources = self.root / "os-packages.list"
        sources.write_text(f"deb [signed-by={keyring}] file:{repo} ./\n")
        self.apt_options = [
            "-o", f"Dir::Etc::SourceList={sources}",
            "-o", f"Dir::Etc::SourceParts={self.root / 'sources.list.d'}",
            "-o", f"Dir::State::Lists={lists}",
            "-o", f"Dir::Cache={self.root / 'cache'}",
            "-o", f"Dir::State::status={self.root / 'status'}",
            "-o", "APT::Sandbox::User=",
        ]  # fmt: skip
        (self.root / "status").write_text("")
        return subprocess.run(
            ["apt-get", *self.apt_options, "update", "--error-on=any"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def test_apt_accepts_the_file_with_the_matching_public_key(self) -> None:
        self.make_deb()
        key, public = self.keys["test"]

        result = self.run_script(key)

        self.assertEqual(0, result.returncode, result.stderr)
        with tarfile.open(self.package_file) as archive:
            names = archive.getnames()
        self.assertEqual(
            [
                "./InRelease",
                "./Packages",
                "./meho-test_1.0_all.deb",
                f"./{KEYRING_PACKAGE}_{VERSION}_all.deb",
            ],
            names,
        )
        repo = self.unpack(self.root / "repo")
        self.assertIn(" Packages\n", (repo / "InRelease").read_text())
        update = self.apt_update(repo, public)
        self.assertEqual(0, update.returncode, update.stderr)
        self.assertIn("meho-test", subprocess.run(
            ["apt-cache", *self.apt_options, "policy", "meho-test"],
            capture_output=True, text=True, check=False,
        ).stdout)  # fmt: skip

    def installer_check(self) -> subprocess.CompletedProcess[str]:
        """Run the archive check of install.sh --os-packages on the file."""
        machine = self.root / "machine"
        keyring = machine / "etc/apt/keyrings/meho-os-packages.gpg"
        keyring.parent.mkdir(parents=True)
        keyring.write_bytes(b"key\n")
        return subprocess.run(
            [
                "bash",
                "-c",
                'source lib/common.sh && source lib/update.sh && check_os_packages "$1"',
                "check",
                str(self.package_file),
            ],
            cwd=LINUX_SERVER,
            env={**os.environ, "MEHO_TEST_ROOT": str(machine)},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_a_package_with_an_epoch_gets_a_name_the_installer_accepts(
        self,
    ) -> None:
        # apt download names this package meho-test_2%3a1.0_all.deb.
        self.make_deb(version="2:1.0", file_name="meho-test_2%3a1.0_all.deb")
        key, public = self.keys["test"]

        result = self.run_script(key)

        self.assertEqual(0, result.returncode, result.stderr)
        with tarfile.open(self.package_file) as archive:
            names = archive.getnames()
        self.assertEqual(
            [
                "./InRelease",
                "./Packages",
                "./meho-test_1.0_all.deb",
                f"./{KEYRING_PACKAGE}_{VERSION}_all.deb",
            ],
            names,
        )
        check = self.installer_check()
        self.assertEqual(0, check.returncode, check.stderr)
        self.assertIn("Number of .deb files: 2", check.stdout)
        repo = self.unpack(self.root / "repo")
        self.assertIn(
            "Filename: ./meho-test_1.0_all.deb", (repo / "Packages").read_text()
        )
        self.assertEqual(0, self.apt_update(repo, public).returncode)

    def test_two_files_of_the_same_package_version_stop(self) -> None:
        deb = self.make_deb()
        shutil.copy(deb, self.debs / "copy.deb")

        result = self.run_script(self.keys["test"][0])

        self.assertEqual(1, result.returncode)
        self.assertIn("the same package version: meho-test_1.0_all.deb", result.stderr)
        self.assertFalse(self.package_file.exists())

    def test_a_file_that_is_not_a_package_stops(self) -> None:
        (self.debs / "broken.deb").write_bytes(b"not a package\n")

        result = self.run_script(self.keys["test"][0])

        self.assertEqual(1, result.returncode)
        self.assertIn("dpkg-deb cannot read broken.deb", result.stderr)
        self.assertFalse(self.package_file.exists())

    def test_apt_refuses_the_file_with_another_public_key(self) -> None:
        self.make_deb()
        self.run_script(self.keys["test"][0])
        repo = self.unpack(self.root / "repo")

        update = self.apt_update(repo, self.keys["real"][1])

        self.assertNotEqual(0, update.returncode)

    def test_apt_refuses_a_deb_changed_after_signing(self) -> None:
        deb = self.make_deb()
        key, public = self.keys["test"]
        self.run_script(key)
        repo = self.unpack(self.root / "repo")
        (repo / deb.name).write_bytes(deb.read_bytes() + b"changed")
        self.assertEqual(0, self.apt_update(repo, public).returncode)

        download = self.root / "download"
        download.mkdir()
        result = subprocess.run(
            ["apt-get", *self.apt_options, "download", "meho-test"],
            cwd=download, capture_output=True, text=True, timeout=120, check=False,
        )  # fmt: skip

        self.assertNotEqual(0, result.returncode)
        self.assertEqual([], list(download.iterdir()))

    def test_the_key_can_come_from_a_file(self) -> None:
        self.make_deb()
        key_file = self.root / "key.asc"
        key_file.write_text(self.keys["test"][0])

        result = self.run_script(None, MEHO_OS_PACKAGES_SIGNING_KEY_FILE=str(key_file))

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(self.package_file.is_file())

    def test_a_release_with_the_test_key_stops(self) -> None:
        self.make_deb()

        # Even when the fingerprint variable names the test key.
        result = self.run_script(
            self.keys["test"][0],
            release=True,
            MEHO_OS_PACKAGES_KEY_FINGERPRINT=self.gpg.fingerprint("test"),
        )

        self.assertEqual(1, result.returncode)
        self.assertIn("This is a test key", result.stderr)
        self.assertFalse(self.package_file.exists())

    def test_a_release_with_another_key_is_signed(self) -> None:
        self.make_deb()
        key, public = self.keys["real"]

        result = self.run_script(key, release=True)

        self.assertEqual(0, result.returncode, result.stderr)
        repo = self.unpack(self.root / "repo")
        self.assertEqual(0, self.apt_update(repo, public).returncode)

    def test_a_release_with_the_fingerprint_in_another_form_is_signed(
        self,
    ) -> None:
        self.make_deb()
        fingerprint = self.gpg.fingerprint("real").lower()
        spaced = " ".join(fingerprint[i : i + 4] for i in range(0, 40, 4))

        result = self.run_script(
            self.keys["real"][0], release=True, MEHO_OS_PACKAGES_KEY_FINGERPRINT=spaced
        )

        self.assertEqual(0, result.returncode, result.stderr)

    def test_a_release_with_a_key_of_another_fingerprint_stops(self) -> None:
        self.make_deb()
        (self.root / "gpg").mkdir()
        other = Gpg(self.root / "gpg")
        self.addCleanup(other.stop)
        key, _ = other.make_key("other", OTHER_UID)

        result = self.run_script(key, release=True)

        self.assertEqual(1, result.returncode)
        self.assertIn("The signing key is not the real key", result.stderr)
        self.assertFalse(self.package_file.exists())

    def test_a_release_without_the_fingerprint_stops(self) -> None:
        self.make_deb()

        for value in ("", "not a fingerprint"):
            with self.subTest(value=value):
                result = self.run_script(
                    self.keys["real"][0],
                    release=True,
                    MEHO_OS_PACKAGES_KEY_FINGERPRINT=value,
                )

                self.assertEqual(1, result.returncode)
                self.assertIn(
                    "The fingerprint of the real signing key is not set up",
                    result.stderr,
                )
        self.assertFalse(self.package_file.exists())

    def test_a_release_never_reads_the_key_file(self) -> None:
        self.make_deb()
        key_file = self.root / "key.asc"
        key_file.write_text(self.keys["real"][0])

        result = self.run_script(
            None, release=True, MEHO_OS_PACKAGES_SIGNING_KEY_FILE=str(key_file)
        )

        self.assertEqual(1, result.returncode)
        self.assertIn("The signing key is not set up", result.stderr)
        self.assertFalse(self.package_file.exists())

    def test_a_release_without_the_key_stops_with_a_plain_message(self) -> None:
        self.make_deb()

        for key in (None, ""):
            with self.subTest(key=key):
                result = self.run_script(key, release=True)

                self.assertEqual(1, result.returncode)
                self.assertIn(
                    "The signing key is not set up. The release owner adds it.",
                    result.stderr,
                )
        self.assertFalse(self.package_file.exists())

    def test_a_key_that_gpg_cannot_read_stops(self) -> None:
        self.make_deb()

        result = self.run_script("not a key")

        self.assertEqual(1, result.returncode)
        self.assertIn("gpg cannot read the signing key", result.stderr)
        self.assertNotIn(
            "not a key", result.stderr.replace("cannot read the signing key", "")
        )

    def test_a_folder_without_packages_stops(self) -> None:
        result = self.run_script(self.keys["test"][0])

        self.assertEqual(1, result.returncode)
        self.assertIn("There is no .deb file", result.stderr)

    def test_a_keyring_without_the_signing_key_stops(self) -> None:
        self.make_deb()
        public = self.gpg.public_file(self.root / "real-only.asc", "real")

        result = self.run_script(
            self.keys["test"][0], MEHO_OS_PACKAGES_PUBLIC_KEY_FILE=str(public)
        )

        self.assertEqual(1, result.returncode)
        self.assertIn(
            f"does not hold the signing key {self.gpg.fingerprint('test')}", result.stderr
        )
        self.assertFalse(self.package_file.exists())

    def test_two_signing_keys_stop(self) -> None:
        self.make_deb()

        result = self.run_script(self.keys["test"][0] + self.keys["real"][0])

        self.assertEqual(1, result.returncode)
        self.assertIn("The signing key holds more than one key", result.stderr)
        self.assertFalse(self.package_file.exists())

    def test_a_keyring_package_in_the_folder_stops(self) -> None:
        self.make_deb(KEYRING_PACKAGE, "9.9.9")

        result = self.run_script(self.keys["test"][0])

        self.assertEqual(1, result.returncode)
        self.assertIn(f"holds a package {KEYRING_PACKAGE}", result.stderr)
        self.assertFalse(self.package_file.exists())

    def test_the_script_leaves_no_key_behind(self) -> None:
        self.make_deb()
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)

        result = self.run_script(self.keys["test"][0], TMPDIR=str(tmp))

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([], list(tmp.iterdir()))


class KeyringPackageTests(ReleaseFilesCase):
    """os-packages-keyring.sh: the package that brings the key."""

    def make(self, version: str, *names: str) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("MEHO_")}
        public = self.gpg.public_file(self.root / "public.asc", *names)
        # A strict umask, as on a hardened runner: the modes in the package
        # must not depend on it.
        return subprocess.run(
            ["bash", "-c", 'umask 077 && exec "$0" "$@"', str(KEYRING_SCRIPT),
             version, str(public), str(self.out)],
            env=env, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip

    def test_the_package_holds_only_the_keyring_and_it_is_no_configuration_file(
        self,
    ) -> None:
        result = self.make(VERSION, "test")

        self.assertEqual(0, result.returncode, result.stderr)
        deb = self.out / f"{KEYRING_PACKAGE}_{VERSION}_all.deb"
        listing = subprocess.run(
            ["dpkg-deb", "--contents", str(deb)], capture_output=True, text=True, check=True
        ).stdout
        entries = [(f[0], f[1], f[-1]) for f in map(str.split, listing.splitlines())]
        self.assertEqual(
            [
                ("drwxr-xr-x", "root/root", "./"),
                ("drwxr-xr-x", "root/root", "./etc/"),
                ("drwxr-xr-x", "root/root", "./etc/apt/"),
                ("drwxr-xr-x", "root/root", "./etc/apt/keyrings/"),
                ("-rw-r--r--", "root/root", f".{KEYRING}"),
            ],
            entries,
        )
        control = subprocess.run(
            ["dpkg-deb", "--ctrl-tarfile", str(deb)], capture_output=True, check=True
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(control)) as archive:
            self.assertNotIn("./conffiles", archive.getnames())
        self.assertEqual(
            self.gpg.run("test", "--export"), (self.out / "meho-os-packages.gpg").read_bytes()
        )

    def test_a_pre_release_sorts_before_its_release(self) -> None:
        result = self.make("0.50.0-rc.1-a", "test")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue((self.out / f"{KEYRING_PACKAGE}_0.50.0~rc.1.a_all.deb").is_file())
        for older, newer in (("0.50.0~rc.1.a", "0.50.0"), ("0.49.0", "0.50.0~rc.1.a")):
            subprocess.run(["dpkg", "--compare-versions", older, "lt", newer], check=True)


# install.sh --os-packages up to the upgrade, with its own checks and the
# real apt. The upgrade itself needs root, so here apt only decides it (-s,
# with the package list of the machine folder) and downloads those packages
# with the checks of the signed index; the test then installs them.
UPDATE_SCRIPT = """\
set -Eeuo pipefail
source lib/common.sh && source lib/update.sh
check_os_packages "$1"
unpack_os_packages "$1"
read_os_packages_index "$OS_PACKAGES_WORK"
mapfile -t options < <(os_packages_apt_options "$OS_PACKAGES_WORK")
options+=(-o "Dir::State::status=$MEHO_TEST_ROOT/var/lib/dpkg/status"
    -o "Dir::Cache=$OS_PACKAGES_WORK/cache" -o APT::Sandbox::User=)
mapfile -t names < <(apt-get "${options[@]}" -s -q upgrade --with-new-pkgs |
    awk '$1 == "Inst" { print $2 }')
cd "$2"
((${#names[@]} == 0)) || apt-get "${options[@]}" -q download "${names[@]}" >/dev/null
"""


class KeyChangeTests(ReleaseFilesCase):
    """An installed appliance gets a new key from the OS-package file: the
    old key K1 signs a file whose keyring holds K1 and K2, then K2 signs one
    whose keyring holds K2 only, and after that a file signed with K1 is
    refused."""

    K1, K2 = "test", "real"
    # Borrowed, not inherited, so the tests of OsPackagesTests do not run again.
    make_deb = OsPackagesTests.make_deb

    def setUp(self) -> None:
        super().setUp()
        self.make_deb()
        self.machine = self.root / "machine"
        self.status = self.machine / "var/lib/dpkg/status"
        self.status.parent.mkdir(parents=True)
        # The OVA: build.sh installs the keyring package of K1.
        ova = self.root / "ova"
        public = self.gpg.public_file(self.root / "ova.asc", self.K1)
        subprocess.run([str(KEYRING_SCRIPT), "0.37.0", str(public), str(ova)],
                       capture_output=True, check=True, timeout=60)  # fmt: skip
        self.install(ova / f"{KEYRING_PACKAGE}_0.37.0_all.deb")

    @property
    def keyring(self) -> Path:
        return self.machine / KEYRING.lstrip("/")

    def install(self, deb: Path) -> None:
        """What dpkg does with the keyring package: its file, and its entry
        in the package list of the machine."""
        subprocess.run(["dpkg-deb", "-x", str(deb), str(self.machine)], check=True)
        version = subprocess.run(
            ["dpkg-deb", "-f", str(deb), "Version"], capture_output=True, text=True, check=True
        ).stdout.strip()
        self.status.write_text(
            f"Package: {KEYRING_PACKAGE}\nStatus: install ok installed\n"
            f"Architecture: all\nVersion: {version}\n"
            "Maintainer: MEHO tests <tests@example.invalid>\nDescription: keyring\n"
        )

    def release(self, version: str, signer: str, *keyring: str) -> Path:
        """The OS-package file of a release: os-packages.sh signs it with
        the key <signer>, and its keyring package holds the keys <keyring>."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("MEHO_")}
        env["MEHO_OS_PACKAGES_SIGNING_KEY"] = self.keys[signer][0]
        env["MEHO_OS_PACKAGES_PUBLIC_KEY_FILE"] = str(
            self.gpg.public_file(self.root / f"{version}.asc", *keyring)
        )
        out = self.root / f"out-{version}"
        subprocess.run([str(OS_PACKAGES), version, str(self.debs), str(out)],
                       env=env, check=True, capture_output=True, timeout=120)  # fmt: skip
        return out / f"meho-appliance-{version}-os-packages.tar"

    def update(self, package_file: Path) -> subprocess.CompletedProcess[str]:
        """install.sh --os-packages with the file. The packages that apt
        picks for the upgrade are installed."""
        download = self.root / f"download-{package_file.name}"
        download.mkdir()
        result = subprocess.run(
            ["bash", "-c", UPDATE_SCRIPT, "update", str(package_file), str(download)],
            cwd=LINUX_SERVER,
            env={"PATH": os.environ["PATH"], "MEHO_TEST_ROOT": str(self.machine), "LC_ALL": "C"},
            capture_output=True, text=True, timeout=120, check=False,
        )  # fmt: skip
        for deb in download.glob("*.deb"):
            self.install(deb)
        return result

    def keys_of(self, *names: str) -> list[str]:
        return sorted(self.gpg.fingerprint(name) for name in names)

    def test_k1_then_k1_and_k2_then_k2_and_then_k1_is_refused(self) -> None:
        self.assertEqual(self.keys_of(self.K1), self.gpg.fingerprints(self.keyring))

        first = self.update(self.release("0.38.0", self.K1, self.K1, self.K2))

        self.assertEqual(0, first.returncode, first.stdout + first.stderr)
        self.assertEqual(self.keys_of(self.K1, self.K2), self.gpg.fingerprints(self.keyring))
        self.assertIn("Version: 0.38.0\n", self.status.read_text())

        second = self.update(self.release("0.39.0", self.K2, self.K2))

        self.assertEqual(0, second.returncode, second.stdout + second.stderr)
        self.assertEqual(self.keys_of(self.K2), self.gpg.fingerprints(self.keyring))
        self.assertIn("Version: 0.39.0\n", self.status.read_text())
        before = self.keyring.read_bytes()

        third = self.update(self.release("0.40.0", self.K1, self.K1))

        self.assertEqual(1, third.returncode, third.stdout)
        self.assertIn("apt could not read the OS-package file", third.stderr)
        self.assertEqual(before, self.keyring.read_bytes())
        self.assertIn("Version: 0.39.0\n", self.status.read_text())

    def test_a_new_key_signed_with_a_key_the_appliance_does_not_have_is_refused(
        self,
    ) -> None:
        self.keys = {**self.keys, "other": self.gpg.make_key("other", OTHER_UID)}
        before = self.keyring.read_bytes()

        result = self.update(self.release("0.38.0", "other", "other", self.K1))

        self.assertEqual(1, result.returncode, result.stdout)
        self.assertIn("apt could not read the OS-package file", result.stderr)
        self.assertEqual(before, self.keyring.read_bytes())
        self.assertIn("Version: 0.37.0\n", self.status.read_text())


class UploadTests(ReleaseFilesCase):
    def setUp(self) -> None:
        super().setUp()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "gcloud").write_text(STUB_GCLOUD)
        (self.bin / "gcloud").chmod(0o755)
        self.store = self.root / "store"
        (self.store / "release-files").mkdir(parents=True)
        self.log = self.root / "gcloud.log"
        self.release = self.root / "release"
        self.release.mkdir()
        self.write_release(b"ova one\n")

    def write_release(self, ova: bytes) -> None:
        (self.release / f"meho-appliance-{VERSION}.ova").write_bytes(ova)
        (self.release / f"meho-appliance-{VERSION}-os-packages.tar").write_bytes(
            b"packages\n"
        )
        lines = [
            f"{hashlib.sha256((self.release / name).read_bytes()).hexdigest()}  {name}\n"
            for name in (
                f"meho-appliance-{VERSION}.ova",
                f"meho-appliance-{VERSION}-os-packages.tar",
            )
        ]
        (self.release / "SHA256SUMS").write_text("".join(lines))
        (self.release / "SHA256SUMS.cosign.bundle").write_text(
            f"bundle for {len(ova)}\n"
        )

    def write_enterprise_release(self, *extra_sums: str) -> list[str]:
        """The enterprise files in place of the public ones; extra_sums
        are lines added to SHA256SUMS. Returns the names of the files."""
        names = [f"meho-appliance-enterprise-{VERSION}.ova", f"meho-linux-{VERSION}-amd64.tar"]
        (self.release / names[0]).write_bytes(b"enterprise ova\n")
        (self.release / names[1]).write_bytes(b"enterprise download\n")
        for name in (f"meho-appliance-{VERSION}.ova", f"meho-appliance-{VERSION}-os-packages.tar"):
            (self.release / name).unlink(missing_ok=True)
        lines = [
            f"{hashlib.sha256((self.release / name).read_bytes()).hexdigest()}  {name}\n"
            for name in names
        ]
        (self.release / "SHA256SUMS").write_text("".join(lines) + "".join(extra_sums))
        return names

    def upload(
        self, *edition: str, bucket: str = "release-files", **extra: str
    ) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "STORE": str(self.store),
            "GCLOUD_LOG": str(self.log),
            "MEHO_RELEASE_BUCKET": bucket,
            **extra,
        }
        return subprocess.run(
            [str(UPLOAD), VERSION, str(self.release), *edition],
            env=env, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip

    def folder(self) -> Path:
        return self.store / "release-files" / VERSION

    def test_the_four_files_land_in_the_folder_of_the_version(self) -> None:
        result = self.upload()

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            sorted(
                [
                    f"meho-appliance-{VERSION}.ova",
                    f"meho-appliance-{VERSION}-os-packages.tar",
                    "SHA256SUMS",
                    "SHA256SUMS.cosign.bundle",
                ]
            ),
            sorted(path.name for path in self.folder().iterdir()),
        )
        for path in self.folder().iterdir():
            self.assertEqual((self.release / path.name).read_bytes(), path.read_bytes())

    def test_the_enterprise_upload_has_its_ova_its_download_and_the_checksums(self) -> None:
        names = self.write_enterprise_release()

        result = self.upload("enterprise")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            sorted([*names, "SHA256SUMS", "SHA256SUMS.cosign.bundle"]),
            sorted(path.name for path in self.folder().iterdir()),
        )
        for path in self.folder().iterdir():
            self.assertEqual((self.release / path.name).read_bytes(), path.read_bytes())
        # SHA256SUMS goes last: when it is there, the release is complete.
        copies = [line.split()[-1] for line in self.log.read_text().splitlines() if line.split()[1] == "cp"]
        self.assertEqual(f"gs://release-files/{VERSION}/SHA256SUMS", copies[-1])

    def test_an_enterprise_upload_without_its_download_stops(self) -> None:
        names = self.write_enterprise_release()
        (self.release / names[1]).unlink()
        ova_line = (self.release / "SHA256SUMS").read_text().splitlines(keepends=True)[0]
        (self.release / "SHA256SUMS").write_text(ova_line)

        result = self.upload("enterprise")

        self.assertEqual(1, result.returncode)
        self.assertIn(f"meho-linux-{VERSION}-amd64.tar is missing", result.stderr)
        self.assertFalse(self.log.exists())

    def test_another_third_argument_is_wrong_usage(self) -> None:
        result = subprocess.run(
            [str(UPLOAD), VERSION, str(self.release), "public"],
            capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip

        self.assertEqual(2, result.returncode, result.stderr)
        self.assertIn("3 with enterprise last", result.stderr)

    def test_a_second_upload_with_the_same_content_changes_nothing(self) -> None:
        self.upload()
        before = {p.name: p.read_bytes() for p in self.folder().iterdir()}

        result = self.upload()

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("already published with the same content", result.stdout)
        self.assertEqual(
            before, {p.name: p.read_bytes() for p in self.folder().iterdir()}
        )

    def test_a_second_upload_with_other_content_is_refused(self) -> None:
        self.upload()
        before = {p.name: p.read_bytes() for p in self.folder().iterdir()}
        self.write_release(b"ova two, other content\n")

        result = self.upload()

        self.assertEqual(1, result.returncode)
        self.assertIn("already published with other content", result.stderr)
        self.assertEqual(
            before, {p.name: p.read_bytes() for p in self.folder().iterdir()}
        )

    def test_a_second_upload_with_a_file_missing_from_the_folder_stops(self) -> None:
        # The same SHA256SUMS is there, but the download is not: the folder
        # names a file it does not hold, so the release is not complete.
        names = self.write_enterprise_release()
        self.upload("enterprise")
        (self.folder() / names[1]).unlink()

        result = self.upload("enterprise")

        self.assertEqual(1, result.returncode)
        self.assertIn(f"holds SHA256SUMS, but not {names[1]}", result.stderr)
        self.assertNotIn("[ok]", result.stdout)
        self.assertFalse((self.folder() / names[1]).exists())

    def test_an_upload_that_stopped_half_way_is_not_continued(self) -> None:
        self.folder().mkdir(parents=True)
        (self.folder() / f"meho-appliance-{VERSION}.ova").write_bytes(b"another ova\n")

        result = self.upload()

        self.assertEqual(1, result.returncode)
        self.assertIn("stopped half way", result.stderr)
        self.assertEqual(
            b"another ova\n",
            (self.folder() / f"meho-appliance-{VERSION}.ova").read_bytes(),
        )
        self.assertFalse((self.folder() / "SHA256SUMS").exists())

    def test_without_the_bucket_the_step_stops_with_a_plain_message(self) -> None:
        result = self.upload(bucket="")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "The bucket is not set up. The release owner creates it.", result.stderr
        )
        self.assertFalse(self.log.exists())

    def test_a_bucket_that_does_not_exist_stops_with_a_plain_message(
        self,
    ) -> None:
        result = self.upload(bucket="no-such-bucket")

        self.assertEqual(1, result.returncode)
        self.assertIn("The bucket gs://no-such-bucket does not exist", result.stderr)
        self.assertNotIn("[ok]", result.stdout)
        self.assertEqual([], [p for p in self.store.rglob("*") if p.is_file()])

    def test_another_gcloud_error_stops_without_its_text(self) -> None:
        result = self.upload(GCLOUD_FAIL="1")

        self.assertEqual(1, result.returncode)
        self.assertIn("[FAIL] gcloud could not read", result.stderr)
        self.assertNotIn("sa@example.invalid", result.stderr + result.stdout)
        self.assertNotIn("[ok]", result.stdout)
        self.assertEqual([], list(self.store.rglob("*.ova")))

    def test_a_file_skipped_by_no_clobber_is_not_reported_as_uploaded(
        self,
    ) -> None:
        result = self.upload(GCLOUD_SKIP="1")

        self.assertEqual(1, result.returncode)
        self.assertIn("was already there and was not replaced", result.stderr)
        self.assertNotIn("[ok]", result.stdout)

    def test_a_file_that_does_not_match_the_checksums_is_not_uploaded(self) -> None:
        (self.release / f"meho-appliance-{VERSION}.ova").write_bytes(b"changed\n")

        result = self.upload()

        self.assertEqual(1, result.returncode)
        self.assertIn("does not match SHA256SUMS", result.stderr)
        self.assertEqual([], list((self.store).rglob("*.ova")))

    def test_a_file_that_the_checksums_do_not_list_is_not_uploaded(self) -> None:
        public = f"meho-appliance-{VERSION}.ova"
        enterprise = self.release / f"meho-appliance-enterprise-{VERSION}.ova"
        enterprise.write_bytes(b"enterprise ova\n")
        (self.release / f"meho-linux-{VERSION}-amd64.tar").write_bytes(b"enterprise download\n")
        for case, args in {"public": (), "enterprise": ("enterprise",)}.items():
            with self.subTest(case=case):
                # Lists only the public OVA: the OS-package file and the
                # enterprise OVA and download are missing from it.
                (self.release / "SHA256SUMS").write_text(
                    f"{hashlib.sha256((self.release / public).read_bytes()).hexdigest()}  {public}\n"
                )

                result = subprocess.run(
                    [str(UPLOAD), VERSION, str(self.release), *args],
                    env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "STORE": str(self.store),
                         "GCLOUD_LOG": str(self.log), "MEHO_RELEASE_BUCKET": "release-files"},
                    capture_output=True, text=True, timeout=60, check=False,
                )  # fmt: skip

                self.assertEqual(1, result.returncode)
                self.assertIn("SHA256SUMS does not list", result.stderr)
                self.assertEqual([], list(self.store.rglob("*.ova")))

    def test_a_mistyped_checksum_line_stops_the_upload(self) -> None:
        names = self.write_enterprise_release()
        sums = self.release / "SHA256SUMS"
        download_line = sums.read_text().splitlines(keepends=True)[1]
        ova_sum = hashlib.sha256((self.release / names[0]).read_bytes()).hexdigest()
        # The line of the download is right. sha256sum --check alone skips
        # the first two lines; it reads the BSD form of the third.
        cases = {
            "a digest one sign too short": f"{'0' * 63}  {names[0]}\n",
            "one space between digest and name": f"{ova_sum} {names[0]}\n",
            "the BSD form": f"SHA256 ({names[0]}) = {ova_sum}\n",
        }
        for case, ova_line in cases.items():
            with self.subTest(case=case):
                sums.write_text(download_line + ova_line)

                result = self.upload("enterprise")

                self.assertEqual(1, result.returncode)
                self.assertIn("SHA256SUMS has a line that is not", result.stderr)
                self.assertFalse(self.log.exists())

    def test_a_name_with_a_space_is_one_name(self) -> None:
        # A line names the whole rest of the line: "<file> (copy)" is not
        # <file>, so neither check may take it for <file>.
        names = self.write_enterprise_release()
        copy = self.release / f"{names[1]} (copy)"
        copy.write_bytes(b"a copy\n")
        copy_line = f"{hashlib.sha256(copy.read_bytes()).hexdigest()}  {copy.name}\n"
        lines = (self.release / "SHA256SUMS").read_text().splitlines(keepends=True)
        cases = {
            "in place of the download": (lines[0] + copy_line, f"SHA256SUMS does not list {names[1]}."),
            "next to the download": (
                "".join(lines) + copy_line,
                f"SHA256SUMS lists {copy.name}, which this upload does not take",
            ),
        }
        for case, (sums, message) in cases.items():
            with self.subTest(case=case):
                (self.release / "SHA256SUMS").write_text(sums)

                result = self.upload("enterprise")

                self.assertEqual(1, result.returncode)
                self.assertIn(message, result.stderr)
                self.assertFalse(self.log.exists())

    def test_a_listed_file_that_the_upload_does_not_take_stops_it(self) -> None:
        # SHA256SUMS is published: it may name only files of the folder.
        # The extra file is in the release folder and its line is right,
        # except in the last case, where the file is not there at all.
        extra = self.release / "extra.tar"
        extra.write_bytes(b"not for this upload\n")
        extra_line = f"{hashlib.sha256(extra.read_bytes()).hexdigest()}  {extra.name}\n"
        public_sums = (self.release / "SHA256SUMS").read_text()

        def without_the_file() -> None:
            extra.unlink()
            self.write_enterprise_release(extra_line)

        cases = {
            "public": ((), lambda: (self.release / "SHA256SUMS").write_text(public_sums + extra_line)),
            # An empty line first: it lists nothing, and the check goes on.
            "enterprise": (("enterprise",), lambda: self.write_enterprise_release("\n", extra_line)),
            "enterprise, the file is not in the folder": (("enterprise",), without_the_file),
        }
        for case, (args, write) in cases.items():
            with self.subTest(case=case):
                write()

                result = self.upload(*args)

                self.assertEqual(1, result.returncode)
                self.assertIn("SHA256SUMS lists extra.tar, which this upload does not take", result.stderr)
                self.assertFalse(self.log.exists())

    def test_a_missing_file_stops_the_upload(self) -> None:
        (self.release / "SHA256SUMS.cosign.bundle").unlink()

        result = self.upload()

        self.assertEqual(1, result.returncode)
        self.assertIn("SHA256SUMS.cosign.bundle is missing", result.stderr)

    def test_the_script_never_creates_a_bucket_or_changes_access(self) -> None:
        self.upload()

        verbs = {line.split()[1] for line in self.log.read_text().splitlines()}
        self.assertEqual({"ls", "cp"}, verbs)


class GoogleCloudSignInTest(unittest.TestCase):
    """The job log is public and prints the inputs of each action. GitHub
    masks only secrets there, so the sign-in inputs must be secrets."""

    def test_the_sign_in_inputs_are_secrets(self) -> None:
        text = WORKFLOW.read_text()
        for name in ("workload_identity_provider", "service_account"):
            lines = [
                line.strip() for line in text.splitlines() if line.strip().startswith(f"{name}:")
            ]
            self.assertEqual(1, len(lines), name)
            self.assertRegex(lines[0], r"\$\{\{ secrets\.MEHO_RELEASE_GCP_[A-Z_]+ \}\}$")
        self.assertNotIn("vars.MEHO_RELEASE_GCP_", text)


STUB_GH = """#!/usr/bin/env bash
# A stand-in for "gh api": answers from the files in $GH_DIR, for any
# environment name.
echo "$*" >>"$GH_DIR/log"
[[ $1 == api ]] || exit 2
case "$*" in
    *"/deployment-branch-policies"*)
        jq -c '.branch_policies[]' "$GH_DIR/policies.json" ;;
    *"/environments/"*)
        cat "$GH_DIR/environment.json" ;;
    *) exit 2 ;;
esac
"""

REVIEWERS = {"type": "required_reviewers", "reviewers": [{"type": "User"}]}
CUSTOM_RULES = {"protected_branches": False, "custom_branch_policies": True}
CHECK_SCRIPT = APPLIANCE / "check-environment.sh"


def job_text(name: str) -> str:
    """The text of one job of appliance-build.yml."""
    text = WORKFLOW.read_text()
    start = text.index(f"\n  {name}:\n")
    end = re.search(r"\n  [a-z-]+:\n", text[start + 1 :])
    return text[start : start + 1 + end.start()] if end else text[start:]


class EnvironmentCheckStepsTest(unittest.TestCase):
    """Each job that uses an environment checks that environment first."""

    def test_sign_checks_release_and_upload_checks_release_upload(self) -> None:
        for job, environment in (("sign", "release"), ("upload", "release-upload")):
            body = job_text(job)
            self.assertIn(environment, re.search(r"\n    environment: (.+)\n", body).group(1), job)
            check = body.index(f"run: deploy/appliance/check-environment.sh {environment}\n")
            # Before any secret of the environment is used.
            self.assertLess(check, body.index("secrets."), job)


@unittest.skipUnless(shutil.which("jq"), "jq is missing")
class ReleaseEnvironmentCheckTest(unittest.TestCase):
    """Runs the workflow's own check step against a stand-in for gh."""

    def check(
        self,
        policies: list[dict[str, str]],
        rules: list[dict[str, object]] | None = None,
        branch_policy: dict[str, bool] | None = CUSTOM_RULES,
    ) -> subprocess.CompletedProcess[str]:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        environment = {
            "protection_rules": [REVIEWERS] if rules is None else rules,
            "deployment_branch_policy": branch_policy,
        }
        (work / "environment.json").write_text(json.dumps(environment))
        (work / "policies.json").write_text(json.dumps({"branch_policies": policies}))
        gh = work / "bin" / "gh"
        gh.parent.mkdir()
        gh.write_text(STUB_GH)
        gh.chmod(0o755)
        env = {
            **os.environ,
            "PATH": f"{gh.parent}{os.pathsep}{os.environ['PATH']}",
            "GH_DIR": str(work),
            "GITHUB_REPOSITORY": "example/repo",
        }
        return subprocess.run(
            ["bash", str(CHECK_SCRIPT), "release"], env=env, capture_output=True, text=True, check=False
        )

    def assert_refused(self, result: subprocess.CompletedProcess[str], words: str) -> None:
        self.assertNotEqual(0, result.returncode, result.stdout)
        self.assertIn(words, result.stdout)

    def test_one_reviewer_and_the_tag_rule_v_star_pass(self) -> None:
        result = self.check([{"type": "tag", "name": "v*"}])

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("allows tags v* only", result.stdout)

    def test_an_extra_tag_rule_is_refused(self) -> None:
        result = self.check([{"type": "tag", "name": "v*"}, {"type": "tag", "name": "*"}])

        self.assert_refused(result, "must allow tags v* only")

    def test_a_branch_rule_is_refused(self) -> None:
        result = self.check([{"type": "tag", "name": "v*"}, {"type": "branch", "name": "main"}])

        self.assert_refused(result, "must allow tags v* only")

    def test_another_tag_rule_alone_is_refused(self) -> None:
        result = self.check([{"type": "tag", "name": "*"}])

        self.assert_refused(result, "must allow tags v* only")

    def test_no_rule_is_refused(self) -> None:
        result = self.check([])

        self.assert_refused(result, "must allow tags v* only")

    def test_no_custom_rules_is_refused(self) -> None:
        result = self.check([{"type": "tag", "name": "v*"}], branch_policy=None)

        self.assert_refused(result, "has no tag rule")

    def test_a_missing_reviewer_is_refused(self) -> None:
        result = self.check([{"type": "tag", "name": "v*"}], rules=[])

        self.assert_refused(result, "has no required reviewer")

    def test_a_reviewer_rule_with_nobody_is_refused(self) -> None:
        rules: list[dict[str, object]] = [{"type": "required_reviewers", "reviewers": []}]
        result = self.check([{"type": "tag", "name": "v*"}], rules=rules)

        self.assert_refused(result, "has no required reviewer")


if __name__ == "__main__":
    unittest.main()
