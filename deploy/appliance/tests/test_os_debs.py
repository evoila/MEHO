#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of the OS update packages of an appliance build: the .deb files
that a release run of appliance-build.yml makes the OS-package file from.

- cis/os-debs.sh against stand-ins for dpkg-query, apt-cache and apt-get,
  and once against the real dpkg-query and apt-cache of this machine. The
  temporary folder of a test is the root folder of its fake build VM
  (MEHO_TEST_ROOT): the script checks every folder from there down.
- cis/harden.sh --os-debs on the fake build VM of test_harden.py: the
  download runs before the firewall closes.
- Step 3 of build.sh against a stand-in ssh and scp that keep the build
  VM's files in a folder: the packages come to the folder of --os-debs.
- The workflow and docs/RELEASING.md: the build fills the folder that the
  upload step reads, and the artifact has the name the release run reads.
  The build job closes the home folder of the runner user as its first
  step, makes the folder of the packages below it, and removes it at its
  end. The job of these tests closes the home folder before the tests.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import clean_harness
import test_build
import test_harden

APPLIANCE = Path(__file__).resolve().parents[1]
REPO = APPLIANCE.parents[1]
OS_DEBS_SH = APPLIANCE / "cis" / "os-debs.sh"
WORKFLOW = REPO / ".github" / "workflows" / "appliance-build.yml"
TEST_WORKFLOW = REPO / ".github" / "workflows" / "linux-server-test.yml"
RELEASING = REPO / "docs" / "RELEASING.md"
VM_OS_DEBS = "/var/lib/meho-os-debs"
ARCHIVE = "http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages"

STUB_DPKG_QUERY = """#!/bin/sh
printf 'dpkg-query %s\\n' "$*" >>"$MEHO_FAKE/calls.log"
cat "$MEHO_FAKE/installed"
exit "$(cat "$MEHO_FAKE/dpkg_rc")"
"""

STUB_APT_CACHE = """#!/bin/sh
printf 'apt-cache %s\\n' "$*" >>"$MEHO_FAKE/calls.log"
cat "$MEHO_FAKE/madison"
exit "$(cat "$MEHO_FAKE/madison_rc")"
"""

# apt-get download writes one file per package into the current folder,
# <name>_<version>_<architecture>.deb, and writes the ":" of an epoch as
# "%3a". A package in "not_downloaded" gets no file. "folder_mode" keeps
# the mode the folder has during the download.
APT_GET_DOWNLOAD = """
[ "$1" = -o ] && shift 2
[ "$1" = download ] || exit 0
shift
[ "$1" = -q ] && shift
stat -c %a . >"$MEHO_FAKE/folder_mode"
for package in "$@"; do
    name=${package%%=*}
    grep -qxF -- "$name" "$MEHO_FAKE/not_downloaded" 2>/dev/null && continue
    version=$(printf %s "${package#*=}" | sed 's/:/%3a/')
    architecture=amd64
    case $name in *:*) architecture=${name#*:} ;; esac
    printf 'content of %s\\n' "$package" >"${name%%:*}_${version}_${architecture}.deb"
done
exit "$(cat "$MEHO_FAKE/download_rc")"
"""

STUB_APT_GET = (
    '#!/bin/sh\nprintf \'apt-get %s\\n\' "$*" >>"$MEHO_FAKE/calls.log"\n' + APT_GET_DOWNLOAD
)

# What dpkg-query prints with the format of os-debs.sh: the state, the
# package and the version.
INSTALLED = (
    "ii \tbash\t5.2.21-2ubuntu4\n"
    "ii \tlibc6:amd64\t2.39-0ubuntu8.13\n"
    "hi \tsudo\t1.9.15p5-3ubuntu5.24.04.2\n"
    "ii \tvim\t2:9.1.0016-1ubuntu7.9\n"
    "ii \tmeho-os-packages-keyring\t0.50.1\n"
    "ii \tlinux-image-6.8.0-87-generic\t6.8.0-87.88\n"
    "rc \tufw\t0.36.2-6\n"
)


def madison(*rows: tuple[str, str], source: str = ARCHIVE) -> str:
    """Lines as apt-cache madison prints them."""
    return "".join(f"{name:>10} | {version} | {source}\n" for name, version in rows)


MADISON = madison(
    ("bash", "5.2.21-2ubuntu4"),
    ("libc6", "2.39-0ubuntu8.13"),
    ("libc6", "2.39-0ubuntu8"),
    ("sudo", "1.9.15p5-3ubuntu5.24.04.2"),
    ("vim", "2:9.1.0016-1ubuntu7.9"),
    # The archive has only a newer build of the old kernel package.
    ("linux-image-6.8.0-87-generic", "6.8.0-87.89"),
    ("ufw", "0.36.2-6"),
)
WANTED = [
    "bash=5.2.21-2ubuntu4",
    "libc6:amd64=2.39-0ubuntu8.13",
    "sudo=1.9.15p5-3ubuntu5.24.04.2",
    "vim=2:9.1.0016-1ubuntu7.9",
]
# As root, apt downloads as root too: only root writes the folder.
DOWNLOAD = f"apt-get -o APT::Sandbox::User=root download -q {' '.join(WANTED)}"
FILES = [
    "bash_5.2.21-2ubuntu4_amd64.deb",
    "libc6_2.39-0ubuntu8.13_amd64.deb",
    "sudo_1.9.15p5-3ubuntu5.24.04.2_amd64.deb",
    "vim_2%3a9.1.0016-1ubuntu7.9_amd64.deb",
]


def write_stub(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    path.chmod(0o755)


def first_open_folder(path: Path) -> Path | None:
    """The first folder on the way from the root of this machine to path
    that a user other than root and the user of the tests can change."""
    for folder in [*reversed(path.parents), path]:
        state = folder.stat()
        if state.st_uid not in (0, os.geteuid()) or state.st_mode & 0o022:
            return folder
    return None


def give_new_folders_rights(folder: Path, group: int, others: int) -> None:
    """Put a default access rule (a POSIX ACL) on folder: every new folder
    in it gets these rights for the group and for others, whatever the
    umask is. This is what "setfacl -d -m g::rwx,o::rwx" writes. OSError
    when the file system has no access rules."""
    no_id = 0xFFFFFFFF
    # The owner, the group and others, each as: kind, rights, id.
    entries = ((0x01, 7), (0x04, group), (0x20, others))
    rule = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", kind, rights, no_id) for kind, rights in entries
    )
    os.setxattr(folder, "system.posix_acl_default", rule)


def write_answers(fake: Path) -> None:
    """The answers of the three stand-ins for a build VM with four packages."""
    fake.mkdir(parents=True, exist_ok=True)
    for name, content in {
        "installed": INSTALLED,
        "madison": MADISON,
        "dpkg_rc": "0",
        "madison_rc": "0",
        "download_rc": "0",
        "not_downloaded": "",
    }.items():
        (fake / name).write_text(content)


class OsDebsScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        # The folders of a test are closed for other users, like the build
        # VM's own, whatever umask the tests run with.
        self.addCleanup(os.umask, os.umask(0o022))
        self.work = Path(tempfile.mkdtemp(prefix="meho-os-debs-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.work)
        # The root folder of the fake build VM. None: a real machine.
        self.machine_root: Path | None = self.work
        self.fake = self.work / "fake"
        self.out = self.work / "out"
        write_answers(self.fake)
        (self.fake / "calls.log").write_text("")
        for name, body in (
            ("dpkg-query", STUB_DPKG_QUERY),
            ("apt-cache", STUB_APT_CACHE),
            ("apt-get", STUB_APT_GET),
        ):
            write_stub(self.work / "bin" / name, body)

    def answer(self, name: str, content: str) -> None:
        (self.fake / name).write_text(content)

    def run_script(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.work / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "MEHO_FAKE": str(self.fake),
            "LC_ALL": "C",
        }
        if self.machine_root is not None:
            env["MEHO_TEST_ROOT"] = str(self.machine_root)
        return subprocess.run(
            ["bash", str(OS_DEBS_SH), *(arguments or (str(self.out),))],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def calls(self, command: str) -> list[str]:
        lines = (self.fake / "calls.log").read_text().splitlines()
        return [line for line in lines if line.split(" ", 1)[0] == command]

    def assert_fails(self, result: subprocess.CompletedProcess[str], words: str) -> None:
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        fail_lines = [line for line in result.stderr.splitlines() if line.startswith("[FAIL]")]
        self.assertEqual(1, len(fail_lines), result.stderr)
        self.assertIn(words, fail_lines[0])
        self.assertIn(" Fix: ", fail_lines[0])
        self.assertNotIn("[ok]", result.stdout)

    def test_every_installed_package_is_downloaded_in_its_installed_version(self) -> None:
        result = self.run_script()

        self.assertEqual(0, result.returncode, result.stderr)
        # Also the package on hold and the version with an epoch; never the
        # removed package that left its configuration files ("rc").
        self.assertEqual([DOWNLOAD], self.calls("apt-get"))
        self.assertEqual(FILES, sorted(path.name for path in self.out.iterdir()))
        self.assertIn(
            f"[ok]   downloaded 4 OS packages, each in its installed version, to {self.out}",
            result.stdout,
        )

    def test_the_build_user_can_read_the_folder_and_the_files(self) -> None:
        self.addCleanup(os.umask, os.umask(0o077))

        self.assertEqual(0, self.run_script().returncode)

        self.assertEqual(0o755, self.out.stat().st_mode & 0o777)
        self.assertEqual({0o644}, {path.stat().st_mode & 0o777 for path in self.out.iterdir()})

    def test_a_package_that_no_source_offers_in_its_version_is_left_out_and_named(self) -> None:
        result = self.run_script()

        self.assertEqual(0, result.returncode, result.stderr)
        # The package from a file, and the old kernel that the archive has
        # only in another version.
        self.assertIn(
            "[note] left out, because no apt source offers the installed version: "
            "linux-image-6.8.0-87-generic meho-os-packages-keyring\n",
            result.stdout,
        )

    def test_a_list_of_source_packages_does_not_count_as_an_offer(self) -> None:
        sources = "http://archive.ubuntu.com/ubuntu noble/main Sources"
        self.answer(
            "madison", MADISON + madison(("meho-os-packages-keyring", "0.50.1"), source=sources)
        )

        result = self.run_script()

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([DOWNLOAD], self.calls("apt-get"))

    def test_only_the_user_of_the_script_writes_the_folder_during_the_download(self) -> None:
        self.assertEqual(0, self.run_script().returncode)

        self.assertEqual("700\n", (self.fake / "folder_mode").read_text())

    def test_a_folder_of_an_earlier_run_that_others_can_write_is_made_new(self) -> None:
        self.out.mkdir()
        self.out.chmod(0o777)
        (self.out / "old_1.0_amd64.deb").write_text("old\n")
        # A file that another user put there under the name of a package.
        (self.out / FILES[0]).write_text("changed\n")

        result = self.run_script()

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("700\n", (self.fake / "folder_mode").read_text())
        self.assertEqual(0o755, self.out.stat().st_mode & 0o777)
        self.assertEqual(FILES, sorted(path.name for path in self.out.iterdir()))
        self.assertEqual(f"content of {WANTED[0]}\n", (self.out / FILES[0]).read_text())

    def test_a_folder_with_other_files_stops_and_keeps_them(self) -> None:
        for other in ("notes.txt", "more"):
            with self.subTest(other=other):
                shutil.rmtree(self.out, ignore_errors=True)
                self.out.mkdir()
                (self.out / "old_1.0_amd64.deb").write_text("old\n")
                if other == "more":
                    (self.out / other).mkdir()
                else:
                    (self.out / other).write_text("not a package\n")

                result = self.run_script()

                self.assert_fails(result, f"{self.out / other}, which is not a .deb file")
                self.assertEqual(
                    sorted(["old_1.0_amd64.deb", other]),
                    sorted(path.name for path in self.out.iterdir()),
                )
                self.assertEqual([], self.calls("apt-get"))

    def test_a_link_in_place_of_the_folder_stops(self) -> None:
        elsewhere = self.work / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "old_1.0_amd64.deb").write_text("old\n")
        self.out.symlink_to(elsewhere)

        result = self.run_script()

        self.assert_fails(result, f"{self.out} exists and is not a folder")
        self.assertEqual(["old_1.0_amd64.deb"], [path.name for path in elsewhere.iterdir()])
        self.assertEqual([], self.calls("apt-get"))

    def test_a_folder_that_other_users_can_change_cannot_hold_the_packages(self) -> None:
        # The group may write, everyone may write, and a folder like /var/tmp.
        for mode in (0o775, 0o757, 0o1777):
            with self.subTest(mode=oct(mode)):
                parent = self.work / f"parent-{mode:o}"
                parent.mkdir()
                parent.chmod(mode)

                result = self.run_script(str(parent / "os-debs"))

                self.assert_fails(result, f"Other users can change {parent}")
                self.assertEqual([], list(parent.iterdir()))
                self.assertEqual([], self.calls("apt-get"))

    def test_a_folder_higher_up_that_other_users_can_change_stops(self) -> None:
        # The folder that holds the packages folder is closed. A folder
        # above it is not: another user could rename what is in it.
        for mode in (0o775, 0o757, 0o1777):
            with self.subTest(mode=oct(mode)):
                shared = self.work / f"shared-{mode:o}"
                build = shared / "build" / "deeper"
                build.mkdir(parents=True)
                shared.chmod(mode)

                result = self.run_script(str(build / "packages"))

                self.assert_fails(result, f"Other users can change {shared} ")
                self.assertIn(f"not safe in {build / 'packages'}", result.stderr)
                self.assertEqual([], list(build.iterdir()))
                self.assertEqual([], self.calls("apt-get"))

    def test_a_folder_above_of_another_user_stops(self) -> None:
        # The script takes only folders of root and of the user who runs
        # it. The tests cannot make a folder of another user, so a stand-in
        # for stat answers with another owner for one folder.
        foreign = self.work / "foreign"
        (foreign / "build").mkdir(parents=True)
        write_stub(
            self.work / "bin" / "stat",
            "#!/bin/sh\n"
            'for last in "$@"; do :; done\n'
            f'[ "$last" = "{foreign}" ] && [ "$2" = "%u %a" ] && echo "4242 755" && exit 0\n'
            f'exec {shutil.which("stat")} "$@"\n',
        )

        result = self.run_script(str(foreign / "build" / "packages"))

        self.assert_fails(result, f"Other users can change {foreign} (owner 4242, mode 755)")
        self.assertEqual([], self.calls("apt-get"))

    def test_a_link_on_the_way_is_followed_and_the_real_folders_are_checked(self) -> None:
        shared = self.work / "shared"
        (shared / "build").mkdir(parents=True)
        shared.chmod(0o777)
        (self.work / "to-shared").symlink_to(shared / "build")
        closed = self.work / "closed"
        (closed / "build").mkdir(parents=True)
        (self.work / "to-closed").symlink_to(Path("closed") / "build")

        refused = self.run_script(str(self.work / "to-shared" / "packages"))

        self.assert_fails(refused, f"Other users can change {shared} ")
        self.assertEqual([], list((shared / "build").iterdir()))
        self.assertEqual([], self.calls("apt-get"))

        taken = self.run_script(str(self.work / "to-closed" / "packages"))

        self.assertEqual(0, taken.returncode, taken.stderr)
        real = closed / "build" / "packages"
        self.assertEqual(FILES, sorted(path.name for path in real.iterdir()))
        self.assertIn(f"to {real}\n", taken.stdout)

    def test_a_link_that_leaves_the_machine_root_stops(self) -> None:
        outside = Path(tempfile.mkdtemp(prefix="meho-os-debs-outside-"))
        self.addCleanup(shutil.rmtree, outside)
        (self.work / "out-of-here").symlink_to(outside)

        result = self.run_script(str(self.work / "out-of-here" / "packages"))

        self.assert_fails(result, f"is not in {self.work}.")
        self.assertEqual([], list(outside.iterdir()))
        self.assertEqual([], self.calls("apt-get"))

    def test_on_a_real_machine_the_check_starts_at_the_root_folder(self) -> None:
        # Without a fake machine root, the temporary folder of this test is
        # below a folder like /tmp, which everyone can write.
        open_folder = first_open_folder(self.work)
        if open_folder is None:
            self.skipTest("no folder above the temporary folder is open for other users")
        self.machine_root = None

        result = self.run_script()

        self.assert_fails(result, f"Other users can change {open_folder} ")
        self.assertFalse(self.out.exists())
        self.assertEqual([], self.calls("apt-get"))

    def test_a_missing_folder_above_stops(self) -> None:
        result = self.run_script(str(self.work / "missing" / "os-debs"))

        self.assert_fails(result, "does not exist")
        self.assertFalse((self.work / "missing").exists())
        self.assertEqual([], self.calls("apt-get"))

    def test_no_package_that_a_source_offers_stops_before_the_download(self) -> None:
        self.answer("madison", "")

        result = self.run_script()

        self.assert_fails(result, "No apt source offers the installed version of any package")
        self.assertEqual([], self.calls("apt-get"))

    def test_no_installed_package_stops(self) -> None:
        self.answer("installed", "rc \tufw\t0.36.2-6\n")

        result = self.run_script()

        self.assert_fails(result, "dpkg-query lists no installed package")
        self.assertEqual([], self.calls("apt-get"))

    def test_a_failed_dpkg_query_stops(self) -> None:
        self.answer("dpkg_rc", "2")

        result = self.run_script()

        self.assert_fails(result, "dpkg-query could not list the installed packages")
        self.assertEqual([], self.calls("apt-get"))

    def test_a_failed_apt_cache_stops(self) -> None:
        self.answer("madison_rc", "100")

        result = self.run_script()

        self.assert_fails(result, "apt-cache could not read the package lists")
        self.assertEqual([], self.calls("apt-get"))

    def test_a_failed_download_stops(self) -> None:
        self.answer("download_rc", "100")

        result = self.run_script()

        self.assert_fails(result, "apt-get could not download the OS packages")
        self.assertIn("Ubuntu archive", result.stderr)

    def test_a_package_without_a_file_after_the_download_stops(self) -> None:
        self.answer("not_downloaded", "sudo\n")

        result = self.run_script()

        self.assert_fails(result, "apt-get downloaded 3 files for 4 packages")

    def test_wrong_usage(self) -> None:
        for arguments in ((str(self.out), "more"), ("--help",), ("",)):
            with self.subTest(arguments=arguments):
                result = self.run_script(*arguments)

                self.assertEqual(2, result.returncode, result.stderr)
                self.assertIn("Usage: os-debs.sh <dir>", result.stderr)
                self.assertEqual([], self.calls("dpkg-query"))

    def test_the_real_dpkg_query_and_apt_cache_of_this_machine(self) -> None:
        """The script reads the real output of both tools; only the download
        is a stand-in."""
        if not (shutil.which("dpkg-query") and shutil.which("apt-cache")):
            self.skipTest("dpkg-query or apt-cache is missing")
        version = subprocess.run(
            ["dpkg-query", "-W", "-f=${Version}", "dpkg"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        offered = subprocess.run(
            ["apt-cache", "madison", "dpkg"], capture_output=True, text=True, check=False
        ).stdout
        if not version or f"| {version} |" not in offered:
            self.skipTest("this machine's package lists do not offer its installed dpkg")
        (self.work / "bin" / "dpkg-query").unlink()
        (self.work / "bin" / "apt-cache").unlink()

        result = self.run_script()

        self.assertEqual(0, result.returncode, result.stderr)
        [download] = self.calls("apt-get")
        wanted = download.split(" ")[5:]
        self.assertIn(f"dpkg={version}", wanted)
        self.assertEqual(len(wanted), len(list(self.out.iterdir())))
        for package in wanted:
            self.assertRegex(package, r"^[a-z0-9][a-z0-9+.-]+(:[a-z0-9]+)?=[^ =]+$")


class HardenWithOsDebsTests(unittest.TestCase):
    """harden.sh --os-debs on the fake build VM of test_harden.py."""

    def setUp(self) -> None:
        # The folders of the fake build VM are closed for other users.
        self.addCleanup(os.umask, os.umask(0o022))
        self.vm = test_harden.FakeBuildVM()
        self.addCleanup(self.vm.close)
        write_answers(self.vm.fake)
        log = 'printf \'%s %s\\n\' "{name}" "$*" >> "$MEHO_FAKE/calls.log"\n'
        write_stub(self.vm.stubs / "dpkg-query", STUB_DPKG_QUERY)
        write_stub(self.vm.stubs / "apt-cache", STUB_APT_CACHE)
        # The stand-in of test_harden.py, and the download after it.
        write_stub(
            self.vm.stubs / "apt-get",
            "#!/bin/sh\n"
            + log.format(name="apt-get")
            + test_harden.STUBS["apt-get"]
            + APT_GET_DOWNLOAD,
        )
        self.debs = self.vm.host_path(VM_OS_DEBS)
        self.debs.parent.mkdir(parents=True, exist_ok=True)
        self.debs.parent.chmod(0o755)
        for tool in ("stat", "find", "readlink"):
            (self.vm.tools / tool).symlink_to(str(shutil.which(tool)))

    def run_harden(self, *options: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.vm.stubs}:{self.vm.tools}:/snap/bin",
            "MEHO_TEST_ROOT": str(self.vm.root),
            "MEHO_FAKE": str(self.vm.fake),
            "LC_ALL": "C",
        }
        command = [str(test_harden.HARDEN_SH), "--content", str(self.vm.content)]
        return subprocess.run(
            [*command, "--results", str(self.vm.results), *options],
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=60,
        )

    def test_the_packages_are_downloaded_after_the_fixes_and_before_the_firewall_closes(
        self,
    ) -> None:
        result = self.run_harden("--os-debs", VM_OS_DEBS)

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual(FILES, sorted(path.name for path in self.debs.iterdir()))
        calls = self.vm.calls()
        fixes = next(
            i for i, call in enumerate(calls) if call.startswith("oscap ") and "--remediate" in call
        )
        download = calls.index(DOWNLOAD)
        closed = calls.index(f"nft -f {self.vm.host_path(test_harden.FIREWALL)}")
        self.assertLess(fixes, download)
        self.assertLess(download, closed)

    def test_a_failed_download_stops_the_hardening_before_the_firewall_closes(self) -> None:
        (self.vm.fake / "download_rc").write_text("100")

        result = self.run_harden("--os-debs", VM_OS_DEBS)

        self.assertEqual(1, result.returncode, result.stdout)
        fail_lines = [line for line in result.stderr.splitlines() if line.startswith("[FAIL]")]
        self.assertEqual(1, len(fail_lines), result.stderr)
        self.assertIn("apt-get could not download the OS packages", fail_lines[0])
        self.assertEqual(self.vm.firewall, self.vm.read(test_harden.FIREWALL))
        self.assertEqual([], [call for call in self.vm.calls("nft") if call.startswith("nft -f")])
        # Only the fixes ran, not the scan.
        self.assertEqual(1, len(self.vm.calls("oscap")))

    def test_a_folder_above_that_others_can_change_stops_before_the_firewall_closes(
        self,
    ) -> None:
        # /var of the fake build VM, two folders above the packages folder.
        self.debs.parent.parent.chmod(0o777)

        result = self.run_harden("--os-debs", VM_OS_DEBS)

        self.assertEqual(1, result.returncode, result.stdout)
        fail_lines = [line for line in result.stderr.splitlines() if line.startswith("[FAIL]")]
        self.assertEqual(1, len(fail_lines), result.stderr)
        self.assertIn(f"Other users can change {self.vm.host_path('/var')} ", fail_lines[0])
        self.assertFalse(self.debs.exists())
        self.assertEqual([], [call for call in self.vm.calls() if " download " in call])
        self.assertEqual([], [call for call in self.vm.calls("nft") if call.startswith("nft -f")])

    def test_without_the_option_nothing_is_downloaded(self) -> None:
        result = self.vm.run()

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual([], self.vm.calls("dpkg-query"))
        self.assertFalse(self.debs.exists())

    def test_the_option_needs_a_full_path(self) -> None:
        for options in (("--os-debs",), ("--os-debs", "os-debs")):
            with self.subTest(options=options):
                result = self.run_harden(*options)

                self.assertEqual(2, result.returncode, result.stderr)
                self.assertIn("--os-debs needs a folder with its full path.", result.stderr)
                self.assertEqual([], self.vm.calls())


# The build VM's files are under $VM_ROOT. harden.sh leaves the packages
# named in $VM_DEBS (one name per word) in the folder of --os-debs. scp -r
# of that folder copies it, and changes a file when $SCP_CHANGES is set.
BUILD_STUBS = {
    "curl": '#!/bin/sh\nwhile [ $# -gt 1 ]; do [ "$1" = -o ] && : >"$2"; shift; done\n',
    "sha512sum": "#!/bin/sh\ncat >/dev/null\n",
    "tar": "#!/bin/sh\n",
    "ssh": """#!/usr/bin/env bash
printf '%s\\n' "$*" >>"$SSH_LOG"
debs=$VM_ROOT/var/lib/meho-os-debs
case "$*" in
    *harden.sh*)
        mkdir -p "$debs"
        for name in $VM_DEBS; do printf 'content of %s\\n' "$name" >"$debs/$name"; done ;;
    *sha256sum*) cd "$debs" && sha256sum -- *.deb | LC_ALL=C sort ;;
    *"sudo rm -rf /var/lib/meho-os-debs"*) rm -rf "$debs" ;;
    # The clean does not start, so the build stops in step 4.
    *systemd-run*) exit 1 ;;
esac
""",
    "scp": """#!/usr/bin/env bash
printf 'scp %s\\n' "$*" >>"$SSH_LOG"
args=("$@")
case ${args[-2]} in
    *:/run/meho-cis-results.txt) echo "pass a_rule" >"${args[-1]}" ;;
    *:/var/lib/meho-os-debs)
        [[ -z ${SCP_FAILS:-} ]] || exit 1
        cp -r "$VM_ROOT/var/lib/meho-os-debs" "${args[-1]}"
        [[ -z ${SCP_CHANGES:-} ]] || echo changed >>"${args[-1]}/$SCP_CHANGES" ;;
esac
""",
}


class BuildCollectsOsDebsTests(unittest.TestCase):
    # The setup and the run of test_build.py, borrowed, not inherited, so
    # its tests do not run again here.
    build_setup = test_build.BuildWithoutVmInfoTest.setUp
    run_build = test_build.BuildWithoutVmInfoTest.run_build

    def setUp(self) -> None:
        # The folders of a test are closed for other users, whatever umask
        # the tests run with.
        self.addCleanup(os.umask, os.umask(0o022))
        self.build_setup()
        self.root = self.root.resolve()
        for name, body in BUILD_STUBS.items():
            write_stub(self.root / "bin" / name, body)
        self.vm_debs = self.root / "vm" / VM_OS_DEBS.lstrip("/")
        self.out_debs = self.root / "out" / "os-debs"
        self.env["VM_ROOT"] = str(self.root / "vm")
        self.env["VM_DEBS"] = " ".join(FILES)

    def ssh_lines(self) -> list[str]:
        return self.ssh_log.read_text().splitlines()

    def assert_stopped_in_step_3(
        self, result: subprocess.CompletedProcess[str], words: str
    ) -> None:
        self.assertEqual(1, result.returncode, result.stdout)
        fail_lines = [line for line in result.stderr.splitlines() if line.startswith("[FAIL]")]
        self.assertEqual(1, len(fail_lines), result.stderr)
        self.assertIn(words, fail_lines[0])
        # The hardening has closed the firewall, so step 3 cannot run again
        # on this build VM. The line says what works: a new build.
        destroy = f"Destroy it with 'govc vm.destroy {test_build.VM}'"
        self.assertIn(f"{destroy} and run the build again from step 1.", fail_lines[0])
        self.assertNotIn("--from-step", fail_lines[0])
        self.assertEqual([], list(self.out_debs.glob("*.deb")))
        self.assertNotIn("Step 4", result.stdout)
        self.assertFalse(any("systemd-run" in line for line in self.ssh_lines()))

    def test_step_3_brings_the_packages_to_the_out_folder_and_removes_them_on_the_build_vm(
        self,
    ) -> None:
        result = self.run_build("--from-step", "3")

        # Step 3 is done; the stand-in stops the build at the clean of step 4.
        self.assertIn("== Step 4: clean for copying", result.stdout)
        self.assertEqual(FILES, sorted(path.name for path in self.out_debs.iterdir()))
        for name in FILES:
            self.assertEqual(f"content of {name}\n", (self.out_debs / name).read_text())
        self.assertIn(
            f"[ok]   the 4 OS packages of this build are in {self.out_debs}, "
            "for the OS-package file of the release",
            result.stdout,
        )
        log = self.ssh_lines()
        [harden] = [line for line in log if "harden.sh" in line]
        self.assertIn(f"--os-debs {VM_OS_DEBS}", harden)
        # The copy lands in a folder that this run made inside the folder
        # of the packages, and the build compares the checksums there.
        [copy] = [line for line in log if line.startswith("scp ") and VM_OS_DEBS in line]
        self.assertRegex(
            copy, rf":{VM_OS_DEBS} {re.escape(str(self.out_debs))}/\.from-build-vm\.\w{{6}}/debs$"
        )
        # Gone from the build VM before the clean, so not in the OVA.
        self.assertFalse(self.vm_debs.exists())
        removed = next(i for i, line in enumerate(log) if f"sudo rm -rf {VM_OS_DEBS}" in line)
        clean = next(i for i, line in enumerate(log) if "systemd-run" in line)
        self.assertLess(removed, clean)
        # A new folder is for the user of the build alone.
        self.assertEqual(0o700, self.out_debs.stat().st_mode & 0o777)

    def test_the_option_names_the_folder_for_the_packages(self) -> None:
        elsewhere = self.root / "elsewhere" / "os-debs"

        result = self.run_build("--from-step", "3", "--os-debs", str(elsewhere))

        self.assertIn("== Step 4: clean for copying", result.stdout)
        self.assertEqual(FILES, sorted(path.name for path in elsewhere.iterdir()))
        self.assertIn(f"[ok]   the 4 OS packages of this build are in {elsewhere},", result.stdout)
        self.assertFalse(self.out_debs.exists())

    def test_the_option_needs_a_folder(self) -> None:
        result = self.run_build("--os-debs", "--from-step", "3")

        self.assertEqual(2, result.returncode, result.stderr)
        self.assertIn("--os-debs takes a folder.", result.stderr)

    def test_a_folder_used_before_loses_only_its_old_packages(self) -> None:
        self.out_debs.mkdir(parents=True)
        (self.out_debs / "old_1.0_amd64.deb").write_text("old\n")
        (self.out_debs / "notes.txt").write_text("not a package\n")
        (self.out_debs / "more").mkdir()
        (self.out_debs / "more" / "kept.deb").write_text("kept\n")

        result = self.run_build("--from-step", "3")

        self.assertIn("== Step 4: clean for copying", result.stdout)
        self.assertEqual(
            sorted([*FILES, "more", "notes.txt"]),
            sorted(path.name for path in self.out_debs.iterdir()),
        )
        self.assertEqual("not a package\n", (self.out_debs / "notes.txt").read_text())
        self.assertEqual("kept\n", (self.out_debs / "more" / "kept.deb").read_text())

    def test_a_folder_of_the_user_with_the_name_of_the_copy_stays(self) -> None:
        mine = self.out_debs / ".from-build-vm"
        mine.mkdir(parents=True)
        (mine / "notes.txt").write_text("my notes\n")

        for stops in (False, True):
            with self.subTest(the_copy_fails=stops):
                if stops:
                    self.env["SCP_FAILS"] = "1"

                self.run_build("--from-step", "3")

                self.assertEqual("my notes\n", (mine / "notes.txt").read_text())
                # The folder that the run made for the copy is gone.
                self.assertEqual(
                    [mine], [path for path in self.out_debs.iterdir() if path.is_dir()]
                )

    def test_a_new_start_after_step_3_keeps_the_packages_for_the_export(self) -> None:
        # Step 3 is done, and the stand-in stops the build at the clean.
        first = self.run_build("--from-step", "3")
        self.assertIn("== Step 4: clean for copying", first.stdout)
        packages = {name: f"content of {name}\n" for name in FILES}

        def on_the_runner() -> dict[str, str]:
            return {path.name: path.read_text() for path in self.out_debs.iterdir()}

        self.assertEqual(packages, on_the_runner())

        # A start with the default command stops, because the build VM exists.
        self.found.write_text(f"/dc/vm/meho-appliance/{test_build.VM}\n")
        again = self.run_build()

        self.assertEqual(1, again.returncode, again.stdout)
        self.assertIn(f"The VM {test_build.VM} already exists in vCenter.", again.stderr)
        self.assertEqual(packages, on_the_runner())

        # The build goes on at the clean. Step 3 does not run again, so
        # these files are the only copy of the packages.
        last = self.run_build("--from-step", "4")

        self.assertNotIn("== Step 3", last.stdout)
        self.assertIn("== Step 4: clean for copying", last.stdout)
        self.assertEqual(packages, on_the_runner())

    def test_a_folder_that_others_could_write_is_closed_for_them(self) -> None:
        self.out_debs.mkdir(parents=True)
        self.out_debs.chmod(0o777)

        result = self.run_build("--from-step", "3")

        self.assertIn("== Step 4: clean for copying", result.stdout)
        self.assertEqual(0, self.out_debs.stat().st_mode & 0o022)
        self.assertEqual(FILES, sorted(path.name for path in self.out_debs.iterdir()))

    def test_a_new_folder_is_for_its_owner_alone_also_below_a_default_access_rule(
        self,
    ) -> None:
        """A parent can give rights to every new folder in it with a default
        access rule (ACL). Its own mode is closed, so the path check takes
        it. The folder that the build makes is for its owner alone from the
        first moment: the stand-in mkdir notes the mode right after the
        real mkdir made the folder."""
        parent = self.root / "parent"
        parent.mkdir()
        try:
            give_new_folders_rights(parent, group=7, others=7)
        except OSError as error:
            self.skipTest(f"the file system of the tests has no access rules (ACL): {error}")
        probe = parent / "probe"
        probe.mkdir()
        self.assertEqual(0o777, probe.stat().st_mode & 0o777, "the default rule is not in use")
        probe.rmdir()
        folder = parent / "os-debs"
        first_mode = self.root / "first-mode"
        write_stub(
            self.root / "bin" / "mkdir",
            f"""#!/bin/sh
for last in "$@"; do :; done
{shutil.which("mkdir")} "$@" || exit
if [ "$last" = "{folder}" ]; then stat -c %a "$last" >"{first_mode}"; fi
""",
        )

        result = self.run_build("--from-step", "3", "--os-debs", str(folder))

        self.assertIn("== Step 4: clean for copying", result.stdout, result.stderr)
        self.assertEqual("700\n", first_mode.read_text())
        self.assertEqual(0o700, folder.stat().st_mode & 0o777)
        self.assertEqual(FILES, sorted(path.name for path in folder.glob("*.deb")))

    def test_a_stop_after_the_move_leaves_the_folder_on_the_build_vm_for_the_clean_check(
        self,
    ) -> None:
        """The checked packages are in their final folder before the folder
        on the build VM goes. Here the build stops between the two: the
        stand-in mv moves the files and then ends the build. The folder is
        still on the build VM, so the clean of --from-step 4 finds it and
        stops before the power-off, and nothing is exported."""
        vm = clean_harness.FakeBuildVM()
        self.addCleanup(vm.close)
        self.env["VM_ROOT"] = str(vm.root)
        write_stub(
            self.root / "bin" / "mv",
            f"""#!/bin/sh
{shutil.which("mv")} "$@" || exit
for last in "$@"; do :; done
if [ "$last" = "{self.out_debs}/" ]; then kill -KILL "$PPID"; fi
""",
        )

        result = self.run_build("--from-step", "3")

        self.assertEqual(-signal.SIGKILL, result.returncode, result.stderr)
        self.assertNotIn("Step 4", result.stdout)
        # Every package is in its final folder on the runner.
        self.assertEqual(FILES, sorted(path.name for path in self.out_debs.glob("*.deb")))
        # And the build VM still has its folder.
        self.assertFalse(any(f"sudo rm -rf {VM_OS_DEBS}" in line for line in self.ssh_lines()))
        self.assertEqual(FILES, sorted(path.name for path in vm.host_path(VM_OS_DEBS).iterdir()))

        clean = vm.run()

        self.assertEqual(1, clean.returncode, clean.stdout + clean.stderr)
        self.assertEqual(
            [
                f"[LEFT] {VM_OS_DEBS}, the OS packages of the build, "
                "which build.sh removes after its copy in step 3"
            ],
            clean_harness.LEFT_LINE.findall(clean.stderr),
        )
        self.assertNotIn("systemctl poweroff", vm.calls())

    def test_a_build_that_stops_leaves_no_package_of_an_earlier_build(self) -> None:
        self.out_debs.mkdir(parents=True)
        (self.out_debs / "old_1.0_amd64.deb").write_text("old\n")
        (self.out_debs / "notes.txt").write_text("not a package\n")
        self.env["SCP_FAILS"] = "1"

        result = self.run_build("--from-step", "3")

        self.assert_stopped_in_step_3(result, "The OS packages did not come back from the build VM")
        self.assertEqual(["notes.txt"], [path.name for path in self.out_debs.iterdir()])

    def test_a_build_without_packages_stops_in_step_3(self) -> None:
        self.env["VM_DEBS"] = ""

        result = self.run_build("--from-step", "3")

        self.assert_stopped_in_step_3(result, "so this build has no OS update packages")

    def test_a_copy_that_fails_stops_in_step_3(self) -> None:
        self.env["SCP_FAILS"] = "1"

        result = self.run_build("--from-step", "3")

        self.assert_stopped_in_step_3(result, "The OS packages did not come back from the build VM")

    def test_a_copy_that_differs_from_the_build_vm_stops_in_step_3(self) -> None:
        self.env["SCP_CHANGES"] = FILES[1]

        result = self.run_build("--from-step", "3")

        self.assert_stopped_in_step_3(result, "the checksums differ")
        # The packages stay on the build VM for a look. Nothing of the copy
        # stays on the runner.
        self.assertTrue(self.vm_debs.exists())
        self.assertEqual([], list(self.out_debs.iterdir()))

    def assert_refused_before_step_1(
        self, result: subprocess.CompletedProcess[str], words: str
    ) -> None:
        self.assertEqual(1, result.returncode, result.stdout)
        fail_lines = [line for line in result.stderr.splitlines() if line.startswith("[FAIL]")]
        self.assertEqual(1, len(fail_lines), result.stderr)
        self.assertIn(words, fail_lines[0])
        self.assertIn(" Fix: ", fail_lines[0])
        # Nothing ran: no step, no call to vCenter, no call to the build VM.
        self.assertNotIn("== Step", result.stdout)
        self.assertFalse(self.log.exists())
        self.assertFalse(self.ssh_log.exists())

    def test_a_folder_in_a_shared_folder_is_refused_before_the_build_starts(self) -> None:
        # The group may write, or everyone may write, and no sticky bit:
        # another user could rename the packages folder and put another
        # folder in its place.
        for mode in (0o775, 0o777):
            with self.subTest(mode=oct(mode)):
                shared = self.root / f"shared-{mode:o}"
                shared.mkdir()
                shared.chmod(mode)

                result = self.run_build("--os-debs", str(shared / "os-debs"))

                self.assert_refused_before_step_1(result, f"Other users can change {shared} ")
                self.assertEqual([], list(shared.iterdir()))

    def test_a_shared_folder_higher_up_is_refused_too(self) -> None:
        shared = self.root / "shared"
        (shared / "mine").mkdir(parents=True)
        shared.chmod(0o777)

        # The folder that holds the packages folder exists, or the build
        # would have to make it.
        for folder in (shared / "mine" / "os-debs", shared / "mine" / "new" / "os-debs"):
            with self.subTest(folder=folder):
                result = self.run_build("--os-debs", str(folder))

                self.assert_refused_before_step_1(result, f"Other users can change {shared} ")
                self.assertEqual([], list((shared / "mine").iterdir()))

    def test_a_link_to_a_folder_in_a_shared_folder_is_refused(self) -> None:
        shared = self.root / "shared"
        (shared / "mine").mkdir(parents=True)
        shared.chmod(0o777)
        (self.root / "link").symlink_to(shared / "mine")

        result = self.run_build("--os-debs", str(self.root / "link" / "os-debs"))

        self.assert_refused_before_step_1(result, f"Other users can change {shared} ")
        self.assertEqual([], list((shared / "mine").iterdir()))

    def test_a_link_in_place_of_the_folder_is_refused(self) -> None:
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (self.root / "out").mkdir()
        self.out_debs.symlink_to(elsewhere)

        result = self.run_build()

        self.assert_refused_before_step_1(result, f"{self.out_debs} is a link")

    def test_a_link_that_comes_while_the_build_makes_the_folder_is_refused(self) -> None:
        """In a folder like /tmp, another user can put a link in the place
        where the build is about to make its folder. The link here points
        to a folder of the user of the build, so the owner of the folder
        behind the link says nothing. The stand-in mkdir puts the link
        there right before the real mkdir runs."""
        sticky = self.root / "sticky"
        sticky.mkdir()
        sticky.chmod(0o1777)
        behind = self.root / "behind"
        behind.mkdir()
        folder = sticky / "os-debs"
        write_stub(
            self.root / "bin" / "mkdir",
            f"""#!/bin/sh
for last in "$@"; do :; done
if [ "$last" = "{folder}" ] && [ ! -L "$last" ]; then ln -s "{behind}" "$last"; fi
exec {shutil.which("mkdir")} "$@"
""",
        )

        result = self.run_build("--from-step", "3", "--os-debs", str(folder))

        self.assert_refused_before_step_1(result, f"{folder} is a link")
        self.assertTrue(folder.is_symlink())
        self.assertEqual([], list(behind.iterdir()))

    def test_a_file_in_place_of_the_folder_is_refused(self) -> None:
        (self.root / "out").mkdir()
        self.out_debs.write_text("not a folder\n")

        result = self.run_build()

        self.assert_refused_before_step_1(result, f"{self.out_debs} is not a folder")
        self.assertEqual("not a folder\n", self.out_debs.read_text())

    def test_a_folder_below_a_folder_like_tmp_is_taken(self) -> None:
        # Everyone can write a folder with the sticky bit, but only the
        # owner renames or removes what is in it.
        sticky = self.root / "sticky"
        sticky.mkdir()
        sticky.chmod(0o1777)

        result = self.run_build("--from-step", "3", "--os-debs", str(sticky / "os-debs"))

        self.assertIn("== Step 4: clean for copying", result.stdout)
        self.assertEqual(FILES, sorted(path.name for path in (sticky / "os-debs").iterdir()))

    def test_the_build_names_the_real_path_of_a_folder_behind_a_link(self) -> None:
        real = self.root / "real"
        real.mkdir()
        (self.root / "link").symlink_to(real)

        result = self.run_build(
            "--from-step", "3", "--os-debs", str(self.root / "link" / "os-debs")
        )

        self.assertIn("== Step 4: clean for copying", result.stdout)
        self.assertEqual(FILES, sorted(path.name for path in (real / "os-debs").iterdir()))
        self.assertIn(
            f"[ok]   the 4 OS packages of this build are in {real / 'os-debs'},", result.stdout
        )

    def test_the_build_takes_the_folder_that_the_workflow_names_on_this_runner(self) -> None:
        """The build job makes the folder of the packages new, below the
        home folder of the runner user, after its first step closed the
        home folder for other users. The job of these tests closes the home
        folder too, so this test makes its folder the same way, and the
        build takes a folder inside it."""
        if os.environ.get("GITHUB_ACTIONS") != "true":
            self.skipTest("GITHUB_ACTIONS is not set: this is not a runner of the workflow")
        work = Path(tempfile.mkdtemp(prefix="meho-os-debs.", dir=Path.home()))
        self.addCleanup(shutil.rmtree, work)

        result = self.run_build("--from-step", "3", "--os-debs", str(work / "os-debs"))

        self.assertIn("== Step 4: clean for copying", result.stdout, result.stderr)
        self.assertEqual(FILES, sorted(path.name for path in (work / "os-debs").iterdir()))


def workflow_steps(workflow: Path = WORKFLOW, job: str | None = None) -> list[list[str]]:
    """Each step of the workflow as its lines, without comments, in the
    order of the file. With a job, only the steps of that job. A step is
    found by what it does, not by its title: a title may change."""
    steps: list[list[str]] = []
    in_jobs = False
    here = None
    for line in workflow.read_text().splitlines():
        if line == "jobs:":
            in_jobs = True
        elif in_jobs and re.fullmatch(r"  [\w-]+:", line):
            here = line.strip().rstrip(":")
        if job is not None and here != job:
            continue
        if line.startswith("      - "):
            steps.append([line[8:].strip()])
        elif line.startswith("        ") and steps:
            if not line.strip().startswith("#"):
                steps[-1].append(line.strip())
        elif line.strip() and steps:
            # A job or a top-level key ends the step.
            steps.append([])
    return [step for step in steps if step]


def step_value(step: list[str], key: str) -> str:
    """A setting of the step's action, from its "with:" part."""
    [line] = [line for line in step[step.index("with:") :] if line.startswith(f"{key}: ")]
    return line.split(": ", 1)[1]


def artifact_step(action: str, path_end: str) -> list[str]:
    """The one step that runs this artifact action on this path."""
    [step] = [
        step
        for step in workflow_steps()
        if any(line.startswith(f"uses: actions/{action}@") for line in step)
        and any(line.startswith("path: ") and line.endswith(path_end) for line in step)
    ]
    return step


class OsDebsArtifactTests(unittest.TestCase):
    """The build fills the folder that the upload step reads, and the
    artifact has the name that the release run downloads."""

    def test_the_build_writes_the_packages_where_the_upload_step_reads_them(self) -> None:
        keep = artifact_step("upload-artifact", "/os-debs/*.deb")
        [build] = [
            line
            for step in workflow_steps()
            for line in step
            if line.startswith("deploy/appliance/build.sh ")
        ]

        # The folder of --os-debs and the path of the upload step come from
        # the same value of the job's environment.
        match = re.search(r' --os-debs "\$\{(\w+)\}(/[^"]+)" ', build)

        self.assertIsNotNone(match, build)
        assert match is not None
        value, folder = match.groups()
        self.assertEqual(f"${{{{ env.{value} }}}}{folder}/*.deb", step_value(keep, "path"))

    def test_the_artifact_is_kept_under_the_name_the_release_run_reads(self) -> None:
        keep = artifact_step("upload-artifact", "/os-debs/*.deb")
        read = artifact_step("download-artifact", "/os-debs")

        self.assertEqual(step_value(read, "name"), step_value(keep, "name"))

    def test_the_release_steps_name_the_artifact(self) -> None:
        name = step_value(artifact_step("upload-artifact", "/os-debs/*.deb"), "name")

        self.assertIn(f"`{name}`", RELEASING.read_text())


CLOSE_HOME = 'run: chmod go-w "${HOME}"'
BUILD_SH = "deploy/appliance/build.sh "
# The step that makes a new folder below the home folder and puts its path
# into the environment of the job, under the name in the first group.
MAKE_FOLDER = re.compile(r'echo "(\w+)=\$\(mktemp -d "\$\{HOME\}/[^"/]+"\)" >> "\$\{GITHUB_ENV\}"')


def step_number(steps: list[list[str]], start: str) -> int:
    """The number of the one step that has a line with this start."""
    [number] = [
        number for number, step in enumerate(steps) if any(line.startswith(start) for line in step)
    ]
    return number


class RunnerHomeFolderTests(unittest.TestCase):
    """build.sh takes the folder of --os-debs only when no other user can
    change a folder of the path to it. So the build job closes the home
    folder of the runner user for other users as its first step: every
    file that the job puts below the home folder is made after that. The
    job of these tests closes it before the tests."""

    def test_the_first_step_of_the_build_job_closes_the_home_folder(self) -> None:
        steps = workflow_steps(WORKFLOW, "build")

        self.assertIn(CLOSE_HOME, steps[0])
        self.assertEqual(1, sum(CLOSE_HOME in step for step in steps))

    def test_the_job_of_these_tests_closes_the_home_folder_before_them(self) -> None:
        steps = workflow_steps(TEST_WORKFLOW, "test")
        [close] = [number for number, step in enumerate(steps) if CLOSE_HOME in step]

        self.assertLess(
            close, step_number(steps, "run: python -m unittest discover -s deploy/appliance/tests ")
        )


class PackageFolderOfTheBuildJobTests(unittest.TestCase):
    """The build job makes the folder of the packages new, below the home
    folder that its first step closed, and removes it at its end."""

    def setUp(self) -> None:
        self.steps = workflow_steps(WORKFLOW, "build")
        made = [
            (number, match.group(1))
            for number, step in enumerate(self.steps)
            for match in map(MAKE_FOLDER.fullmatch, step)
            if match
        ]
        self.assertEqual(1, len(made), self.steps)
        [(self.made_in, self.value)] = made

    def test_the_folder_is_made_new_below_the_closed_home_folder_before_the_build(self) -> None:
        build = step_number(self.steps, BUILD_SH)

        self.assertIn(CLOSE_HOME, self.steps[0])
        self.assertLess(0, self.made_in)
        self.assertLess(self.made_in, build)
        [call] = [line for line in self.steps[build] if line.startswith(BUILD_SH)]
        self.assertIn(f' --os-debs "${{{self.value}}}/', call)

    def test_no_step_of_the_build_job_names_a_package_folder_in_the_temporary_folder(
        self,
    ) -> None:
        lines = [line for step in self.steps for line in step if "os-debs" in line]

        self.assertTrue(lines)
        # A path that starts at the temporary folder and goes to os-debs.
        below_temp = re.compile(r'(\$\{RUNNER_TEMP\}|\$\{\{ runner\.temp \}\})[^\s"]*os-debs')
        for line in lines:
            with self.subTest(line=line):
                self.assertIsNone(below_temp.search(line))

    def test_the_last_step_removes_the_folder_also_after_a_failed_step(self) -> None:
        last = self.steps[-1]

        self.assertIn("if: always()", last)
        # It removes the folder that the job made, and only that folder.
        self.assertEqual(
            [f'[[ -z "${{{self.value}:-}}" ]] || rm -rf -- "${{{self.value}}}"'],
            [line for line in last if re.search(r"\brm\b", line)],
        )
        self.assertEqual(
            len(self.steps) - 1,
            max(
                number
                for number, step in enumerate(self.steps)
                if any(self.value in line for line in step)
            ),
        )


if __name__ == "__main__":
    unittest.main()
