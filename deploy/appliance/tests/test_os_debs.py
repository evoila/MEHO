#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of the OS update packages of an appliance build: the .deb files
that the publish job of appliance-build.yml makes the OS-package file from.

- cis/os-debs.sh against stand-ins for dpkg-query, apt-cache and apt-get,
  and once against the real dpkg-query and apt-cache of this machine.
- cis/harden.sh --os-debs on the fake build VM of test_harden.py: the
  download runs before the firewall closes.
- Step 3 of build.sh against a stand-in ssh and scp that keep the build
  VM's files in a folder: the packages come to <out-dir>/os-debs.
- The workflow and docs/RELEASING.md: one name for the artifact.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import test_build
import test_harden

APPLIANCE = Path(__file__).resolve().parents[1]
REPO = APPLIANCE.parents[1]
OS_DEBS_SH = APPLIANCE / "cis" / "os-debs.sh"
WORKFLOW = REPO / ".github" / "workflows" / "appliance-build.yml"
RELEASING = REPO / "docs" / "RELEASING.md"
VM_OS_DEBS = "/var/tmp/meho-os-debs"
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
# "%3a". A package in "not_downloaded" gets no file.
APT_GET_DOWNLOAD = """
[ "$1" = download ] || exit 0
shift
[ "$1" = -q ] && shift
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
        self.work = Path(tempfile.mkdtemp(prefix="meho-os-debs-test-"))
        self.addCleanup(shutil.rmtree, self.work)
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
        self.assertEqual([f"apt-get download -q {' '.join(WANTED)}"], self.calls("apt-get"))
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
        self.assertEqual([f"apt-get download -q {' '.join(WANTED)}"], self.calls("apt-get"))

    def test_only_the_deb_files_of_an_earlier_run_go(self) -> None:
        self.out.mkdir()
        (self.out / "old_1.0_amd64.deb").write_text("old\n")
        (self.out / "notes.txt").write_text("not a package\n")

        self.assertEqual(0, self.run_script().returncode)

        self.assertEqual(
            sorted([*FILES, "notes.txt"]), sorted(path.name for path in self.out.iterdir())
        )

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
        wanted = download.split(" ")[3:]
        self.assertIn(f"dpkg={version}", wanted)
        self.assertEqual(len(wanted), len(list(self.out.iterdir())))
        for package in wanted:
            self.assertRegex(package, r"^[a-z0-9][a-z0-9+.-]+(:[a-z0-9]+)?=[^ =]+$")


class HardenWithOsDebsTests(unittest.TestCase):
    """harden.sh --os-debs on the fake build VM of test_harden.py."""

    def setUp(self) -> None:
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
        download = calls.index(f"apt-get download -q {' '.join(WANTED)}")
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
debs=$VM_ROOT/var/tmp/meho-os-debs
case "$*" in
    *harden.sh*)
        mkdir -p "$debs"
        for name in $VM_DEBS; do printf 'content of %s\\n' "$name" >"$debs/$name"; done ;;
    *sha256sum*) cd "$debs" && sha256sum -- *.deb | LC_ALL=C sort ;;
    *"sudo rm -rf /var/tmp/meho-os-debs"*) rm -rf "$debs" ;;
    # The clean does not start, so the build stops in step 4.
    *systemd-run*) exit 1 ;;
esac
""",
    "scp": """#!/usr/bin/env bash
printf 'scp %s\\n' "$*" >>"$SSH_LOG"
args=("$@")
case ${args[-2]} in
    *:/run/meho-cis-results.txt) echo "pass a_rule" >"${args[-1]}" ;;
    *:/var/tmp/meho-os-debs)
        [[ -z ${SCP_FAILS:-} ]] || exit 1
        cp -r "$VM_ROOT/var/tmp/meho-os-debs" "${args[-1]}"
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
        self.build_setup()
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
        self.assertFalse(self.out_debs.exists())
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
        # Gone from the build VM before the clean, so not in the OVA.
        self.assertFalse(self.vm_debs.exists())
        removed = next(i for i, line in enumerate(log) if f"sudo rm -rf {VM_OS_DEBS}" in line)
        clean = next(i for i, line in enumerate(log) if "systemd-run" in line)
        self.assertLess(removed, clean)

    def test_packages_of_an_earlier_build_in_the_out_folder_go(self) -> None:
        self.out_debs.mkdir(parents=True)
        (self.out_debs / "old_1.0_amd64.deb").write_text("old\n")

        self.run_build("--from-step", "3")

        self.assertEqual(FILES, sorted(path.name for path in self.out_debs.iterdir()))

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
        # The packages stay on the build VM for a look.
        self.assertTrue(self.vm_debs.exists())


def workflow_step(name: str) -> list[str]:
    """The lines of one step of the workflow, without its comments."""
    lines = WORKFLOW.read_text().splitlines()
    start = lines.index(f"      - name: {name}")
    end = next(
        (
            i
            for i in range(start + 1, len(lines))
            if lines[i].strip() and not lines[i].startswith("        ")
        ),
        len(lines),
    )
    return [line.strip() for line in lines[start:end] if not line.strip().startswith("#")]


class OsDebsArtifactTests(unittest.TestCase):
    """The build job keeps the artifact under the name the publish job
    reads: one name, in one place."""

    def artifact_name(self) -> str:
        [line] = [
            line
            for line in WORKFLOW.read_text().splitlines()
            if line.startswith("  OS_DEBS_ARTIFACT: ")
        ]
        return line.split(": ", 1)[1]

    def test_the_name_is_written_once_and_both_jobs_read_it(self) -> None:
        name = self.artifact_name()

        self.assertEqual(1, WORKFLOW.read_text().count(name))
        keep = workflow_step("Keep the OS update packages for the publish job")
        read = workflow_step("Download the OS update packages")
        self.assertIn("name: ${{ env.OS_DEBS_ARTIFACT }}", keep)
        self.assertIn("name: ${{ env.OS_DEBS_ARTIFACT }}", read)

    def test_every_run_keeps_the_packages_and_a_run_without_packages_fails(self) -> None:
        keep = workflow_step("Keep the OS update packages for the publish job")

        self.assertEqual([], [line for line in keep if line.startswith("if:")])
        self.assertIn("if-no-files-found: error", keep)
        # Where build.sh puts them: os-debs/ of its out folder.
        self.assertIn("path: ${{ runner.temp }}/ova/os-debs/*.deb", keep)
        build = "\n".join(workflow_step("Build the OVA"))
        self.assertIn('deploy/appliance/build.sh "${TAG#v}" "${RUNNER_TEMP}/ova"', build)

    def test_the_release_steps_name_the_artifact(self) -> None:
        name = self.artifact_name()

        self.assertTrue(
            f"`{name}`" in RELEASING.read_text(),
            f"docs/RELEASING.md does not name the artifact {name}",
        )


if __name__ == "__main__":
    unittest.main()
