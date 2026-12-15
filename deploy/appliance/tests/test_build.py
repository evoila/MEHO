#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of build.sh against a stub govc: the build reads the VM's power
state and finds an existing VM without govc vm.info. vm.info also reads the
VM's host, and the lab login has no rights on the host, so the stub refuses
it the way vCenter does. The export packs what the stub's export.ovf writes
into an OVA. No vCenter, no SSH."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

APPLIANCE = Path(__file__).resolve().parents[1]
BUILD = APPLIANCE / "build.sh"
VERSION = "0.38.0"
VM = f"meho-appliance-{VERSION}"
OVF = APPLIANCE / "tests" / "fixtures" / "ubuntu-noble-24.04-cloudimg.ovf"

STUB_GOVC = """#!/usr/bin/env bash
echo "$*" >>"$GOVC_LOG"
case $1 in
    vm.info) echo "govc: NoPermission" >&2; exit 1 ;;
    object.collect) cat "$GOVC_POWER_STATE" ;;
    find) cat "$GOVC_FOUND" ;;
    # export.ovf -vm <vm> -sha 0 <folder>: the descriptor at version 20, a
    # disk, and a manifest that the build must write again.
    export.ovf)
        mkdir -p "$6/$3"
        sed 's/vmx-10/vmx-20/' "$GOVC_OVF" >"$6/$3/$3.ovf"
        printf 'fake disk\n' >"$6/$3/$3-disk-0.vmdk"
        printf 'SHA1(old)= 0\n' >"$6/$3/$3.mf" ;;
esac
"""


class BuildWithoutVmInfoTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "govc").write_text(STUB_GOVC)
        for tool in ("scp", "ssh-keygen", "curl"):
            (bin_dir / tool).write_text("#!/bin/sh\nexit 0\n")
        (bin_dir / "ssh").write_text('#!/bin/sh\nprintf "%s\\n" "$*" >>"$SSH_LOG"\n')
        for tool in bin_dir.iterdir():
            tool.chmod(0o755)
        self.log = self.root / "govc.log"
        self.ssh_log = self.root / "ssh.log"
        self.power_state = self.root / "power-state"
        self.found = self.root / "found"
        self.found.write_text("")
        download = self.root / f"meho-linux-{VERSION}-amd64.tar"
        download.write_text("fake download\n")
        key = self.root / "build-key"
        key.write_text("fake key\n")
        (self.root / "build-key.pub").write_text("ssh-ed25519 fake\n")
        cache = self.root / "cache"
        cache.mkdir()
        base_image = cache / "base.ova"
        base_image.write_text("fake base image\n")
        self.env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "GOVC_LOG": str(self.log),
            "SSH_LOG": str(self.ssh_log),
            "GOVC_POWER_STATE": str(self.power_state),
            "GOVC_FOUND": str(self.found),
            "GOVC_OVF": str(OVF),
            "GOVC_URL": "https://vcenter.example.lab/sdk",
            "GOVC_USERNAME": "builder",
            "GOVC_PASSWORD": "fake",
            "GOVC_DATASTORE": "ds",
            "GOVC_FOLDER": "meho-appliance",
            "GOVC_RESOURCE_POOL": "pool",
            "GOVC_NETWORK": "net",
            "MEHO_DOWNLOAD": str(download),
            "MEHO_BUILD_HOSTNAME": "meho-build.example.lab",
            "MEHO_BUILD_ADDRESS": "10.0.0.10/24",
            "MEHO_BUILD_GATEWAY": "10.0.0.1",
            "MEHO_BUILD_DNS": "10.0.0.2",
            "MEHO_BUILD_SSH_KEY": str(key),
            "MEHO_BASE_IMAGE_URL": "https://images.example.invalid/base.ova",
            "MEHO_BASE_IMAGE_SHA256": hashlib.sha256(base_image.read_bytes()).hexdigest(),
            "MEHO_BASE_IMAGE_CACHE": str(cache),
            # No public key: test_os_packages_key.py tests the key.
            "MEHO_OS_PACKAGES_PUBLIC_KEY_FILE": str(self.root / "no-key.asc"),
        }

    def run_build(self, *options: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(BUILD), *options, VERSION, str(self.root / "out")],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def govc_calls(self) -> list[str]:
        return self.log.read_text().splitlines()

    def test_the_export_reads_the_power_state_without_vm_info(self) -> None:
        self.power_state.write_text("poweredOn\n")

        result = self.run_build("--from-step", "5")

        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("The build VM is poweredOn, not powered off.", result.stderr)
        self.assertEqual([f"object.collect -s {VM} runtime.powerState"], self.govc_calls())

    def test_an_existing_vm_is_found_without_vm_info(self) -> None:
        self.found.write_text(f"/dc/vm/meho-appliance/{VM}\n")

        result = self.run_build()

        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(f"The VM {VM} already exists in vCenter.", result.stderr)
        self.assertEqual([f"find -type m -name {VM}"], self.govc_calls())

    def test_the_export_packs_an_ova_with_a_manifest_and_sha256sums(self) -> None:
        self.power_state.write_text("poweredOff\n")
        out = self.root / "out"

        result = self.run_build("--from-step", "5")

        self.assertEqual(0, result.returncode, result.stderr)
        ova = out / f"{VM}.ova"
        with tarfile.open(ova) as archive:
            members = archive.getnames()
            files = {name: archive.extractfile(name).read() for name in members}
        # An OVA has the descriptor first, then the manifest.
        self.assertEqual([f"{VM}.ovf", f"{VM}.mf", f"{VM}-disk-0.vmdk"], members)
        manifest = sorted(files[f"{VM}.mf"].decode().splitlines())
        expected = sorted(
            f"SHA256({name})= {hashlib.sha256(files[name]).hexdigest()}"
            for name in (f"{VM}.ovf", f"{VM}-disk-0.vmdk")
        )
        self.assertEqual(expected, manifest)
        self.assertIn(f"<Version>{VERSION}</Version>", files[f"{VM}.ovf"].decode())
        sums = (out / "SHA256SUMS").read_text()
        self.assertEqual(f"{hashlib.sha256(ova.read_bytes()).hexdigest()}  {VM}.ova\n", sums)
        self.assertEqual(f"vm.destroy {VM}", self.govc_calls()[-1])

    def test_step_2_installs_the_updates_and_restarts_before_the_install(self) -> None:
        boot = self.root / "boot-id"
        boot.write_text("first-boot\n")
        self.env["BOOT_ID"] = str(boot)
        # The restart drops the SSH session and gives a new boot id; the
        # form-2 install then stops the build, so step 3 never runs.
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" >>"$SSH_LOG"\n'
            'case "$*" in\n'
            '  *boot_id*) cat "$BOOT_ID" ;;\n'
            '  *"systemctl reboot"*) echo second-boot >"$BOOT_ID"; exit 255 ;;\n'
            "  *install.sh*) exit 1 ;;\n"
            "esac\n"
        )

        result = self.run_build("--from-step", "2")

        self.assertEqual(1, result.returncode, result.stderr)
        log = self.ssh_log.read_text().splitlines()

        def first(fragment: str, start: int = 0) -> int:
            found = [i for i in range(start, len(log)) if fragment in log[i]]
            self.assertTrue(found, f"no '{fragment}' after line {start}: {log}")
            return found[0]

        # In this order: the updates, the restart, the new boot, the
        # synchronised clock, the install.
        update = first("apt-get update -q --error-on=any")
        upgrade = first("upgrade --with-new-pkgs", update)
        restart = first("sudo systemctl reboot", upgrade)
        clock = first("NTPSynchronized", first("boot_id", restart))
        first("install.sh --hostname", clock)
        self.assertIn("the build VM restarted into the kernel", result.stdout)
        self.assertFalse(any("firststart" in line for line in log), log)

    def test_step_2_stops_before_the_install_when_the_clock_does_not_synchronise(self) -> None:
        boot = self.root / "boot-id"
        boot.write_text("first-boot\n")
        self.env["BOOT_ID"] = str(boot)
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" >>"$SSH_LOG"\n'
            'case "$*" in\n'
            '  *boot_id*) cat "$BOOT_ID" ;;\n'
            '  *"systemctl reboot"*) echo second-boot >"$BOOT_ID"; exit 255 ;;\n'
            "  *NTPSynchronized*) exit 1 ;;\n"
            "esac\n"
        )

        result = self.run_build("--from-step", "2")

        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("clock did not synchronise", result.stdout + result.stderr)
        self.assertNotIn("install.sh --hostname", self.ssh_log.read_text())

    def test_the_banner_gets_the_commit_of_the_scripts_not_the_download_version(self) -> None:
        commit = subprocess.run(
            ["git", "-C", str(APPLIANCE), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()

        # Step 3 stops later at the CIS content, which the stub curl does not fetch.
        self.run_build("--from-step", "3")

        self.assertIn(
            f"sudo sed -i 's/^readonly DOCS_REF=main$/readonly DOCS_REF={commit or 'main'}/'"
            " /opt/meho/appliance/firststart/banner.sh",
            self.ssh_log.read_text(),
        )

    def test_a_stopped_hardening_still_brings_back_the_result_list(self) -> None:
        stubs = {
            # The CIS content: the stub curl writes the archive, the stub
            # sha512sum and tar accept it.
            "curl": 'while [ $# -gt 1 ]; do [ "$1" = -o ] && : >"$2"; shift; done\n',
            "sha512sum": "cat >/dev/null\n",
            "tar": "",
            # harden.sh stops, as on a rule in neither list.
            "ssh": 'printf "%s\\n" "$*" >>"$SSH_LOG"\ncase "$*" in *harden.sh*) exit 1 ;; esac\n',
            "scp": 'printf "scp %s\\n" "$*" >>"$SSH_LOG"\n',
        }
        for name, body in stubs.items():
            stub = self.root / "bin" / name
            stub.write_text("#!/bin/sh\n" + body)
            stub.chmod(0o755)

        result = self.run_build("--from-step", "3")

        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("cis/harden.sh stopped on the build VM (exit code 1).", result.stderr)
        log = self.ssh_log.read_text().splitlines()
        [harden] = [index for index, line in enumerate(log) if "harden.sh" in line]
        self.assertIn("sudo rm -f /run/meho-cis-results.txt", "\n".join(log[:harden]))
        copy = f"/run/meho-cis-results.txt {self.root}/out/meho-appliance-{VERSION}-cis.txt"
        self.assertTrue(any(copy in line for line in log[harden + 1 :]), log)


if __name__ == "__main__":
    unittest.main()
