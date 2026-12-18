# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""A fake machine for the tests of install.sh.

The tests run the real install.sh without root, without RKE2 and without a
network, and they change nothing on the machine that runs them:

- install.sh, lib/, storage/ and chart/values-single-node.yaml are copied
  into a temporary download folder, next to fake RKE2 files, a fake MEHO
  image archive, a fake chart, a fake meho CLI, a VERSION file and a stub
  bin/helm.
- MEHO_TEST_ROOT points install.sh to a temporary root folder. It holds the
  host files the script reads (/etc/os-release, /etc/passwd, /etc/group,
  /proc/meminfo, /run/systemd/system, /proc/sys/kernel/random/uuid and the
  kernel settings of RKE2's CIS profile in /proc/sys) and receives every
  file the script writes.
- PATH holds only stub commands and links to the few real tools the script
  needs. Each stub answers from one file in the "fake" folder and writes its
  arguments to calls.log, so a test changes one answer and reads the calls.
- SSH_CONNECTION says that an admin at 10.0.0.9 runs the script over SSH.
  A test sets ssh_connection to None for a run on the machine's console.
- Standard input is empty and not a terminal. A test gives terminal_input
  to run the script on a pseudo-terminal that the input is typed into.

The default answers describe a healthy Ubuntu 24.04 machine on which RKE2
gets ready at once, Helm installs the core at once, and both Secrets of the
core exist. The fake RKE2 does not run after the install and the fake Helm
lists no release, so a second run finds no install; mark_installed() makes
the machine look installed, for the tests of the update. RKE2's installer
puts RKE2's kernel settings file for the CIS profile
(fixtures/rke2-cis-sysctl.conf) under /usr/local/share/rke2, as the real
one does. "systemctl restart systemd-sysctl.service" loads every file of
/etc/sysctl.d into /proc/sys, and useradd and groupadd add their lines to
/etc/passwd and /etc/group. A restart of rke2-server starts a new run of
it, with a new invocation id.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from collections.abc import Iterator
from pathlib import Path

LINUX_SERVER = Path(__file__).resolve().parents[1]
INSTALL_SH = LINUX_SERVER / "install.sh"
APPLIANCE_BANNER_SH = LINUX_SERVER.parent / "appliance" / "firststart" / "banner.sh"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
FAIL_LINE = re.compile(r"^\[FAIL\] .*$", re.MULTILINE)

# The fake values the stubs answer with. A test greps for them. The two
# login values stand in for the first-login passwords of the Secret; they
# are fixed test strings, not credentials.
TENANT_ID = "3f1c2a7e-9b4d-4e2a-8c1f-5d6e7f8a9b0c"
INSTALL_DATE = "2026-10-23T12:00:00Z"
ADMIN_LOGIN_VALUE = "fake-admin-login-7f3a"
UNSEAL_KEY = "fake-unseal-key-5e2b8a4c"
SECRET_VALUES = (ADMIN_LOGIN_VALUE, UNSEAL_KEY)

# RKE2's kernel settings file for the CIS profile, as RKE2 v1.37.1 ships it,
# and the place where its tarball installer puts it.
RKE2_CIS_SYSCTL = (FIXTURES / "rke2-cis-sysctl.conf").read_text()
RKE2_SHARE_DIR = "/usr/local/share/rke2"
# The values of these kernel settings on a fresh Ubuntu 24.04 machine.
KERNEL_DEFAULTS = {
    "vm.overcommit_memory": "0",
    "vm.panic_on_oom": "0",
    "kernel.panic": "0",
    "kernel.panic_on_oops": "0",
}

# The lock of install.sh and of the meho-host commands that change the
# machine (lib/common.sh): the folder itself, locked with flock.
HOST_LOCK = "/run/meho"
# The line of a run that finds the lock held. meho-host says "the command"
# where install.sh says "install.sh", in this line and in the two below.
LOCK_HELD_LINE = (
    "[FAIL] another install.sh or meho-host command changes this machine now (lock "
    "/run/meho). Nothing was changed. Fix: run {command} again after the other "
    "command ends."
)
# The lines of a run that finds something at /run/meho that is not a folder
# of root with mode 700. {problem} names what is wrong. Neither line deletes
# what could hold data: a folder is removed only when it is empty (rmdir),
# and a link or a file is moved aside (mv -n), never deleted.
_LOCK_UNSAFE_START = (
    "[FAIL] the lock folder /run/meho {problem}. The lock must be a folder of root with mode "
    "700, so that no other account can hold it. Nothing was changed. Fix: make sure that no "
    "install.sh or meho-host command runs, and look at it with 'sudo ls -la /run/meho'. "
)
_LOCK_UNSAFE_END = " A restart of the machine also empties /run. Then run {command} again."
LOCK_UNSAFE_FOLDER_LINE = (
    _LOCK_UNSAFE_START
    + (
        "When the folder is empty, remove it with 'sudo rmdir /run/meho', which never deletes "
        "a file."
    )
    + _LOCK_UNSAFE_END
)
LOCK_NOT_A_FOLDER_LINE = (
    _LOCK_UNSAFE_START
    + (
        "When no program needs it, move it aside with 'sudo mv -n /run/meho /run/meho.old', "
        "which deletes nothing and never replaces a file."
    )
    + _LOCK_UNSAFE_END
)


def stat_of_another_owner() -> str:
    """The body of a stat stub that says the user nobody (65534) owns every
    file, as for a lock folder that another account made. Every other
    question goes to the real stat."""
    found = shutil.which("stat")
    if found is None:
        raise RuntimeError("the tests need 'stat' on PATH")
    return (
        'case "$2" in\n'
        "  %u) echo 65534 ;;\n"
        "  %U) echo nobody ;;\n"
        f'  *) exec "{found}" "$@" ;;\n'
        "esac\n"
    )


@contextlib.contextmanager
def held_lock(lock: Path) -> Iterator[None]:
    """Hold the lock folder, as another run of install.sh or meho-host does:
    the folder with mode 0700, open, with flock on it. The lock ends when the
    block ends."""
    lock.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock.chmod(0o700)
    descriptor = os.open(lock, os.O_RDONLY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


REAL_TOOLS = (
    "bash",
    "sh",
    "env",
    "cat",
    "mkdir",
    "chmod",
    "install",
    "mv",
    "rm",
    "mktemp",
    "dirname",
    "awk",
    "sed",
    "grep",
    "sort",
    "tar",
    "flock",
    "stat",
)

# What "nft list chain inet meho prerouting" prints for the file install.sh
# writes (nft 1.0.9). test_firewall_nft.py checks the real output.
PREROUTING_CHAIN = """\
table inet meho {
\tchain prerouting {
\t\ttype filter hook prerouting priority mangle; policy drop;
\t\tiif "lo" accept
\t\tct state established,related accept
\t\tcounter packets 0 bytes 0
\t}
}
"""

STUBS = {
    "id": 'case "$1" in -u) cat "$MEHO_FAKE/uid" ;; *) exit 1 ;; esac',
    "uname": 'case "$1" in -m) cat "$MEHO_FAKE/arch" ;; *) echo Linux ;; esac',
    "getconf": 'cat "$MEHO_FAKE/cpus"',
    "df": textwrap.dedent("""\
        echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
        echo "/dev/sda2 300000000 1000 $(cat "$MEHO_FAKE/disk_free_kib") 1% /"
        """),
    "pgrep": 'grep -qxF -- "$2" "$MEHO_FAKE/processes"',
    "ss": 'case "$*" in *-t*) cat "$MEHO_FAKE/ss_tcp" ;; *-u*) cat "$MEHO_FAKE/ss_udp" ;; esac',
    "timedatectl": 'cat "$MEHO_FAKE/ntp_synchronized"',
    "hostname": 'cat "$MEHO_FAKE/hostname_fqdn"',
    "systemctl": textwrap.dedent(r"""
        case "$1" in
          is-active) grep -qxF -- "$3" "$MEHO_FAKE/active_units" ;;
          is-enabled) grep -qxF -- "$3" "$MEHO_FAKE/enabled_units" ;;
          show) cat "$MEHO_FAKE/rke2_invocation_id" ;;
          enable)
            case "$*" in
              *rke2-server*) exit "$(cat "$MEHO_FAKE/systemctl_enable_rc")" ;;
            esac ;;
          restart)
            if [ "$2" = systemd-sysctl.service ]; then
              rc=$(cat "$MEHO_FAKE/sysctl_restart_rc")
              [ "$rc" = 0 ] || exit "$rc"
              for file in "$MEHO_TEST_ROOT"/etc/sysctl.d/*.conf; do
                [ -f "$file" ] && sed -n 's/^ *-*\([a-z0-9_.]*\) *= *\(.*\)$/\1 \2/p' "$file"
              done | while read -r key value; do
                path="$MEHO_TEST_ROOT/proc/sys/$(printf '%s' "$key" | sed 's|\.|/|g')"
                mkdir -p "${path%/*}"
                printf '%s\n' "$value" > "$path"
              done
              exit 0
            fi
            rc=$(cat "$MEHO_FAKE/systemctl_restart_rc")
            case "$*" in
              *rke2-server*)
                new_run=$(cat "$MEHO_FAKE/rke2_restart_starts_a_new_run")
                if [ "$rc" = 0 ] && [ "$new_run" = yes ]; then
                  run=$(cat "$MEHO_FAKE/rke2_invocation_id")
                  printf '%s+\n' "$run" > "$MEHO_FAKE/rke2_invocation_id"
                fi ;;
            esac
            exit "$rc" ;;
          disable) exit "$(cat "$MEHO_FAKE/systemctl_disable_rc")" ;;
        esac
        """).lstrip("\n"),
    # useradd and groupadd add a line for the name, their last argument.
    "useradd": textwrap.dedent("""\
        rc=$(cat "$MEHO_FAKE/useradd_rc")
        [ "$rc" = 0 ] || exit "$rc"
        for name; do :; done
        case " $* " in
          *" -U "*) printf '%s:x:998:\\n' "$name" >> "$MEHO_TEST_ROOT/etc/group" ;;
        esac
        printf '%s:x:998:998:etcd user:/nonexistent:/sbin/nologin\\n' "$name" \\
            >> "$MEHO_TEST_ROOT/etc/passwd"
        """),
    "groupadd": textwrap.dedent("""\
        rc=$(cat "$MEHO_FAKE/groupadd_rc")
        [ "$rc" = 0 ] || exit "$rc"
        for name; do :; done
        printf '%s:x:997:\\n' "$name" >> "$MEHO_TEST_ROOT/etc/group"
        """),
    "nft": textwrap.dedent("""\
        case "$*" in
          "list tables") exit 0 ;;
          "list table inet meho") exit "$(cat "$MEHO_FAKE/nft_table_rc")" ;;
          "list chain inet meho prerouting")
            cat "$MEHO_FAKE/nft_chain_out"
            exit "$(cat "$MEHO_FAKE/nft_chain_rc")" ;;
          "-c -f "*) cat "$MEHO_FAKE/nft_check_out"; exit "$(cat "$MEHO_FAKE/nft_check_rc")" ;;
          *) exit 1 ;;
        esac
        """),
    "resolvectl": 'cat "$MEHO_FAKE/resolvectl_out"; exit "$(cat "$MEHO_FAKE/resolvectl_rc")"',
    "getent": 'cat "$MEHO_FAKE/getent_out"; exit "$(cat "$MEHO_FAKE/getent_rc")"',
    "ip": textwrap.dedent("""\
        case "$*" in
          "-4 -o addr show scope global") cat "$MEHO_FAKE/ip_addr_global" ;;
          "-4 -o addr show") cat "$MEHO_FAKE/ip_addr" ;;
          "-4 route show") cat "$MEHO_FAKE/ip_route" ;;
          *) exit 1 ;;
        esac
        """),
    "sleep": ":",
    "date": f"echo {INSTALL_DATE}",
}

# The Secret answers are what kubectl prints for the script's templates:
# the decoded values.
KUBECTL_STUB = textwrap.dedent("""\
    case "$*" in
      *"get nodes"*) cat "$MEHO_FAKE/kube_nodes" ;;
      *"get storageclass"*) cat "$MEHO_FAKE/kube_storageclass" ;;
      *"get deployment"*) cat "$MEHO_FAKE/kube_deployment" ;;
      *"get secret meho-core-first-login "*)
        cat "$MEHO_FAKE/kube_secret_first_login"
        exit "$(cat "$MEHO_FAKE/kube_secret_first_login_rc")" ;;
      *"get secret meho-core-vault-unseal "*)
        cat "$MEHO_FAKE/kube_secret_unseal"
        exit "$(cat "$MEHO_FAKE/kube_secret_unseal_rc")" ;;
      *"get configmap meho-config "*) exit "$(cat "$MEHO_FAKE/kube_configmap_rc")" ;;
      *" annotate "*|*" label "*) exit "$(cat "$MEHO_FAKE/kube_mark_rc")" ;;
      *"get secret meho-core-tls "*)
        cat "$MEHO_FAKE/kube_secret_tls"
        exit "$(cat "$MEHO_FAKE/kube_secret_tls_rc")" ;;
      *) exit 1 ;;
    esac
    """)

# The download's meho command. Its calls go to calls.log, like every stub.
MEHO_CLI_STUB = textwrap.dedent("""\
    # fake meho CLI {version}
    exit 0
    """)

# The CA of the console certificate, as kubectl prints it decoded. Made up.
CONSOLE_CA = "-----BEGIN CERTIFICATE-----\nMIIBfakeConsoleCA\n-----END CERTIFICATE-----\n"

# Like RKE2's installer, the stub puts RKE2's kernel settings file for the
# CIS profile into the share folder of RKE2.
RKE2_INSTALLER_STUB = textwrap.dedent("""\
    printf 'rke2-installer INSTALL_RKE2_ARTIFACT_PATH=%s\\n' "$INSTALL_RKE2_ARTIFACT_PATH" \\
        >> "$MEHO_FAKE/calls.log"
    rc=$(cat "$MEHO_FAKE/rke2_installer_rc")
    if [ "$rc" = 0 ]; then
        share="$MEHO_TEST_ROOT$(cat "$MEHO_FAKE/rke2_share_dir")"
        mkdir -p "$share"
        cat "$MEHO_FAKE/rke2_cis_sysctl" > "$share/rke2-cis-sysctl.conf"
    fi
    exit "$rc"
    """)

# "helm list" answers with the releases the fake cluster has.
HELM_STUB = textwrap.dedent("""\
    if [ "$1" = list ]; then
        cat "$MEHO_FAKE/helm_releases"
        exit "$(cat "$MEHO_FAKE/helm_list_rc")"
    fi
    cat "$MEHO_FAKE/helm_stdout"
    cat "$MEHO_FAKE/helm_stderr" >&2
    exit "$(cat "$MEHO_FAKE/helm_rc")"
    """)

UBUNTU_2404 = textwrap.dedent("""\
    PRETTY_NAME="Ubuntu 24.04.3 LTS"
    NAME="Ubuntu"
    VERSION_ID="24.04"
    ID=ubuntu
    ID_LIKE=debian
    """)

ADDRESS_LINE = (
    "2: ens18    inet 10.0.0.5/24 brd 10.0.0.255 scope global ens18\\"
    "       valid_lft forever preferred_lft forever\n"
)

DEFAULT_ANSWERS = {
    "uid": "0",
    "arch": "x86_64",
    "cpus": "4",
    "disk_free_kib": str(200 * 10**9 // 1024),
    "processes": "",
    "ss_tcp": "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n",
    "ss_udp": "UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\nUNCONN 0 0 10.0.0.5:123 0.0.0.0:*\n",
    "ntp_synchronized": "yes",
    "hostname_fqdn": "meho.example.com",
    "active_units": "systemd-resolved\n",
    "enabled_units": "meho-firewall.service\n",
    "resolvectl_out": "meho.example.com: 10.0.0.5                     -- link: ens18\n",
    "resolvectl_rc": "0",
    "getent_out": "10.0.0.5        STREAM meho.example.com\n10.0.0.5        DGRAM\n",
    "getent_rc": "0",
    "ip_addr_global": ADDRESS_LINE,
    "ip_addr": "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n" + ADDRESS_LINE,
    "ip_route": (
        "default via 10.0.0.1 dev ens18 proto static\n"
        "10.0.0.0/24 dev ens18 proto kernel scope link src 10.0.0.5\n"
    ),
    "kube_nodes": "True",
    "kube_storageclass": "true",
    "kube_deployment": "1",
    "kube_secret_first_login": (
        f"admin_password={ADMIN_LOGIN_VALUE}\n"
        "admin_username=admin\n"
    ),
    "kube_secret_first_login_rc": "0",
    "kube_secret_unseal": f"{UNSEAL_KEY}\n",
    "kube_secret_unseal_rc": "0",
    "kube_configmap_rc": "1",
    "kube_mark_rc": "0",
    "kube_secret_tls": CONSOLE_CA,
    "kube_secret_tls_rc": "0",
    "rke2_installer_rc": "0",
    "rke2_share_dir": RKE2_SHARE_DIR,
    "rke2_cis_sysctl": RKE2_CIS_SYSCTL,
    "useradd_rc": "0",
    "groupadd_rc": "0",
    "sysctl_restart_rc": "0",
    "systemctl_enable_rc": "0",
    "helm_stdout": (
        'Release "meho" has been installed.\nNOTES:\nRead it with: kubectl -n meho get secret\n'
    ),
    "helm_stderr": "",
    "helm_rc": "0",
    "helm_releases": "",
    "helm_list_rc": "0",
    "rke2_invocation_id": "rke2-run-1\n",
    "rke2_restart_starts_a_new_run": "yes",
    "systemctl_restart_rc": "0",
    "systemctl_disable_rc": "0",
    "nft_table_rc": "0",
    "nft_chain_rc": "0",
    "nft_chain_out": PREROUTING_CHAIN,
    "nft_check_rc": "0",
    "nft_check_out": "",
}

# An admin at 10.0.0.9 is logged in over SSH to this machine (10.0.0.5).
SSH_SESSION = "10.0.0.9 50022 10.0.0.5 22"

DOWNLOAD_PAYLOAD = {
    "rke2/rke2.linux-amd64.tar.gz": "fake RKE2 binaries\n",
    "rke2/rke2-images.linux-amd64.tar.zst": "fake RKE2 images\n",
    "rke2/sha256sum-amd64.txt": "fake checksums\n",
    "images/meho-images.linux-amd64.tar.zst": "fake MEHO images\n",
    "chart/meho-0.36.0.tgz": "fake chart\n",
    "VERSION": (
        "MEHO_VERSION=0.36.0\n"
        "MEHO_IMAGE_TAG=v0.36.0\n"
        "CHART_VERSION=0.36.0\n"
        "RKE2_VERSION=v1.37.1+rke2r1\n"
        "HELM_VERSION=v3.16.4\n"
        "BUILD_DATE=2026-10-23T00:00:00Z\n"
    ),
}


VERSION_FILE = textwrap.dedent("""\
    MEHO_VERSION={meho}
    MEHO_IMAGE_TAG=v{meho}
    CHART_VERSION={meho}
    RKE2_VERSION={rke2}
    HELM_VERSION=v3.16.4
    BUILD_DATE=2026-10-23T00:00:00Z
    """)


def kernel_path(key: str) -> str:
    """The /proc/sys path of a kernel setting, such as vm.panic_on_oom."""
    return "/proc/sys/" + key.replace(".", "/")


def _write_script(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    log = f'printf \'%s %s\\n\' "{path.name}" "$*" >> "$MEHO_FAKE/calls.log"\n'
    path.write_text("#!/bin/sh\n" + log + body)
    path.chmod(0o755)


class FakeMachine:
    """One fake machine and one fake download, in a temporary folder."""

    def __init__(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory(prefix="meho-install-test-")
        base = Path(self._tempdir.name)
        self.root = base / "root"
        self.fake = base / "fake"
        self.download = base / "download"
        self.stubs = base / "stubs"
        self.tools = base / "tools"
        self.home = base / "home"
        for folder in (self.root, self.fake, self.stubs, self.tools, self.home):
            folder.mkdir()
        self._copy_download()
        self._link_real_tools()
        for name, body in STUBS.items():
            _write_script(self.stubs / name, body)
        _write_script(self.host_path("/var/lib/rancher/rke2/bin/kubectl"), KUBECTL_STUB)
        for name, content in DEFAULT_ANSWERS.items():
            self.answer(name, content)
        (self.fake / "calls.log").write_text("")
        self.host_file("/etc/os-release", UBUNTU_2404)
        self.host_file("/proc/meminfo", "MemTotal:       16303756 kB\nMemFree:  1000 kB\n")
        self.host_file("/proc/sys/kernel/random/uuid", TENANT_ID + "\n")
        self.host_file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        self.host_file("/etc/group", "root:x:0:\n")
        for key, value in KERNEL_DEFAULTS.items():
            self.host_file(kernel_path(key), value + "\n")
        self.host_path("/run/systemd/system").mkdir(parents=True)
        self.ssh_connection: str | None = SSH_SESSION

    def close(self) -> None:
        self._tempdir.cleanup()

    def _copy_download(self) -> None:
        self.download.mkdir()
        shutil.copy2(INSTALL_SH, self.download / "install.sh")
        shutil.copy2(LINUX_SERVER / "meho-host", self.download / "meho-host")
        shutil.copytree(LINUX_SERVER / "lib", self.download / "lib")
        shutil.copytree(LINUX_SERVER / "storage", self.download / "storage")
        (self.download / "appliance").mkdir()
        shutil.copy2(APPLIANCE_BANNER_SH, self.download / "appliance" / "banner.sh")
        (self.download / "chart").mkdir()
        shutil.copy2(
            LINUX_SERVER / "values-single-node.yaml",
            self.download / "chart" / "values-single-node.yaml",
        )
        _write_script(self.download / "rke2" / "install.sh", RKE2_INSTALLER_STUB)
        _write_script(self.download / "bin" / "helm", HELM_STUB)
        _write_script(self.download / "bin" / "meho", MEHO_CLI_STUB.format(version="0.36.0"))
        for name, content in DOWNLOAD_PAYLOAD.items():
            path = self.download / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)

    def _link_real_tools(self) -> None:
        for tool in REAL_TOOLS:
            found = shutil.which(tool)
            if found is None:
                raise RuntimeError(f"the tests need '{tool}' on PATH")
            (self.tools / tool).symlink_to(found)

    def answer(self, name: str, content: str) -> None:
        """Set what one stub command answers. The names are in DEFAULT_ANSWERS."""
        (self.fake / name).write_text(content)

    def add_stub(self, name: str, body: str = "exit 0") -> None:
        """Put one more stub command on PATH."""
        _write_script(self.stubs / name, body)

    def host_path(self, path: str) -> Path:
        """The place of a machine path, such as /etc/meho, below the fake root."""
        return self.root / path.lstrip("/")

    def host_file(self, path: str, content: str) -> None:
        target = self.host_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def mark_installed(self) -> None:
        """What a machine shows after the install: rke2-server runs, and Helm
        has the release meho. The fake RKE2 and Helm do not do this alone."""
        active = (self.fake / "active_units").read_text()
        self.answer("active_units", active + "rke2-server.service\n")
        self.answer("helm_releases", "meho\n")

    def remove_install_record(self) -> None:
        """Make the machine look new again for one more first install: with
        the fake RKE2 not running, the install record was the only sign of
        the install before."""
        self.host_path("/etc/meho/install.json").unlink()

    def set_download_version(self, meho: str, rke2: str = "v1.37.1+rke2r1") -> None:
        """Turn the fake download into the download of another version. The
        chart, the image archive and the meho CLI then name that version."""
        for chart in (self.download / "chart").glob("meho-*.tgz"):
            chart.unlink()
        (self.download / "chart" / f"meho-{meho}.tgz").write_text(f"fake chart {meho}\n")
        (self.download / "VERSION").write_text(VERSION_FILE.format(meho=meho, rke2=rke2))
        archive = self.download / "images" / "meho-images.linux-amd64.tar.zst"
        archive.write_text(f"fake MEHO images {meho}\n")
        _write_script(self.download / "bin" / "meho", MEHO_CLI_STUB.format(version=meho))

    def install_rke2_files(self) -> None:
        """What RKE2's installer leaves on the disk that install.sh reads:
        RKE2's kernel settings file for the CIS profile."""
        self.host_file(f"{RKE2_SHARE_DIR}/rke2-cis-sysctl.conf", RKE2_CIS_SYSCTL)

    def calls(self) -> str:
        """Every stub call so far, one line each: the command and its arguments."""
        return (self.fake / "calls.log").read_text()

    def run(
        self, *args: str, shell: str | None = None, terminal_input: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Run install.sh with the arguments, directly or with the given shell.
        With terminal_input, standard input is a pseudo-terminal on which
        that text was typed."""
        command = [str(self.download / "install.sh"), *args]
        if shell is not None:
            command.insert(0, str(self.tools / shell))
        env = {
            "PATH": f"{self.stubs}:{self.tools}",
            "MEHO_TEST_ROOT": str(self.root),
            "MEHO_FAKE": str(self.fake),
            "HOME": str(self.home),
            "LC_ALL": "C",
        }
        if self.ssh_connection is not None:
            env["SSH_CONNECTION"] = self.ssh_connection
        if terminal_input is None:
            return subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                env=env,
                check=False,
                timeout=60,
            )
        leader, follower = os.openpty()
        try:
            os.write(leader, terminal_input.encode())
            return subprocess.run(
                command,
                stdin=follower,
                capture_output=True,
                text=True,
                env=env,
                check=False,
                timeout=60,
            )
        finally:
            os.close(leader)
            os.close(follower)


class InstallTestCase(unittest.TestCase):
    """Gives each test its own fake machine in self.machine."""

    def setUp(self) -> None:
        self.machine = FakeMachine()
        self.addCleanup(self.machine.close)

    @staticmethod
    def output(result: subprocess.CompletedProcess[str]) -> str:
        """Standard output, then standard error, each from a new line. A
        question on the terminal ends without a line break."""
        return result.stdout + "\n" + result.stderr

    def assert_succeeds(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual([], FAIL_LINE.findall(self.output(result)))

    def assert_fails_once(self, result: subprocess.CompletedProcess[str], *fragments: str) -> str:
        """Exit code 1, exactly one [FAIL] line, and the line says what to fix."""
        output = self.output(result)
        self.assertEqual(1, result.returncode, output)
        fail_lines: list[str] = FAIL_LINE.findall(output)
        self.assertEqual(1, len(fail_lines), output)
        line = fail_lines[0]
        self.assertIn(" Fix: ", line)
        for fragment in fragments:
            self.assertIn(fragment, line)
        return line

    def assert_usage_error(self, result: subprocess.CompletedProcess[str], fragment: str) -> None:
        self.assertEqual(2, result.returncode, self.output(result))
        self.assertIn(fragment, result.stderr)
        self.assertEqual([], FAIL_LINE.findall(self.output(result)))

    def written_files(self) -> list[str]:
        """Files the script wrote below the fake root: everything but the inputs.
        The lock that every run takes first is a folder, so it is no file."""
        inputs = {
            "etc/os-release",
            "etc/hosts",
            "etc/passwd",
            "etc/group",
            "proc/meminfo",
            "proc/sys/kernel/random/uuid",
            "var/lib/rancher/rke2/bin/kubectl",
            f"{RKE2_SHARE_DIR}/rke2-cis-sysctl.conf".lstrip("/"),
            *(kernel_path(key).lstrip("/") for key in KERNEL_DEFAULTS),
        }
        found = []
        for path in self.machine.root.rglob("*"):
            relative = path.relative_to(self.machine.root).as_posix()
            if path.is_file() and relative not in inputs:
                found.append(relative)
        return sorted(found)
