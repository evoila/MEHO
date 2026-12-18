#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of meho-host: the check list, its JSON form and exit codes, the
hardening lines of the check (the firewall, RKE2's CIS profile and the
console certificate), the support bundle and what is removed from it, the
SSH rule of the firewall (admin-network), the log server of the appliance
and its way out through the firewall (log-server, #5752), uninstall with the
host changes of RKE2's CIS profile (#5133), and the install of meho-host and
the files of lib/ it sources by install.sh."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from harness import LINUX_SERVER, RKE2_CIS_SYSCTL, FakeMachine, InstallTestCase
from host_harness import (
    ACCOUNT_ANSWERS,
    GROUPDEL_STUB,
    HEALTHY_PODS,
    INSTALL_RECORD,
    MEHO_PODS,
    PREROUTING_CHAIN,
    GTLS_MODULE,
    TRAEFIK_POD,
    USERDEL_STUB,
    HostTestCase,
    certificate_table,
    console_certificate,
    df_answer,
    pod_line,
)

SUPPORT_HINT = "run 'meho-host support-bundle' and send the file to support."
RULES = "/etc/meho/firewall.nft"
# The file install.sh writes with --admin-network 10.0.50.0/24.
RULES_FIXTURE = LINUX_SERVER / "tests" / "fixtures" / "firewall-admin-network.nft"
FIREWALL_UNIT = "/etc/systemd/system/meho-firewall.service"
RKE2_DROPIN = "/etc/systemd/system/rke2-server.service.d/meho-firewall.conf"
RKE2_UNIT = "/etc/systemd/system/rke2-server.service"
RKE2_UNINSTALL = "/usr/local/bin/rke2-uninstall.sh"
MEHO_COMMANDS = ("/usr/local/bin/meho", "/usr/local/sbin/meho-host")
MEHO_HOST_LIB = "/usr/local/lib/meho-host"
LIB_FILES = ("firewall.sh", "cis.sh", "targets.sh")
# The fake rke2-uninstall.sh removes what the real one removes: RKE2's
# unit, its data, its binaries and itself.
RKE2_UNINSTALL_STUB = (
    '#!/bin/sh\nprintf \'%s\\n\' "rke2-uninstall.sh" >> "$MEHO_FAKE/calls.log"\n'
    f'rm -rf "$MEHO_TEST_ROOT{RKE2_UNIT}" "$MEHO_TEST_ROOT/var/lib/rancher" '
    '"$MEHO_TEST_ROOT/usr/local/bin/rke2" "$0"\n'
)
REMOVE_FIREWALL = (
    "systemctl disable meho-firewall.service && rm -r "
    "/etc/systemd/system/meho-firewall.service /etc/meho && systemctl daemon-reload && "
    "nft delete table inet meho"
)
# The host changes of RKE2's CIS profile (lib/cis.sh) and the record of the
# parts of the etcd account that the install created.
SYSCTL_FILE = "/etc/sysctl.d/60-rke2-cis.conf"
ETCD_RECORD = "/etc/meho/etcd-account"
# The lines of /etc/passwd and /etc/group without the etcd account. The
# names avoid "passwd", which CodeQL reads as a password.
BASE_USERS = "root:x:0:0:root:/root:/bin/bash\n"
BASE_GROUPS = "root:x:0:\n"
ETCD_USER = "etcd:x:998:998:etcd user:/nonexistent:/sbin/nologin\n"
ETCD_GROUP = "etcd:x:998:\n"
# The part of the install record that uninstall reads for the routes of the
# old pod network, as lib/core.sh writes it.
POD_RANGE_RECORD = (
    '{\n  "options": {\n    "cluster_cidr": "10.42.0.0/16",\n'
    '    "service_cidr": "10.43.0.0/16"\n  }\n}\n'
)
KERNEL_LINE = (
    f"Removing {SYSCTL_FILE} does not change the running kernel. A restart of this "
    "machine brings back the operating system's own kernel values."
)
OK_LINES = [
    "[ok]   node: Ready",
    "[ok]   pods: all 7 pods in meho, kube-system, local-path-storage run",
    "[ok]   disk: /var/lib/rancher has 150 GB free (75%); /var/lib/meho has 150 GB free (75%)",
    "[ok]   certificates: all 2 RKE2 certificates are valid for at least 30 days",
    (
        "[ok]   firewall: on: the table inet meho is loaded, its chain prerouting drops what it "
        "does not allow, and meho-firewall.service loads it at every start"
    ),
    (
        "[ok]   cis-profile: on: RKE2's settings set profile: cis, and the machine has the etcd "
        "user and the kernel settings the profile needs"
    ),
    "[ok]   console-certificate: valid for meho.example.com until 2027-10-23 (365 days left)",
    "[ok]   connector-packages: none",
    (
        "[ok]   keycloak-console: closed: the MEHO address does not route the Keycloak admin "
        "console. To add people, open it with: sudo meho-host keycloak-console on"
    ),
]
CHECK_NAMES = [
    "node",
    "pods",
    "disk",
    "certificates",
    "firewall",
    "cis-profile",
    "console-certificate",
    "connector-packages",
    "keycloak-console",
]
FIREWALL_FIX = (
    "Fix: load the MEHO firewall and keep it on at every start: systemctl enable "
    "meho-firewall.service && systemctl restart meho-firewall.service. It needs nft (the "
    "package nftables) and the rules in /etc/meho/firewall.nft, whose chain prerouting keeps "
    "policy drop. If it does not start, see its log: journalctl -u meho-firewall.service -e"
)
CIS_FIX = (
    "Fix: set back what this line names, as install.sh set it up for RKE2's CIS profile. Then "
    f"restart RKE2: systemctl restart rke2-server. If the cause is not clear, {SUPPORT_HINT}"
)
CERTIFICATE_FIX = (
    "Fix: install a certificate for the host name of this install that is valid for more than "
    "30 days: sudo meho-host certificate --cert <chain.pem> --key <key.pem>"
)
# log-server: rsyslog's file, the CA file, and the two lines in the chain
# output of the firewall file, in front of its counter.
LOG_CONF = "/etc/rsyslog.d/10-meho-log-server.conf"
LOG_CA = "/etc/rsyslog.d/meho-log-server-ca.pem"
LOG_NOTE = "        # The log server, set with meho-host log-server: "
COUNTER_NOTE = "        # Counts the packets that reach the policy."
CONF_HEAD = (
    "# Written by meho-host log-server. Every log line of this machine also goes\n"
    "# to the log server below. Remove it with: meho-host log-server none\n"
)
CONF_QUEUE = (
    '    action.resumeRetryCount="-1" queue.type="LinkedList" queue.filename="meho-log-server"\n'
    '    queue.maxDiskSpace="1g" queue.saveOnShutdown="on")\n'
)
FORM_2_FAIL = (
    "[FAIL] This is a Linux server with MEHO (install form 2). Its operating system and its "
    "logging belong to you, so meho-host changes nothing. Fix: send the logs to your log "
    "server with your own settings of rsyslog or journald, as on your other servers."
)
NO_LOG_SERVER_LINE = (
    "[ok]   log-server: none set, so the logs stay on this machine. To send them to your log "
    "server: meho-host log-server <host>"
)
BUNDLE_PATH = "/var/lib/meho/support/meho-support-meho.example.com-20261023T120000Z.tar.gz"
BUNDLE_FILES = {
    "check.json",
    *(f"pods/meho.{pod}.log" for pod in MEHO_PODS),
    f"pods/kube-system.{TRAEFIK_POD}.log",
    "objects/meho.txt",
    "objects/meho.secrets.txt",
    "objects/kube-system.txt",
    "objects/kube-system.secrets.txt",
    "objects/local-path-storage.txt",
    "objects/local-path-storage.secrets.txt",
    "events.txt",
    "node.txt",
    "rke2-server.journal.txt",
    "os/os-release.txt",
    "os/uname.txt",
    "os/free.txt",
    "os/df.txt",
    "os/ip-addr.txt",
    "os/ip-route.txt",
    "os/timedatectl.txt",
    "install.json",
}


class UsageTests(HostTestCase):
    def test_help_lists_both_commands_and_needs_no_root(self) -> None:
        self.host.answer("uid", "1000")

        result = self.host.run("--help")

        self.assertEqual(0, result.returncode, result.stderr)
        for text in (
            "check [--json]",
            "support-bundle",
            "admin-network",
            "log-server <host>[:<port>] [--tls <ca.pem>]",
            "uninstall",
            "certificate --cert <chain.pem> --key <key.pem>",
            "keyholder on",
            "keyholder off",
            "unseal",
            "Never give the key on the command line",
            "Exit codes:",
        ):
            self.assertIn(text, result.stdout)
        self.assertNotIn("id -u", self.host.calls())
        self.assertFalse(self.host.host_path("/var/lib/meho/support").exists())

    def test_no_command_is_a_usage_error(self) -> None:
        self.assert_usage_error(self.host.run(), "no command given")

    def test_an_unknown_command_is_a_usage_error(self) -> None:
        self.assert_usage_error(self.host.run("reboot"), "unknown command: reboot")

    def test_an_unknown_option_of_check_is_a_usage_error(self) -> None:
        self.assert_usage_error(self.host.run("check", "--all"), "unknown option of check: --all")

    def test_support_bundle_takes_no_option(self) -> None:
        self.assert_usage_error(
            self.host.run("support-bundle", "--json"), "support-bundle takes no option: --json"
        )

    def test_not_root_fails_with_the_sudo_command(self) -> None:
        self.host.answer("uid", "1000")

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn(
            "[FAIL] meho-host does not run as root. Fix: run it with sudo: sudo meho-host check",
            result.stderr,
        )


class CheckTestCase(HostTestCase):
    """A fake machine with the install record, which names the host."""

    def setUp(self) -> None:
        super().setUp()
        self.host.host_file("/etc/meho/install.json", INSTALL_RECORD)

    def line(self, name: str) -> str:
        """The line of one check in the text output of 'meho-host check'."""
        result = self.host.run("check")
        found = [line for line in result.stdout.splitlines() if f" {name}: " in line]
        self.assertEqual(1, len(found), result.stdout + result.stderr)
        return found[0]


class CheckTests(CheckTestCase):
    def test_a_healthy_machine_is_all_green(self) -> None:
        result = self.host.run("check")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual(OK_LINES, result.stdout.splitlines())
        self.assertEqual("", result.stderr)

    def test_a_finished_job_pod_counts_as_fine(self) -> None:
        self.assertIn("|Succeeded|False|", HEALTHY_PODS)

        self.assertEqual(0, self.host.run("check").returncode)

    def test_json_has_the_shape_meho_doctor_reads(self) -> None:
        result = self.host.run("check", "--json")

        self.assertEqual(0, result.returncode, self.output(result))
        checks = json.loads(result.stdout)["checks"]
        self.assertEqual(CHECK_NAMES, [check["name"] for check in checks])
        for check in checks:
            with self.subTest(check=check["name"]):
                self.assertEqual({"name", "status", "detail", "hint"}, set(check))
                self.assertEqual("ok", check["status"])
                self.assertEqual("", check["hint"])
        self.assertEqual("Ready", checks[0]["detail"])

    def test_a_node_that_is_not_ready_is_red(self) -> None:
        self.host.answer("kube_nodes", "False")

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertEqual(
            "[FAIL] node: not Ready. Fix: see RKE2's log: journalctl -u rke2-server -e",
            result.stdout.splitlines()[0],
        )

    def test_rke2_that_does_not_answer_is_red_for_the_kubernetes_lines(self) -> None:
        self.host.answer("kubectl_rc", "1")

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        lines = result.stdout.splitlines()
        self.assertEqual(9, len(lines), result.stdout)
        self.assertEqual(
            "[FAIL] node: RKE2 does not answer. Fix: check that RKE2 runs: "
            "systemctl status rke2-server; see RKE2's log: journalctl -u rke2-server -e",
            lines[0],
        )
        self.assertEqual(f"[FAIL] pods: RKE2 does not answer. Fix: {SUPPORT_HINT}", lines[1])
        self.assertEqual(OK_LINES[2:6], lines[2:6])
        self.assertEqual(
            "[FAIL] console-certificate: the Secret meho-core-tls with the certificate cannot be "
            f"read. Fix: check the node and pods lines first. Then {SUPPORT_HINT}",
            lines[6],
        )
        # The node line found that RKE2 does not answer, so the line of the
        # Keycloak admin console asks it nothing more.
        self.assertEqual(
            "[WARN] keycloak-console: the Ingress meho of MEHO cannot be read, so meho-host "
            "cannot tell whether the Keycloak admin console is open. Fix: check the node and "
            "pods lines first. Then run the check again.",
            lines[8],
        )
        self.assertNotIn("get ingress", self.host.calls())

    def test_a_pod_that_waits_or_is_not_ready_is_named(self) -> None:
        self.host.answer(
            "kube_pods",
            pod_line("meho", "meho-backplane-7d9f8-x2k4p", "Pending")
            + pod_line("meho", "meho-keycloak-0", "Running", "False")
            + pod_line("kube-system", "rke2-canal-k9x2p", "Running", "True"),
        )

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "[FAIL] pods: meho/meho-backplane-7d9f8-x2k4p is Pending, "
            f"meho/meho-keycloak-0 is not Ready. Fix: {SUPPORT_HINT}",
            result.stdout,
        )

    def test_pods_of_other_namespaces_are_not_checked(self) -> None:
        self.host.answer("kube_pods", HEALTHY_PODS + pod_line("default", "debug-shell", "Pending"))

        result = self.host.run("check")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(OK_LINES[1], result.stdout)

    def test_no_pod_in_meho_means_the_core_is_not_installed(self) -> None:
        self.host.answer(
            "kube_pods", pod_line("kube-system", "rke2-canal-k9x2p", "Running", "True")
        )

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "[FAIL] pods: no pod in namespace meho, so the MEHO core is not installed. "
            f"Fix: {SUPPORT_HINT}",
            result.stdout,
        )

    def test_an_evicted_pod_is_a_warning_with_a_fix(self) -> None:
        evicted = pod_line("meho", "meho-backplane-7d9f8-old", "Failed", "False", "Evicted")
        self.host.answer("kube_pods", HEALTHY_PODS + evicted)

        result = self.host.run("check")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(
            "[WARN] pods: evicted by the kubelet when the disk was full: "
            "meho/meho-backplane-7d9f8-old; the other pods run. Fix: check the disk line. "
            "An evicted entry does no harm, and support removes it.",
            result.stdout,
        )

    def test_a_pod_that_failed_for_another_reason_is_red(self) -> None:
        failed = pod_line("meho", "meho-core-bootstrap-x", "Failed", "False", "DeadlineExceeded")
        self.host.answer("kube_pods", HEALTHY_PODS + failed)

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn("[FAIL] pods: meho/meho-core-bootstrap-x is Failed.", result.stdout)

    def test_a_disk_below_20_percent_free_warns_and_the_exit_code_stays_0(self) -> None:
        self.host.answer("df_meho", df_answer(200, 36))

        result = self.host.run("check")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(
            "[WARN] disk: /var/lib/rancher has 150 GB free (75%); /var/lib/meho has 36 GB free "
            "(18%). Fix: free space on the disk or make it larger, before it falls below 15%.",
            result.stdout,
        )
        checks = json.loads(self.host.run("check", "--json").stdout)["checks"]
        self.assertEqual("warn", checks[2]["status"])
        self.assertTrue(checks[2]["hint"].startswith("free space"), checks[2])

    def test_a_disk_below_15_percent_free_is_red(self) -> None:
        self.host.answer("df_rancher", df_answer(200, 24))

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "[FAIL] disk: /var/lib/rancher has 24 GB free (12%); /var/lib/meho has 150 GB free "
            "(75%). Fix: free space on the disk or make it larger. Below 15% the built-in "
            "Kubernetes stops pods to protect the disk.",
            result.stdout,
        )

    def test_a_disk_that_cannot_be_read_is_red(self) -> None:
        self.host.answer("df_meho", "")

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "[FAIL] disk: /var/lib/meho cannot be read. "
            "Fix: check that the disk is mounted: df -h /var/lib/meho",
            result.stdout,
        )

    def test_a_certificate_with_20_days_left_warns(self) -> None:
        self.host.answer(
            "rke2_cert_table",
            certificate_table(
                ("client-admin.crt", "system:admin", 365, "OK"),
                ("serving-kube-apiserver.crt", "kube-apiserver", 20, "OK"),
            ),
        )

        result = self.host.run("check")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(
            "[WARN] certificates: less than 30 days left: serving-kube-apiserver.crt (20 days). "
            "Fix: restart RKE2, which renews a certificate with less than 120 days left: "
            "systemctl restart rke2-server.",
            result.stdout,
        )

    def test_a_certificate_with_30_days_left_is_fine(self) -> None:
        self.host.answer(
            "rke2_cert_table",
            certificate_table(
                ("client-admin.crt", "system:admin", 30, "OK"),
                ("server-ca.crt", "rke2-server-ca", 3650, "OK"),
            ),
        )

        result = self.host.run("check")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(OK_LINES[3], result.stdout)

    def test_an_expired_certificate_is_red(self) -> None:
        self.host.answer(
            "rke2_cert_table",
            certificate_table(
                ("client-kube-proxy.crt", "system:kube-proxy", -5, "EXPIRED"),
                ("server-ca.crt", "rke2-server-ca", 3650, "OK"),
            ),
        )

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "[FAIL] certificates: expired: client-kube-proxy.crt. Fix: restart RKE2, which "
            "renews them: systemctl restart rke2-server. Then run the check again.",
            result.stdout,
        )

    def test_a_certificate_that_is_not_yet_valid_is_red(self) -> None:
        self.host.answer(
            "rke2_cert_table",
            certificate_table(
                ("client-admin.crt", "system:admin", 365, "NOT YET VALID"),
                ("server-ca.crt", "rke2-server-ca", 3650, "OK"),
            ),
        )

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "[FAIL] certificates: not yet valid: client-admin.crt. Fix: the clock of this machine "
            f"or the certificate is wrong. Check the time: timedatectl. Then {SUPPORT_HINT}",
            result.stdout,
        )

    def test_a_subject_with_spaces_does_not_break_the_table(self) -> None:
        self.host.answer(
            "rke2_cert_table",
            certificate_table(
                ("server-ca.crt", "rke2 server ca", 3650, "OK"),
                ("client-admin.crt", "system:admin", 10, "OK"),
            ),
        )

        result = self.host.run("check")

        self.assertIn("less than 30 days left: client-admin.crt (10 days)", result.stdout)

    def test_a_failed_rke2_command_is_red(self) -> None:
        self.host.answer("rke2_rc", "1")

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "[FAIL] certificates: 'rke2 certificate check' did not run. Fix: check that RKE2 "
            f"is installed: ls -l /usr/local/bin/rke2. Then {SUPPORT_HINT}",
            result.stdout,
        )

    def test_an_empty_table_is_red(self) -> None:
        self.host.answer("rke2_cert_table", certificate_table())

        result = self.host.run("check")

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "[FAIL] certificates: 'rke2 certificate check' listed no certificate.", result.stdout
        )


class FirewallLineTests(CheckTestCase):
    """The firewall line, from firewall_state in lib/firewall.sh."""

    def assert_off(self, reason: str) -> None:
        result = self.host.run("check")
        self.assertEqual(1, result.returncode)
        self.assertIn(f"[FAIL] firewall: off: {reason}. {FIREWALL_FIX}\n", result.stdout)

    def test_on_when_the_table_is_loaded_closed_and_enabled(self) -> None:
        self.assertEqual(OK_LINES[4], self.line("firewall"))
        calls = self.host.calls()
        self.assertIn("nft list table inet meho\n", calls)
        self.assertIn("nft list chain inet meho prerouting\n", calls)
        self.assertIn("systemctl is-enabled --quiet meho-firewall.service\n", calls)

    def test_off_when_nft_is_not_found(self) -> None:
        (self.host.stubs / "nft").unlink()

        self.assert_off("nft not found, so no firewall rule can be read or loaded")

    def test_off_when_the_table_is_not_loaded(self) -> None:
        self.host.answer("nft_table_rc", "1")

        self.assert_off("the table inet meho is not loaded")

    def test_off_when_the_chain_prerouting_does_not_drop(self) -> None:
        missing = "off: the table inet meho has no chain prerouting with policy drop"
        cases = {
            "policy accept": ("0", PREROUTING_CHAIN.replace("policy drop;", "policy accept;")),
            "another hook": ("0", PREROUTING_CHAIN.replace("hook prerouting", "hook input")),
            "no chain": ("1", ""),
        }
        for case, (rc, chain) in cases.items():
            with self.subTest(case=case):
                self.host.answer("nft_chain_rc", rc)
                self.host.answer("nft_chain_out", chain)

                self.assertIn(missing.removeprefix("off: "), self.line("firewall"))

        self.assert_off(missing.removeprefix("off: ") + ", so it lets every packet in")

    def test_off_when_the_unit_is_not_enabled(self) -> None:
        self.host.answer("enabled_units", "")

        self.assert_off(
            "meho-firewall.service is not enabled, so the next start of the machine loads no "
            "firewall"
        )


class CisProfileLineTests(CheckTestCase):
    """The CIS profile line, from cis_state in lib/cis.sh."""

    def test_on_when_the_profile_is_set_up(self) -> None:
        self.assertEqual(OK_LINES[5], self.line("cis-profile"))

    def test_off_names_the_reason(self) -> None:
        cases = {
            "no profile": (
                "/etc/rancher/rke2/config.yaml",
                'write-kubeconfig-mode: "0600"\n',
                "RKE2's settings (/etc/rancher/rke2/config.yaml) do not set profile: cis",
            ),
            "no etcd user": (
                "/etc/passwd",
                "root:x:0:0:root:/root:/bin/bash\n",
                "the etcd user or group is missing in /etc/passwd or /etc/group, so RKE2 "
                "does not start with the profile",
            ),
            "another kernel value": (
                "/proc/sys/vm/overcommit_memory",
                "0\n",
                "the kernel setting vm.overcommit_memory is 0, but RKE2 needs 1, so RKE2 "
                "does not start with the profile",
            ),
        }
        for case, (path, content, reason) in cases.items():
            with self.subTest(case=case):
                before = self.host.host_path(path).read_text()
                self.host.host_file(path, content)

                result = self.host.run("check")

                self.assertEqual(1, result.returncode)
                self.assertIn(f"[FAIL] cis-profile: off: {reason}. {CIS_FIX}\n", result.stdout)
                self.host.host_file(path, before)


class ConnectorPackagesLineTests(CheckTestCase):
    """The connector packages line: from the install record, never red."""

    def test_the_packages_of_the_install_record_are_listed(self) -> None:
        record = self.host.host_path("/etc/meho/install.json")
        record.write_text(
            record.read_text().replace(
                "{\n", '{\n  "connector_packages": "vmware-connectors 0.2.0, nsx 1.0.0",\n', 1
            )
        )

        self.assertEqual(
            "[ok]   connector-packages: vmware-connectors 0.2.0, nsx 1.0.0",
            self.line("connector-packages"),
        )

    def test_without_an_install_record_it_reads_none(self) -> None:
        self.host.host_path("/etc/meho/install.json").unlink()

        self.assertEqual("[ok]   connector-packages: none", self.line("connector-packages"))


class ConsoleCertificateLineTests(CheckTestCase):
    """The console certificate line: the rule of certificate_state."""

    def test_a_valid_certificate_for_the_host_name_is_green(self) -> None:
        self.assertEqual(OK_LINES[6], self.line("console-certificate"))
        calls = self.host.calls()
        self.assertIn("kubectl --kubeconfig", calls)
        self.assertIn("-n meho get secret meho-core-tls -o go-template=", calls)
        self.assertIn(
            "openssl verify -attime 1792756800 -purpose sslserver -partial_chain -no-CApath "
            "-no-CAstore -CAfile ",
            calls,
        )
        self.assertNotIn("tls.key", calls)

    def test_a_chain_with_an_intermediate_ca_is_green(self) -> None:
        # tls.crt is the server certificate and the intermediate; ca.crt is the root.
        self.host.console_certificate(*console_certificate(intermediate_end=3650))

        self.assertEqual(OK_LINES[6], self.line("console-certificate"))

    def test_the_machine_trust_store_does_not_stand_in_for_ca_crt(self) -> None:
        # The machine trusts the CA that signed the certificate, as it trusts
        # a public CA. ca.crt is another CA, so the chain does not end at it.
        chain, issuer = console_certificate()
        self.host.machine_trusts(issuer)
        self.host.console_certificate(chain, console_certificate(ca="Another CA")[1])

        self.assertEqual(
            "[FAIL] console-certificate: its chain to ca.crt is not valid: unable to get "
            "local issuer certificate. " + CERTIFICATE_FIX,
            self.line("console-certificate"),
        )

    def test_30_days_or_less_left_warns_and_more_is_green(self) -> None:
        cases = {
            20: "[WARN] console-certificate: only 20 days left: it expires on 2026-11-12. "
            + CERTIFICATE_FIX,
            30: "[WARN] console-certificate: only 30 days left: it expires on 2026-11-22. "
            + CERTIFICATE_FIX,
            31: "[ok]   console-certificate: valid for meho.example.com until 2026-11-23 "
            "(31 days left)",
        }
        for days, line in cases.items():
            with self.subTest(days=days):
                self.host.console_certificate(*console_certificate(end=days))

                result = self.host.run("check")

                self.assertEqual(0, result.returncode, self.output(result))
                self.assertIn(line + "\n", result.stdout)
        checks = json.loads(self.host.run("check", "--json").stdout)["checks"]
        self.assertEqual("ok", checks[6]["status"])
        self.host.console_certificate(*console_certificate(end=20))
        checks = json.loads(self.host.run("check", "--json").stdout)["checks"]
        self.assertEqual("warn", checks[6]["status"])
        self.assertEqual(CERTIFICATE_FIX.removeprefix("Fix: "), checks[6]["hint"])

    def test_red_lines_name_every_problem(self) -> None:
        cases = {
            "another name": (
                console_certificate("other.example.com"),
                "it does not name meho.example.com, the host name of this install",
            ),
            "expired": (
                console_certificate(start=-400, end=-5),
                "it expired on 2026-10-18",
            ),
            "not yet valid": (
                console_certificate(start=3, end=400),
                "it is valid only from 2026-10-26, so the clock of this machine or the "
                "certificate is wrong",
            ),
            "expired and another name": (
                console_certificate("other.example.com", start=-400, end=-5),
                "it expired on 2026-10-18; it does not name meho.example.com, the host name of "
                "this install",
            ),
            "only for client logins": (
                console_certificate(usage="clientAuth"),
                "it is not made for a TLS server: its key usage does not allow it",
            ),
            "only for client logins, and expired": (
                console_certificate(start=-400, end=-5, usage="clientAuth"),
                "it expired on 2026-10-18; it is not made for a TLS server: its key usage does not "
                "allow it",
            ),
            "signed by another CA": (
                (console_certificate()[0], console_certificate(ca="Another CA")[1]),
                "its chain to ca.crt is not valid: unable to get local issuer certificate",
            ),
            "an expired intermediate CA": (
                console_certificate(intermediate_end=-5),
                "its chain to ca.crt is not valid: certificate has expired",
            ),
            "no ca.crt": (
                (console_certificate()[0], ""),
                "its chain to ca.crt is not valid: unable to get local issuer certificate",
            ),
            "not a certificate": (
                ("not a certificate\n", console_certificate()[1]),
                "tls.crt holds no certificate that openssl can read",
            ),
        }
        for case, ((chain, ca), problems) in cases.items():
            with self.subTest(case=case):
                self.host.console_certificate(chain, ca)

                result = self.host.run("check")

                self.assertEqual(1, result.returncode)
                self.assertIn(
                    f"[FAIL] console-certificate: {problems}. {CERTIFICATE_FIX}\n", result.stdout
                )

    def test_one_kubectl_call_reads_both_certificates(self) -> None:
        self.host.run("check")

        calls = [line for line in self.host.calls().splitlines() if "meho-core-tls" in line]
        self.assertEqual(1, len(calls), calls)
        self.assertIn('{{"\\n#ca.crt\\n"}}{{with index .data "ca.crt"}}', calls[0])

    def test_a_secret_without_tls_crt_is_red(self) -> None:
        self.host.console_certificate("", console_certificate()[1])

        self.assertEqual(
            "[FAIL] console-certificate: the Secret meho-core-tls has no tls.crt. "
            + CERTIFICATE_FIX,
            self.line("console-certificate"),
        )

    def test_a_secret_that_cannot_be_read_is_red(self) -> None:
        self.host.answer("console_tls_rc", "1")

        self.assertEqual(
            "[FAIL] console-certificate: the Secret meho-core-tls with the certificate cannot be "
            f"read. Fix: check the node and pods lines first. Then {SUPPORT_HINT}",
            self.line("console-certificate"),
        )

    def test_without_the_host_name_of_the_install_it_is_red(self) -> None:
        self.host.host_path("/etc/meho/install.json").unlink()

        self.assertEqual(
            "[FAIL] console-certificate: the host name is not in /etc/meho/install.json, so the "
            f"certificate cannot be checked. Fix: {SUPPORT_HINT}",
            self.line("console-certificate"),
        )

    def test_without_openssl_it_is_red(self) -> None:
        (self.host.tools / "openssl").unlink()

        self.assertEqual(
            "[FAIL] console-certificate: openssl not found, so the certificate cannot be "
            "checked. Fix: install the package openssl from your distribution's mirror, then run "
            "the check again.",
            self.line("console-certificate"),
        )


def pem_begin(kind: str = "", block: str = "") -> str:
    """The BEGIN line of a private key in PEM form, built from parts, so the
    secret scan of the repo does not read the made-up keys as real ones."""
    return f"-----BEGIN {kind}PRIVATE" + f" KEY{block}-----"


def pem_end(kind: str = "", block: str = "") -> str:
    """The END line of a private key in PEM form."""
    return f"-----END {kind}PRIVATE" + f" KEY{block}-----"


class SupportBundleTests(HostTestCase):
    def setUp(self) -> None:
        super().setUp()
        record = INSTALL_RECORD.replace("{\n", '{\n  "meho_version": "0.36.0",\n', 1)
        self.host.host_file("/etc/meho/install.json", record)

    def bundle(self) -> dict[str, str]:
        """Run support-bundle, check the printed path, and return the archive's files."""
        result = self.host.run("support-bundle")
        self.assertEqual(0, result.returncode, self.output(result))
        lines = result.stdout.splitlines()
        self.assertEqual(BUNDLE_PATH, lines[0])
        self.assertIn("then delete it", lines[1])
        self.assertEqual(2, len(lines))
        files = {}
        with tarfile.open(self.host.host_path(BUNDLE_PATH)) as archive:
            for member in archive.getmembers():
                if member.isfile():
                    content = archive.extractfile(member)
                    assert content is not None
                    files[member.name.removeprefix("./")] = content.read().decode()
        return files

    def test_the_file_is_for_root_only_and_the_work_folder_is_gone(self) -> None:
        self.bundle()

        folder = self.host.host_path("/var/lib/meho/support")
        self.assertEqual(0o700, stat.S_IMODE(folder.stat().st_mode))
        archive = self.host.host_path(BUNDLE_PATH)
        self.assertEqual(0o600, stat.S_IMODE(archive.stat().st_mode))
        self.assertEqual([archive.name], [path.name for path in folder.iterdir()])

    def test_the_bundle_holds_every_part(self) -> None:
        files = self.bundle()

        self.assertEqual(BUNDLE_FILES, set(files))
        checks = json.loads(files["check.json"])["checks"]
        self.assertEqual(CHECK_NAMES, [check["name"] for check in checks])
        self.assertEqual({"ok"}, {check["status"] for check in checks})
        self.assertTrue(files["os/os-release.txt"].startswith('PRETTY_NAME="Ubuntu 24.04'))
        self.assertIn("fake journal line", files["rke2-server.journal.txt"])
        self.assertIn("fake log line", files[f"pods/kube-system.{TRAEFIK_POD}.log"])
        self.assertIn('"meho_version": "0.36.0"', files["install.json"])
        self.assertIn(
            "journalctl -u rke2-server --since -24h --no-pager -o short-iso", self.host.calls()
        )

    def test_the_logs_of_the_previous_run_are_kept_only_when_there_was_one(self) -> None:
        self.assertNotIn("pods/meho.meho-keycloak-0.previous.log", self.bundle())

        self.host.answer("kube_logs_previous_rc", "0")
        self.host.answer("kube_logs_previous", "crashed earlier\n")

        files = self.bundle()

        self.assertEqual("crashed earlier\n", files["pods/meho.meho-keycloak-0.previous.log"])

    def test_no_secret_is_in_the_bundle_or_on_a_command_line(self) -> None:
        admin_pass = "Fake-Admin-Password-7f3a"
        approver_pass = "Fake-Approver-Password-9c1d"
        db_pass = "Fake-Database-Password-3e5f"
        token = "fake-token-9c1d2e"
        unseal_key = "fake-unseal-key-5e2b8a4c"
        secrets = (admin_pass, approver_pass, db_pass, token, unseal_key)
        # The customer deletes the two one-time files after the first login,
        # so the database password is only in the core's Secrets.
        self.host.host_file(
            "/var/lib/meho/first-login-passwords",
            f"admin_password={admin_pass}\nadmin_username=admin\n"
            f"approver_password={approver_pass}\napprover_username=approver\n",
        )
        self.host.host_file("/var/lib/meho/unseal-key", f"{unseal_key}\n")
        self.host.answer(
            "kube_secret_values",
            f"admin_password={admin_pass}\nadmin_username=admin\n"
            f"approver_username=approver\ndb_password={db_pass}\nshort=abc\n",
        )
        self.host.answer(
            "kube_logs",
            f"2026-10-23T11:00:00Z KEYCLOAK_ADMIN_TOKEN={token}\n"
            f"2026-10-23T11:00:01Z the admin logs in with {admin_pass}\n"
            f"2026-10-23T11:00:02Z unseal key {unseal_key} loaded\n"
            f"2026-10-23T11:00:03Z the db password is {db_pass}\n"
            f"2026-10-23T11:00:04Z api_key={token} KEYCLOAK_ADMIN_URL: http://meho-keycloak:8080/auth\n"
            "2026-10-23T11:00:05Z short values such as abc stay\n"
            f'{{"event": "login", "user": "approver", "password": "{approver_pass}"}}\n'
            f'{{"token":"{token}"}}\n'
            f'{{"apiKey": "{token}", "keycloak_url": "http://meho-keycloak:8080"}}\n'
            f"token:{token}\n",
        )
        self.host.answer(
            "journal_out", f"2026-10-23T11:00:00+0000 meho rke2[1234]: Db-Password: {admin_pass}\n"
        )
        self.host.answer(
            "kube_node_describe", f"Name: meho.example.com\nAnnotations: api_secret_key={token}\n"
        )
        self.host.answer(
            "kube_events",
            "LAST SEEN   TYPE     REASON   OBJECT                MESSAGE\n"
            "3h          Normal   Pulled   pod/meho-keycloak-0   "
            "image quay.io/keycloak/keycloak:26.8.1\n",
        )

        files = self.bundle()

        for name, text in files.items():
            for value in secrets:
                with self.subTest(file=name, value=value):
                    self.assertNotIn(value, text)
        log = files["pods/meho.meho-keycloak-0.log"]
        self.assertIn("KEYCLOAK_ADMIN_TOKEN=[removed]", log)
        self.assertIn("the admin logs in with [removed]", log)
        self.assertIn("unseal key [removed] loaded", log)
        self.assertIn("the db password is [removed]", log)
        self.assertIn("api_key=[removed] KEYCLOAK_ADMIN_URL: http://meho-keycloak:8080/auth", log)
        self.assertIn("short values such as abc stay", log)
        self.assertIn('{"event": "login", "user": "approver", "password": "[removed]"}', log)
        self.assertIn('{"token":"[removed]"}', log)
        self.assertIn('{"apiKey": "[removed]", "keycloak_url": "http://meho-keycloak:8080"}', log)
        self.assertIn("token:[removed]", log)
        self.assertIn("Db-Password: [removed]", files["rke2-server.journal.txt"])
        self.assertIn("api_secret_key=[removed]", files["node.txt"])
        self.assertIn("quay.io/keycloak/keycloak:26.8.1", files["events.txt"])
        self.assertIn("meho-core-first-login", files["objects/meho.secrets.txt"])
        # No value was on the command line of any command the script ran,
        # and the files with the values and the sed rules are gone.
        calls = self.host.calls()
        self.assertIn("sed -E -i -f ", calls)
        # The fake kubectl does not run the template, so the test checks
        # that it leaves Helm's release records out.
        self.assertIn(
            'get secrets -o go-template={{range .items}}{{if ne .type "helm.sh/release.v1"}}',
            calls,
        )
        for value in secrets:
            with self.subTest(value=value):
                self.assertNotIn(value, calls)
        # The check reads the console certificate, never its private key.
        self.assertIn('meho-core-tls -o go-template={{with index .data "tls.crt"}}', calls)
        self.assertNotIn("tls.key", calls)
        folder = self.host.host_path("/var/lib/meho/support")
        self.assertEqual(
            [self.host.host_path(BUNDLE_PATH).name], [path.name for path in folder.iterdir()]
        )

    def test_a_header_token_an_address_password_and_an_sql_password_are_removed(self) -> None:
        # None of these values is in a Secret, so only the rules for
        # these forms can remove them.
        bearer = "eyJhbGciOiJSUzI1NiJ9.fake-bearer-4b7c"
        basic = "ZmFrZTpiYXNpYy04ZDJl"
        json_bearer = "fake-json-bearer-6a1f"
        escaped_bearer = "fake-escaped-bearer-0c5d"
        db_pass = "Fake-Db-Pass-2c9e"
        at_pass = "fake-p@ss-7d3b"
        redis_pass = "fake-redis-pass-1e8a"
        sql_pass = "Fake-Sql-Pass-5f0d"
        quoted_pass = "it''s-fake-8b4c"
        lower_pass = "fake-lower-pass-3a6e"
        json_sql_pass = "fake-json-sql-pass-9d2f"
        json_quoted_pass = "fake-json-quoted-4e7a"
        query_pass = "fake-query-pass-6b1c"
        escaped_pass = "fake-escaped-pass-2d8e"
        # The address is built from parts, so the secret scan of the repo
        # does not read the made-up addresses below as real ones.
        db_user = "postgresql://" + "meho"
        secrets = (
            bearer,
            basic,
            json_bearer,
            escaped_bearer,
            db_pass,
            at_pass,
            redis_pass,
            sql_pass,
            quoted_pass,
            lower_pass,
            json_sql_pass,
            json_quoted_pass,
            query_pass,
            escaped_pass,
        )
        self.host.answer(
            "kube_logs",
            f"2026-10-23T11:00:00Z GET /api/v1/status Authorization: Bearer {bearer} 200\n"
            f"2026-10-23T11:00:01Z authorization: basic {basic}\n"
            f'{{"headers": {{"Authorization": "Bearer {json_bearer}"}}, "status": 401}}\n'
            f'{{"body": "{{\\"Authorization\\": \\"Bearer {escaped_bearer}\\"}}"}}\n'
            f"connect {db_user}:{db_pass}@meho-postgres:5432/meho\n"
            f"connect {db_user}:{at_pass}@meho-postgres/meho\n"
            f'{{"url": "redis://:{redis_pass}@meho-redis:6379", "ok": true}}\n'  # trufflehog:ignore
            f"2026-10-23T11:00:04Z ALTER ROLE meho WITH PASSWORD '{sql_pass}' VALID UNTIL x\n"
            f"2026-10-23T11:00:05Z alter role meho password '{quoted_pass}';\n"
            f'2026-10-23T11:00:06Z CREATE ROLE app Password "{lower_pass}" LOGIN\n'
            f'{{"event": "ALTER ROLE app PASSWORD \\"{json_sql_pass}\\";"}}\n'
            f'{{"event": "CREATE ROLE b PASSWORD \\"x\\"\\"{json_quoted_pass}\\" LOGIN"}}\n'
            f"connect {db_user}:{query_pass}@meho-postgres?application_name=worker@service#a@b\n"
            "connect https://meho-postgres?application_name=worker@service\n"
            f'{{"body": "{{\\"password\\": \\"{escaped_pass}\\", \\"user\\": \\"app\\"}}"}}\n'
            "2026-10-23T11:00:07Z open http://meho-keycloak:8080/auth as admin\n",
        )

        log = self.bundle()["pods/meho.meho-keycloak-0.log"]

        for value in secrets:
            with self.subTest(value=value):
                self.assertNotIn(value, log)
        self.assertIn("GET /api/v1/status Authorization: Bearer [removed] 200", log)
        self.assertIn("authorization: basic [removed]", log)
        self.assertIn('{"headers": {"Authorization": "Bearer [removed]"}, "status": 401}', log)
        self.assertIn('{"body": "{\\"Authorization\\": \\"Bearer [removed]\\"}"}', log)
        self.assertIn(f"connect {db_user}:[removed]@meho-postgres:5432/meho", log)
        self.assertIn(f"connect {db_user}:[removed]@meho-postgres/meho", log)
        self.assertIn('{"url": "redis://:[removed]@meho-redis:6379", "ok": true}', log)
        self.assertIn("ALTER ROLE meho WITH PASSWORD '[removed]' VALID UNTIL x", log)
        self.assertIn("alter role meho password '[removed]';", log)
        self.assertIn('CREATE ROLE app Password "[removed]" LOGIN', log)
        self.assertIn('{"event": "ALTER ROLE app PASSWORD \\"[removed]\\";"}', log)
        self.assertIn('{"event": "CREATE ROLE b PASSWORD \\"[removed]\\" LOGIN"}', log)
        self.assertIn(
            f"connect {db_user}:[removed]@meho-postgres?application_name=worker@service#a@b", log
        )
        self.assertIn("connect https://meho-postgres?application_name=worker@service", log)
        self.assertIn('{"body": "{\\"password\\": \\"[removed]\\", \\"user\\": \\"app\\"}"}', log)
        self.assertIn("open http://meho-keycloak:8080/auth as admin", log)

    def test_a_password_with_an_escaped_quote_mark_is_removed_as_a_whole(self) -> None:
        # None of these values is in a Secret. Each holds a quote mark, which
        # JSON writes as \" (and as \\\" in JSON inside a JSON string).
        plain = 'fake"plain-quote-1a2b'
        nested = 'fake"suffix-8765'
        tail = "fake-tail-3c9d\\"
        env = 'fake\\"env-quote-5e6f'
        lines = (
            json.dumps({"password": plain, "user": "app"}),
            json.dumps({"body": json.dumps({"password": nested, "user": "app"})}),
            json.dumps({"body": json.dumps({"password": tail, "user": "app"})}),
            f'DB_PASSWORD="{env}" next=stays',
        )
        self.host.answer("kube_logs", "\n".join(lines) + "\n")

        log = self.bundle()["pods/meho.meho-keycloak-0.log"]

        for value in ("plain-quote-1a2b", "suffix-8765", "fake-tail-3c9d", "env-quote-5e6f"):
            with self.subTest(value=value):
                self.assertNotIn(value, log)
        self.assertIn('{"password": "[removed]", "user": "app"}', log)
        self.assertIn('{"body": "{\\"password\\": \\"[removed]\\", \\"user\\": \\"app\\"}"}', log)
        self.assertEqual(2, log.count('\\"user\\": \\"app\\"'))
        self.assertIn("DB_PASSWORD=[removed] next=stays", log)

    def test_a_private_key_over_many_lines_is_removed_as_a_whole(self) -> None:
        # No body line of these made-up keys holds a key name or a Secret
        # value, so only the PEM rules can remove them.
        lines = [
            "2026-10-23T11:00:00Z before the keys",
            f"2026-10-23T11:00:01Z {pem_begin('RSA ')}",
            "2026-10-23T11:00:01Z fakeRsaBody0001",
            "2026-10-23T11:00:01Z fakeRsaBody0002==",
            f"2026-10-23T11:00:01Z {pem_end('RSA ')}",
            "2026-10-23T11:00:02Z between the keys",
            pem_begin("ENCRYPTED "),
            "Proc-Type: 4,ENCRYPTED",
            "fakeEncryptedBody0003",
            pem_end("ENCRYPTED "),
            pem_begin("OPENSSH "),
            "fakeOpensshBody0004",
            pem_end("OPENSSH "),
            pem_begin("PGP ", " BLOCK"),
            "fakePgpBody0005",
            pem_end("PGP ", " BLOCK"),
            # A key on one line, as JSON writes it.
            json.dumps({"body": f"{pem_begin('EC ')}\nfakeEcBody0006\n{pem_end('EC ')}\n", "ok": True}),
            # A certificate is no secret: support needs it.
            "-----BEGIN CERTIFICATE-----",
            "fakeCertificateBody",
            "-----END CERTIFICATE-----",
            "2026-10-23T11:00:03Z after the keys",
        ]
        self.host.answer("kube_logs", "\n".join(lines) + "\n")

        log = self.bundle()["pods/meho.meho-keycloak-0.log"]

        for value in ("Body0001", "Body0002", "Body0003", "Body0004", "Body0005", "Body0006"):
            with self.subTest(value=value):
                self.assertNotIn(value, log)
        self.assertNotIn("PRIVATE KEY", log)
        self.assertNotIn("Proc-Type", log)
        self.assertEqual(
            "2026-10-23T11:00:00Z before the keys\n"
            "2026-10-23T11:00:01Z [removed private key]\n"
            "2026-10-23T11:00:02Z between the keys\n"
            "[removed private key]\n"
            "[removed private key]\n"
            "[removed private key]\n"
            '{"body": "[removed private key]\\n", "ok": true}\n'
            "-----BEGIN CERTIFICATE-----\n"
            "fakeCertificateBody\n"
            "-----END CERTIFICATE-----\n"
            "2026-10-23T11:00:03Z after the keys\n",
            log,
        )

    def test_a_key_that_starts_on_the_end_line_of_another_key_is_removed(self) -> None:
        # Two key files joined with cat, the first without a last line
        # break: the second key starts on the END line of the first.
        lines = [
            "before",
            pem_begin("RSA "),
            "fakeFirstBody0012",
            f"{pem_end('RSA ')}{pem_begin('EC ')}",
            "fakeSecondBody0013",
            f"{pem_end('EC ')} tail {pem_begin()}",
            "fakeThirdBody0014",
            pem_end(),
            "after",
        ]
        self.host.answer("kube_logs", "\n".join(lines) + "\n")

        log = self.bundle()["pods/meho.meho-keycloak-0.log"]

        self.assertEqual(
            "before\n"
            "[removed private key]\n"
            "[removed private key]\n"
            " tail [removed private key]\n"
            "after\n",
            log,
        )

    def test_a_private_key_in_a_secret_is_removed_from_a_log_as_a_whole(self) -> None:
        # The rule of the Secret's value holds only the first line of the
        # key, the BEGIN line. The PEM rules come first, so they still find
        # the key's start.
        key = f"{pem_begin()}\nfakeSecretKeyBody0008\nfakeSecretKeyBody0009\n{pem_end()}"
        self.host.answer("kube_secret_values", f"tls.key={key}\ntls.crt=fake-certificate-text\n")
        self.host.answer("kube_logs", f"loaded key\n{key}\nready\n")

        log = self.bundle()["pods/meho.meho-keycloak-0.log"]

        self.assertEqual("loaded key\n[removed private key]\nready\n", log)

    def test_a_private_key_without_an_end_line_takes_the_rest_of_the_file(self) -> None:
        # A log cut off in the middle of a key: the rest of the file could
        # be the key, so it goes. The other files stay whole.
        self.host.answer(
            "kube_logs", f"first line\n{pem_begin()}\nfakeCutBody0010\nfakeCutBody0011\n"
        )

        files = self.bundle()

        self.assertEqual(
            "first line\n[removed private key]\n", files["pods/meho.meho-keycloak-0.log"]
        )
        self.assertIn("fake journal line", files["rke2-server.journal.txt"])

    def test_the_bundle_is_written_when_rke2_is_down(self) -> None:
        self.host.answer("kubectl_rc", "1")

        files = self.bundle()

        checks = json.loads(files["check.json"])["checks"]
        self.assertEqual(["fail", "fail"], [check["status"] for check in checks[:2]])
        self.assertIn("(this command failed with exit code 1)", files["node.txt"])
        self.assertEqual([], [name for name in files if name.startswith("pods/")])


class AdminNetworkTests(HostTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.host_file(RULES, RULES_FIXTURE.read_text())

    def rules(self) -> str:
        return self.host.host_path(RULES).read_text()

    def admin_set(self) -> str:
        rules = self.rules()
        start = rules.index("    set admin_network {")
        return rules[start : rules.index("    }\n", start) + 6]

    def test_a_range_changes_only_the_ssh_rule(self) -> None:
        before = self.rules().splitlines()

        result = self.host.run("admin-network", "10.0.60.0/24")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual("[ok]   SSH is allowed from 10.0.60.0/24\n", result.stdout)
        after = self.rules().splitlines()
        self.assertEqual(len(before), len(after))
        changed = [(old, new) for old, new in zip(before, after, strict=True) if old != new]
        self.assertEqual(
            [
                (
                    "    # Given with --admin-network at the install.",
                    "    # Set with meho-host admin-network.",
                ),
                ("        elements = { 10.0.50.0/24 }", "        elements = { 10.0.60.0/24 }"),
            ],
            changed,
        )
        # The new file is checked before it takes the old one's place, then
        # loaded from its place.
        calls = self.host.calls()
        self.assertRegex(calls, r"nft -c -f \S*/etc/meho/firewall\.nft\.\S+\n")
        self.assertIn(f"nft -f {self.host.host_path(RULES)}\n", calls)
        self.assertLess(calls.index("nft -c -f"), calls.index("nft -f "))
        self.assertEqual(["firewall.nft"], os.listdir(self.host.host_path("/etc/meho")))

    def test_one_address_is_a_range_too(self) -> None:
        result = self.host.run("admin-network", "10.0.50.9")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn("        elements = { 10.0.50.9 }\n", self.admin_set())

    def test_none_closes_ssh_from_every_address(self) -> None:
        result = self.host.run("admin-network", "none")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn("SSH is closed for every address; only the console works", result.stdout)
        self.assertNotIn("elements", self.admin_set())
        self.assertIn("ip saddr @admin_network tcp dport 22 accept", self.rules())
        self.assertNotIn("Type yes", self.output(result))

    def test_over_ssh_from_outside_the_range_it_asks_and_stops_without_yes(self) -> None:
        before = self.rules()

        result = self.host.run("admin-network", "192.168.1.0/24", ssh_client="10.0.0.5 51234 22")

        self.assertEqual(1, result.returncode, self.output(result))
        self.assertIn(
            "[WARN] This SSH session comes from 10.0.0.5, which is outside 192.168.1.0/24.",
            result.stderr,
        )
        self.assertIn("Change the SSH rule anyway? Type yes to go on: ", result.stdout)
        self.assertIn("Stopped. Nothing was changed.", result.stdout)
        self.assertEqual(before, self.rules())
        self.assertNotIn("\nnft ", self.host.calls())

    def test_over_ssh_a_yes_changes_the_rule(self) -> None:
        result = self.host.run(
            "admin-network", "192.168.1.0/24", stdin="yes\n", ssh_client="10.0.0.5 51234 22"
        )

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn("        elements = { 192.168.1.0/24 }\n", self.admin_set())

    def test_over_ssh_inside_the_range_it_does_not_ask(self) -> None:
        result = self.host.run("admin-network", "10.0.0.0/16", ssh_client="10.0.0.5 51234 22")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertNotIn("Type yes", self.output(result))
        self.assertEqual("", result.stderr)

    def test_none_over_ssh_asks_too(self) -> None:
        result = self.host.run("admin-network", "none", ssh_client="10.0.0.5 51234 22")

        self.assertEqual(1, result.returncode, self.output(result))
        self.assertIn("closes SSH for every address", result.stderr)
        self.assertIn("        elements = { 10.0.50.0/24 }\n", self.admin_set())

    def test_under_sudo_the_session_is_found_in_a_parent_process(self) -> None:
        # sudo resets the environment, so meho-host itself has no SSH_CLIENT.
        # The processes above it are read from /proc, which the fake root holds.
        parent = os.getpid()
        self.host.host_file(f"/proc/{parent}/environ", "HOME=/root\0TERM=xterm\0")
        self.host.host_file(f"/proc/{parent}/status", "Name:\tsudo\nPPid:\t4242\n")
        self.host.host_file(
            "/proc/4242/environ", "USER=admin\0SSH_CONNECTION=10.0.50.7 40000 10.0.0.5 22\0"
        )

        result = self.host.run("admin-network", "192.168.1.0/24")

        self.assertEqual(1, result.returncode, self.output(result))
        self.assertIn("This SSH session comes from 10.0.50.7", result.stderr)

    def test_a_file_nft_refuses_keeps_the_old_file(self) -> None:
        self.host.answer("nft_check_rc", "1")
        self.host.answer("nft_check_out", "Error: syntax error, unexpected end of file\n")
        before = self.rules()

        result = self.host.run("admin-network", "10.0.60.0/24")

        self.assertEqual(1, result.returncode)
        self.assertIn("Error: syntax error, unexpected end of file", result.stderr)
        self.assertIn(
            "[FAIL] nft does not accept the new firewall file, so /etc/meho/firewall.nft was "
            "not changed.",
            result.stderr,
        )
        self.assertEqual(before, self.rules())
        self.assertNotIn("nft -f ", self.host.calls())
        self.assertEqual(["firewall.nft"], os.listdir(self.host.host_path("/etc/meho")))

    def test_a_set_not_in_the_form_of_install_sh_is_red_and_nothing_changes(self) -> None:
        fixture = RULES_FIXTURE.read_text()
        edits = {
            "a tab before flags interval": (
                "10.0.60.0/24",
                fixture.replace("        flags interval\n", "\tflags interval\n"),
            ),
            "the note line above the set removed": (
                "none",
                fixture.replace("    # Given with --admin-network at the install.\n", ""),
            ),
        }
        for name, (value, rules) in edits.items():
            with self.subTest(edit=name):
                self.host.host_file(RULES, rules)

                result = self.host.run("admin-network", value)

                self.assertEqual(1, result.returncode)
                self.assertIn(
                    "[FAIL] the set admin_network in /etc/meho/firewall.nft is not in the form "
                    "install.sh writes, so meho-host cannot change it. Nothing was changed.",
                    result.stderr,
                )
                self.assertEqual(rules, self.rules())
                self.assertNotIn("\nnft ", "\n" + self.host.calls())
                self.assertEqual(["firewall.nft"], os.listdir(self.host.host_path("/etc/meho")))

    def test_a_file_without_the_set_is_red(self) -> None:
        self.host.host_file(RULES, "table inet meho {\n}\n")

        result = self.host.run("admin-network", "10.0.60.0/24")

        self.assertEqual(1, result.returncode)
        self.assertIn("has no set admin_network", result.stderr)

    def test_a_bad_value_is_a_usage_error(self) -> None:
        for value in ("10.0.0", "10.0.50.0/33", "fe80::1", "all"):
            with self.subTest(value=value):
                self.assert_usage_error(
                    self.host.run("admin-network", value), f"'{value}' is not an IPv4 range"
                )
        self.assert_usage_error(self.host.run("admin-network"), "takes one value")
        # The same rule as install.sh --admin-network.
        self.assert_usage_error(
            self.host.run("admin-network", "10.0.50.7/24"),
            "10.0.50.7/24 does not start at the first address of its range.",
        )

    def test_every_address_gets_a_warning(self) -> None:
        result = self.host.run("admin-network", "0.0.0.0/0", ssh_client="10.0.0.5 51234 22")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(
            "[WARN] admin-network 0.0.0.0/0 allows SSH from every address.", result.stderr
        )
        self.assertIn("        elements = { 0.0.0.0/0 }\n", self.admin_set())


def with_log_server(rules: str, name: str, rule: str) -> str:
    """The firewall file with the two lines of log-server and an empty line
    in front of the counter of the chain output."""
    at = rules.index(COUNTER_NOTE, rules.index("    chain output {"))
    return rules[:at] + f"{LOG_NOTE}{name}\n        {rule}\n\n" + rules[at:]


def private_key() -> str:
    """A new private key in PEM form, made by openssl for the test."""
    return subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout


class LogServerTests(HostTestCase):
    """log-server on the appliance, which starts from the firewall file of
    install.sh and has no log server."""

    def setUp(self) -> None:
        super().setUp()
        self.host.host_file(RULES, RULES_FIXTURE.read_text())
        self.host.make_appliance()

    def rules(self) -> str:
        return self.host.host_path(RULES).read_text()

    def conf(self) -> str:
        return self.host.host_path(LOG_CONF).read_text()

    def listing(self, folder: str) -> list[str]:
        return sorted(os.listdir(self.host.host_path(folder)))

    def ca_file(self, content: str) -> str:
        """The customer's CA file, outside the fake root, as given to --tls."""
        path = self.host.fake / "customer-ca.pem"
        path.write_text(content)
        return str(path)

    def assert_fails_unchanged(
        self, args: tuple[str, ...], fail_line: str, rules: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        result = self.host.run("log-server", *args)

        self.assertEqual(1, result.returncode, self.output(result))
        self.assertIn(fail_line, result.stderr)
        self.assertEqual(RULES_FIXTURE.read_text() if rules is None else rules, self.rules())
        self.assertEqual([], self.listing("/etc/rsyslog.d"))
        self.assertEqual(["firewall.nft"], self.listing("/etc/meho"))
        self.assertNotIn("nft -f ", self.host.calls())
        self.assertNotIn("systemctl restart", self.host.calls())
        return result

    def test_a_host_name_gets_the_rsyslog_line_and_one_way_out(self) -> None:
        result = self.host.run("log-server", "logs.example.com")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual(
            "[ok]   the logs of this machine go to logs.example.com:514 over TCP. The MEHO "
            "firewall lets this machine reach 192.0.2.10 on TCP port 514\n",
            result.stdout,
        )
        self.assertEqual(
            with_log_server(
                RULES_FIXTURE.read_text(),
                "logs.example.com",
                "ip daddr { 192.0.2.10 } tcp dport 514 accept",
            ),
            self.rules(),
        )
        self.assertEqual(
            CONF_HEAD
            + 'action(type="omfwd" target="logs.example.com" port="514" protocol="tcp"\n'
            + CONF_QUEUE,
            self.conf(),
        )
        self.assertEqual(0o644, stat.S_IMODE(self.host.host_path(LOG_CONF).stat().st_mode))
        self.assertEqual(["10-meho-log-server.conf"], self.listing("/etc/rsyslog.d"))
        self.assertEqual(["firewall.nft"], self.listing("/etc/meho"))
        # Both new files are checked before they take their place, and the
        # way out opens before rsyslog starts again.
        calls = self.host.calls()
        self.assertIn("getent ahostsv4 logs.example.com\n", calls)
        self.assertRegex(calls, r"rsyslogd -N1 -f \S*/etc/rsyslog\.d/\.meho-log-server\.\S+\n")
        order = [
            calls.index(call)
            for call in (
                "nft -c -f",
                "rsyslogd -N1",
                "nft -f ",
                "systemctl restart rsyslog.service",
            )
        ]
        self.assertEqual(sorted(order), order)

    def test_an_address_needs_no_lookup_and_takes_a_port(self) -> None:
        result = self.host.run("log-server", "192.0.2.20:10514")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn("        ip daddr { 192.0.2.20 } tcp dport 10514 accept\n", self.rules())
        self.assertIn('target="192.0.2.20" port="10514" protocol="tcp"', self.conf())
        self.assertNotIn("getent", self.host.calls())

    def test_a_name_with_several_addresses_opens_the_way_to_each(self) -> None:
        self.host.answer(
            "getent_ahostsv4",
            "192.0.2.11      STREAM logs.example.com\n192.0.2.11      DGRAM  \n"
            "192.0.2.10      STREAM \n192.0.2.10      DGRAM  \n",
        )

        result = self.host.run("log-server", "logs.example.com")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(
            "        ip daddr { 192.0.2.10, 192.0.2.11 } tcp dport 514 accept\n", self.rules()
        )

    def test_tls_sends_only_to_a_server_that_the_ca_signed(self) -> None:
        _, ca = console_certificate()
        # A private key in the same file must not reach the CA file, which
        # every user may read.
        path = self.ca_file(ca + private_key())

        result = self.host.run("log-server", "--tls", path, "logs.example.com")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(
            "go to logs.example.com:6514 over TLS, only to a server that names logs.example.com "
            f"and whose certificate the CA of {path} signed.",
            result.stdout,
        )
        self.assertIn("        ip daddr { 192.0.2.10 } tcp dport 6514 accept\n", self.rules())
        self.assertEqual(
            CONF_HEAD + 'action(type="omfwd" target="logs.example.com" port="6514" protocol="tcp"\n'
            '    StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"\n'
            '    StreamDriverPermittedPeers="logs.example.com" '
            'StreamDriver.CAFile="/etc/rsyslog.d/meho-log-server-ca.pem"\n' + CONF_QUEUE,
            self.conf(),
        )
        copied = self.host.host_path(LOG_CA)
        self.assertEqual(ca, copied.read_text())
        self.assertEqual(0o644, stat.S_IMODE(copied.stat().st_mode))

    def test_a_second_run_replaces_the_first_server(self) -> None:
        _, ca = console_certificate()
        first = self.host.run("log-server", "logs.example.com", "--tls", self.ca_file(ca))
        self.assertEqual(0, first.returncode, self.output(first))

        result = self.host.run("log-server", "192.0.2.30")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual(
            with_log_server(
                RULES_FIXTURE.read_text(),
                "192.0.2.30",
                "ip daddr { 192.0.2.30 } tcp dport 514 accept",
            ),
            self.rules(),
        )
        self.assertEqual(["10-meho-log-server.conf"], self.listing("/etc/rsyslog.d"))
        self.assertNotIn("StreamDriver", self.conf())

    def test_none_removes_the_line_the_rule_and_the_waiting_lines(self) -> None:
        _, ca = console_certificate()
        first = self.host.run("log-server", "logs.example.com", "--tls", self.ca_file(ca))
        self.assertEqual(0, first.returncode, self.output(first))
        for name in ("meho-log-server.00000001", "meho-log-server.qi", "other.qi"):
            self.host.host_file(f"/var/spool/rsyslog/{name}", "queued lines\n")

        result = self.host.run("log-server", "none")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual(
            "[ok]   the logs stay on this machine: rsyslog sends them to no log server, and the "
            "MEHO firewall has no way out to one\n",
            result.stdout,
        )
        self.assertEqual(RULES_FIXTURE.read_text(), self.rules())
        self.assertEqual([], self.listing("/etc/rsyslog.d"))
        self.assertEqual(["other.qi"], self.listing("/var/spool/rsyslog"))
        self.assertEqual(2, self.host.calls().count("systemctl restart rsyslog.service"))

    def test_none_without_a_log_server_succeeds_and_changes_nothing(self) -> None:
        result = self.host.run("log-server", "none")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual(RULES_FIXTURE.read_text(), self.rules())
        self.assertEqual([], self.listing("/etc/rsyslog.d"))

    def test_a_wrong_value_is_a_usage_error_and_changes_nothing(self) -> None:
        cases = {
            (): "log-server needs your log server, <host>[:<port>], or none.",
            ("logs.example.com:0",): "'0' is not a port.",
            ("logs.example.com:65536",): "'65536' is not a port.",
            ("logs.example.com:",): "'' is not a port.",
            ("logs.example.com:syslog",): "'syslog' is not a port.",
            ("fe80::1",): "fe80::1 is an IPv6 address.",
            ("10.0.0",): "'10.0.0' is not an IPv4 address.",
            ("logs..example.com",): "'logs..example.com' is not a host name or an IPv4 address.",
            ("logs.example.com;reboot",): "is not a host name or an IPv4 address.",
            ("logs.example.com", "other.example.com"): "takes one log server",
            ("logs.example.com", "--tls"): "--tls needs the CA file",
            ("none", "--tls", "ca.pem"): "log-server none takes no --tls.",
            ("192.0.2.10", "--tls", "ca.pem"): "--tls needs the host name of your log server",
            ("--udp", "logs.example.com"): "unknown option of log-server: --udp",
        }
        for args, fragment in cases.items():
            with self.subTest(args=args):
                self.assert_usage_error(self.host.run("log-server", *args), fragment)
        self.assertEqual(RULES_FIXTURE.read_text(), self.rules())
        # Wrong usage stops before root is checked and before any look-up.
        for command in ("id -u", "getent", "nft", "rsyslogd", "systemctl"):
            self.assertNotIn(f"\n{command}", "\n" + self.host.calls())

    def test_a_name_that_does_not_resolve_changes_nothing(self) -> None:
        self.host.answer("getent_ahostsv4", "")
        self.host.answer("getent_rc", "2")

        self.assert_fails_unchanged(
            ("logs.example.com",),
            "[FAIL] logs.example.com does not resolve to an IPv4 address on this machine. "
            "Nothing was changed. Fix: check the name and the DNS servers of this machine: "
            "getent ahostsv4 logs.example.com",
        )

    def test_a_ca_file_without_a_certificate_changes_nothing(self) -> None:
        for name, path in {
            "no file": str(self.host.fake / "missing.pem"),
            "only a key": self.ca_file(private_key()),
        }.items():
            with self.subTest(case=name):
                self.assert_fails_unchanged(
                    ("logs.example.com", "--tls", path),
                    f"[FAIL] {path} is not a file with a certificate that openssl can read. "
                    "Nothing was changed.",
                )

    def test_without_rsyslogs_tls_module_tls_changes_nothing(self) -> None:
        _, ca = console_certificate()
        self.host.host_path(GTLS_MODULE).unlink()

        self.assert_fails_unchanged(
            ("logs.example.com", "--tls", self.ca_file(ca)),
            "[FAIL] rsyslog's TLS module (the package rsyslog-gnutls) is not on this machine",
        )

    def test_a_firewall_file_nft_refuses_changes_nothing(self) -> None:
        self.host.answer("nft_check_rc", "1")
        self.host.answer("nft_check_out", "Error: syntax error, unexpected end of file\n")

        result = self.assert_fails_unchanged(
            ("logs.example.com",),
            "[FAIL] nft does not accept the new firewall file. Nothing was changed.",
        )

        self.assertIn("Error: syntax error, unexpected end of file", result.stderr)

    def test_settings_rsyslog_refuses_change_nothing(self) -> None:
        self.host.answer("rsyslogd_check_rc", "1")
        self.host.answer("rsyslogd_check_out", "rsyslogd: parameter 'x' not known\n")

        result = self.assert_fails_unchanged(
            ("logs.example.com",),
            "[FAIL] rsyslog does not accept the new settings. Nothing was changed.",
        )

        self.assertIn("rsyslogd: parameter 'x' not known", result.stderr)

    def test_a_chain_output_not_in_the_form_of_install_sh_changes_nothing(self) -> None:
        fixture = RULES_FIXTURE.read_text()
        at = fixture.index(COUNTER_NOTE, fixture.index("    chain output {"))
        rules = fixture[:at] + fixture[at + len(COUNTER_NOTE) + 1 :]
        self.host.host_file(RULES, rules)

        self.assert_fails_unchanged(
            ("logs.example.com",),
            "[FAIL] the chain output in /etc/meho/firewall.nft is not in the form install.sh "
            "writes, so meho-host cannot change its rule for the log server. Nothing was changed.",
            rules,
        )

    def test_on_a_form_2_machine_it_changes_nothing(self) -> None:
        shutil.rmtree(self.host.host_path("/opt/meho/appliance"))

        for args in (("logs.example.com",), ("none",)):
            with self.subTest(args=args):
                self.assert_fails_unchanged(args, FORM_2_FAIL)
        self.assertNotIn("getent", self.host.calls())


class LogServerLineTests(CheckTestCase):
    """The log-server line of check, which only the appliance has."""

    def setUp(self) -> None:
        super().setUp()
        self.host.host_file(RULES, RULES_FIXTURE.read_text())
        self.host.make_appliance()

    def set_log_server(self, *args: str) -> None:
        result = self.host.run("log-server", *args)
        self.assertEqual(0, result.returncode, self.output(result))

    def test_on_the_appliance_without_a_log_server_it_is_green(self) -> None:
        result = self.host.run("check")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertEqual([*OK_LINES, NO_LOG_SERVER_LINE], result.stdout.splitlines())
        checks = json.loads(self.host.run("check", "--json").stdout)["checks"]
        self.assertEqual([*CHECK_NAMES, "log-server"], [check["name"] for check in checks])

    def test_a_log_server_is_green_with_its_way_out(self) -> None:
        self.set_log_server("logs.example.com")
        self.assertEqual(
            "[ok]   log-server: logs.example.com:514 over TCP, through the MEHO firewall to "
            "192.0.2.10",
            self.line("log-server"),
        )

        _, ca = console_certificate()
        path = self.host.fake / "customer-ca.pem"
        path.write_text(ca)
        self.set_log_server("logs.example.com", "--tls", str(path))
        self.assertEqual(
            "[ok]   log-server: logs.example.com:6514 over TLS, through the MEHO firewall to "
            "192.0.2.10",
            self.line("log-server"),
        )

    def test_a_name_that_resolves_to_another_address_now_warns(self) -> None:
        self.set_log_server("logs.example.com")
        self.host.answer("getent_ahostsv4", "192.0.2.99      STREAM logs.example.com\n")

        result = self.host.run("check")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn(
            "[WARN] log-server: logs.example.com:514 over TCP, but logs.example.com resolves to "
            "192.0.2.99 now, and the MEHO firewall lets the logs out only to 192.0.2.10. Fix: "
            "run meho-host log-server again with the same server, so the firewall follows the "
            "new address.",
            result.stdout.splitlines(),
        )

    def test_a_name_that_does_not_resolve_now_warns(self) -> None:
        self.set_log_server("logs.example.com")
        self.host.answer("getent_ahostsv4", "")
        self.host.answer("getent_rc", "2")

        self.assertEqual(
            "[WARN] log-server: logs.example.com:514 over TCP, but logs.example.com does not "
            "resolve now, so rsyslog cannot reach it. Fix: check the name and the DNS servers of "
            "this machine: getent ahostsv4 logs.example.com",
            self.line("log-server"),
        )

    def test_a_log_server_set_only_in_part_warns(self) -> None:
        self.set_log_server("logs.example.com")
        self.host.host_path(LOG_CONF).unlink()

        line = self.line("log-server")

        self.assertTrue(line.startswith("[WARN] log-server: set only in part: "), line)
        self.assertIn(
            "Fix: run meho-host log-server again with your log server, or meho-host log-server "
            "none.",
            line,
        )


def etcd_record(*parts: str) -> str:
    """The record of the etcd account, as install.sh writes it."""
    return (
        "# Written by MEHO install.sh: the parts of the etcd account for RKE2's\n"
        "# etcd that the install created. meho-host uninstall removes only these.\n"
        + "".join(f"{part}\n" for part in parts)
    )


class UninstallTests(HostTestCase):
    """A machine after a fresh install: the install created the etcd user and
    group, and its record says so."""

    def setUp(self) -> None:
        super().setUp()
        self.host.host_file("/var/lib/meho/volumes/postgres/data", "rows\n")
        self.host.host_file("/var/lib/meho/first-login-passwords", "admin_password=x\n")
        self.host.host_file("/etc/meho/install.json", "{}\n")
        self.host.host_file("/etc/meho/values-place.yaml", "tenant: x\n")
        self.host.host_file(RULES, RULES_FIXTURE.read_text())
        self.host.host_file(FIREWALL_UNIT, "[Unit]\n")
        self.host.host_file(RKE2_DROPIN, "[Unit]\n")
        self.host.host_file(RKE2_UNIT, "[Unit]\n")
        for command in MEHO_COMMANDS:
            self.host.host_file(command, "#!/bin/sh\n")
        for name in LIB_FILES:
            self.host.host_file(f"{MEHO_HOST_LIB}/{name}", "# fake\n")
        self.host.host_file("/var/lib/rancher/rke2/server/db/state.db", "etcd\n")
        uninstall = self.host.host_path(RKE2_UNINSTALL)
        uninstall.write_text(RKE2_UNINSTALL_STUB)
        uninstall.chmod(0o755)
        self.host.host_file(SYSCTL_FILE, RKE2_CIS_SYSCTL)
        self.host.host_file("/etc/passwd", BASE_USERS + ETCD_USER)
        self.host.host_file("/etc/group", BASE_GROUPS + ETCD_GROUP)
        self.host.host_file(ETCD_RECORD, etcd_record("user", "group"))

    def uninstall(self) -> subprocess.CompletedProcess[str]:
        result = self.host.run("uninstall", stdin="yes\nyes\n")
        self.assertEqual(0, result.returncode, self.output(result))
        return result

    def host_text(self, path: str) -> str:
        return self.host.host_path(path).read_text()

    def assert_nothing_removed(self) -> None:
        for path in (
            "/var/lib/meho/volumes/postgres/data",
            "/etc/meho/install.json",
            ETCD_RECORD,
            SYSCTL_FILE,
            RKE2_UNIT,
            *MEHO_COMMANDS,
            MEHO_HOST_LIB,
        ):
            self.assertTrue(self.host.host_path(path).exists(), path)
        self.assertEqual(BASE_USERS + ETCD_USER, self.host_text("/etc/passwd"))
        self.assertEqual(BASE_GROUPS + ETCD_GROUP, self.host_text("/etc/group"))
        calls = self.host.calls()
        for command in ("rke2-uninstall.sh", "userdel", "groupdel"):
            self.assertNotIn(command, calls)

    def test_it_asks_twice_and_stops_without_two_yes(self) -> None:
        for answers in ("", "no\n", "yes\n", "yes\nno\n"):
            with self.subTest(answers=answers):
                result = self.host.run("uninstall", stdin=answers)

                self.assertEqual(1, result.returncode, self.output(result))
                self.assertIn("Stopped. Nothing was changed.", result.stdout)
                self.assert_nothing_removed()

    def test_the_question_names_the_host_changes_of_the_cis_profile(self) -> None:
        result = self.host.run("uninstall", stdin="")

        self.assertIn(
            f"It also removes RKE2's kernel settings file {SYSCTL_FILE} and the etcd user"
            " and group that the install created.",
            result.stdout,
        )

    def test_after_two_yes_meho_and_rke2_are_gone_and_the_firewall_stays(self) -> None:
        result = self.uninstall()

        self.assertEqual(2, result.stdout.count("Type yes to go on: "))
        self.assertIn("rke2-uninstall.sh\n", self.host.calls())
        for path in (
            RKE2_UNIT,
            "/var/lib/rancher",
            "/var/lib/meho",
            RKE2_DROPIN,
            RKE2_DROPIN.rsplit("/", 1)[0],
            *MEHO_COMMANDS,
            MEHO_HOST_LIB,
        ):
            self.assertFalse(self.host.host_path(path).exists(), path)
        self.assertEqual(["firewall.nft"], os.listdir(self.host.host_path("/etc/meho")))
        self.assertEqual(RULES_FIXTURE.read_text(), self.host.host_path(RULES).read_text())
        self.assertTrue(self.host.host_path(FIREWALL_UNIT).exists())
        self.assertNotIn("\nnft ", self.host.calls())
        self.assertIn("systemctl daemon-reload\n", self.host.calls())
        self.assertEqual(
            "The MEHO firewall stays on, so this machine is never without one. When your own "
            f"firewall is ready, remove it with: {REMOVE_FIREWALL}",
            result.stdout.splitlines()[-2],
        )

    def test_the_kernel_settings_file_goes_and_the_last_line_names_a_restart(self) -> None:
        result = self.uninstall()

        self.assertFalse(self.host.host_path(SYSCTL_FILE).exists())
        self.assertTrue(self.host.host_path("/etc/sysctl.d").is_dir())
        self.assertIn(f"[ok]   removed RKE2's kernel settings file {SYSCTL_FILE}\n", result.stdout)
        self.assertEqual(KERNEL_LINE, result.stdout.splitlines()[-1])

    def test_without_the_kernel_settings_file_the_last_line_stays(self) -> None:
        self.host.host_path(SYSCTL_FILE).unlink()

        result = self.uninstall()

        self.assertNotIn("removed RKE2's kernel settings file", result.stdout)
        self.assertEqual(KERNEL_LINE, result.stdout.splitlines()[-1])

    def test_the_etcd_user_and_group_that_the_install_created_go(self) -> None:
        result = self.uninstall()

        self.assertEqual(BASE_USERS, self.host_text("/etc/passwd"))
        self.assertEqual(BASE_GROUPS, self.host_text("/etc/group"))
        calls = self.host.calls().splitlines()
        self.assertIn("userdel etcd", calls)
        # userdel removed the group with the user (USERGROUPS_ENAB yes).
        self.assertNotIn("groupdel", self.host.calls())
        self.assertIn(
            "[ok]   removed the etcd user and group that the install created for RKE2's etcd\n",
            result.stdout,
        )
        self.assertNotIn("[note]", result.stdout)
        self.assertFalse(self.host.host_path(ETCD_RECORD).exists())

    def test_the_account_goes_after_rke2_and_before_the_record(self) -> None:
        self.uninstall()

        calls = self.host.calls().splitlines()
        self.assertLess(calls.index("rke2-uninstall.sh"), calls.index("userdel etcd"))
        self.assertLess(calls.index("userdel etcd"), calls.index("systemctl daemon-reload"))

    def test_groupdel_removes_the_group_when_userdel_leaves_it(self) -> None:
        self.host.answer("usergroups_enab", "no")

        result = self.uninstall()

        calls = self.host.calls().splitlines()
        self.assertLess(calls.index("userdel etcd"), calls.index("groupdel etcd"))
        self.assertEqual(BASE_USERS, self.host_text("/etc/passwd"))
        self.assertEqual(BASE_GROUPS, self.host_text("/etc/group"))
        self.assertIn("[ok]   removed the etcd user and group that the install", result.stdout)

    def test_an_etcd_user_from_before_the_install_stays(self) -> None:
        self.host.host_file(ETCD_RECORD, etcd_record("group"))

        result = self.uninstall()

        self.assertEqual(BASE_USERS + ETCD_USER, self.host_text("/etc/passwd"))
        self.assertEqual(BASE_GROUPS, self.host_text("/etc/group"))
        self.assertNotIn("userdel", self.host.calls())
        self.assertIn("groupdel etcd\n", self.host.calls())
        self.assertIn(
            "[ok]   removed the etcd group that the install created for RKE2's etcd\n",
            result.stdout,
        )
        self.assertIn(
            "[note] kept the etcd user: the install did not record that it created it, so "
            "another program may use it. If nothing else uses it, remove it with: userdel etcd\n",
            result.stdout,
        )

    def test_an_etcd_group_from_before_the_install_stays_and_so_does_the_user(self) -> None:
        self.host.host_file(ETCD_RECORD, etcd_record("user"))

        result = self.uninstall()

        self.assertEqual(BASE_USERS + ETCD_USER, self.host_text("/etc/passwd"))
        self.assertEqual(BASE_GROUPS + ETCD_GROUP, self.host_text("/etc/group"))
        for command in ("userdel", "groupdel"):
            self.assertNotIn(command, self.host.calls())
        self.assertIn(
            "[note] kept the etcd user and group. The install created the user, but the group"
            " existed before the install, and userdel would remove the group together with the"
            " user. If nothing else uses the group, remove both with: userdel etcd, then"
            " groupdel etcd if the group is still there.\n",
            result.stdout,
        )

    def test_without_a_record_the_etcd_account_stays_and_the_note_says_how_to_remove_it(
        self,
    ) -> None:
        # An install before #5133 wrote no record, and an install that found
        # the user and group writes none either.
        self.host.host_path(ETCD_RECORD).unlink()

        result = self.uninstall()

        self.assertEqual(BASE_USERS + ETCD_USER, self.host_text("/etc/passwd"))
        self.assertEqual(BASE_GROUPS + ETCD_GROUP, self.host_text("/etc/group"))
        for command in ("userdel", "groupdel"):
            self.assertNotIn(command, self.host.calls())
        self.assertIn(
            "[note] kept the etcd user and group: the install did not record that it created"
            " them, so another program may use them. If nothing else uses them, remove them"
            " with: userdel etcd, then groupdel etcd if the group is still there.\n",
            result.stdout,
        )
        self.assertEqual(KERNEL_LINE, result.stdout.splitlines()[-1])

    def test_without_an_etcd_account_nothing_is_said_about_it(self) -> None:
        self.host.host_file("/etc/passwd", BASE_USERS)
        self.host.host_file("/etc/group", BASE_GROUPS)

        result = self.uninstall()

        for text in ("removed the etcd", "kept the etcd"):
            self.assertNotIn(text, result.stdout)
        for command in ("userdel", "groupdel"):
            self.assertNotIn(command, self.host.calls())

    def test_a_failed_userdel_is_a_warning_with_the_command_and_uninstall_goes_on(self) -> None:
        self.host.answer("userdel_rc", "8")
        self.host.answer("groupdel_rc", "8")

        result = self.host.run("uninstall", stdin="yes\nyes\n")

        self.assertEqual(0, result.returncode, self.output(result))
        self.assertIn("userdel: user etcd is currently used by process 4242", result.stderr)
        self.assertIn(
            "[WARN] userdel could not remove the etcd user, which the install created. Read its"
            " message above, then run: userdel etcd\n",
            result.stderr,
        )
        self.assertIn(
            "[WARN] groupdel could not remove the etcd group, which the install created. Read"
            " its message above, then run: groupdel etcd\n",
            result.stderr,
        )
        self.assertNotIn("removed the etcd", result.stdout)
        self.assertNotIn("[note] kept the etcd", result.stdout)
        self.assertFalse(self.host.host_path("/var/lib/meho").exists())
        self.assertEqual(KERNEL_LINE, result.stdout.splitlines()[-1])

    def test_without_the_rke2_script_the_meho_files_still_go(self) -> None:
        self.host.host_path(RKE2_UNINSTALL).unlink()

        result = self.uninstall()

        self.assertIn(f"[note] {RKE2_UNINSTALL} is not on this machine", result.stdout)
        self.assertFalse(self.host.host_path("/var/lib/meho").exists())
        self.assertEqual(["firewall.nft"], os.listdir(self.host.host_path("/etc/meho")))

    def test_a_failed_rke2_script_stops_before_the_meho_files(self) -> None:
        self.host.host_path(RKE2_UNINSTALL).write_text("#!/bin/sh\necho 'rke2: no' >&2\nexit 1\n")

        result = self.host.run("uninstall", stdin="yes\nyes\n")

        self.assertEqual(1, result.returncode)
        self.assertIn("rke2: no", result.stderr)
        self.assertIn("[FAIL] RKE2's uninstall script", result.stderr)
        self.assertTrue(self.host.host_path("/var/lib/meho/volumes/postgres/data").exists())
        self.assertTrue(self.host.host_path(SYSCTL_FILE).exists())
        self.assertTrue(self.host.host_path(ETCD_RECORD).exists())
        self.assertNotIn("userdel", self.host.calls())

    def set_pod_range(self, routes: str) -> None:
        """An install record with the pod range 10.42.0.0/16, and the routes
        that 'ip -4 route show' lists."""
        self.host.host_file("/etc/meho/install.json", POD_RANGE_RECORD)
        self.host.answer("ip_route", routes)

    def route_deletes(self) -> list[str]:
        return [line for line in self.host.calls().splitlines() if " route del " in line]

    def test_the_blackhole_routes_of_the_pod_range_go_and_other_routes_stay(self) -> None:
        self.set_pod_range(
            "default via 10.0.0.1 dev ens18 proto static\n"
            "blackhole 10.42.0.0/24 proto 80\n"
            "blackhole 10.42.7.9\n"
            "10.42.1.0/24 via 10.0.0.1 dev ens18\n"
            "blackhole 10.40.0.0/14\n"
            "blackhole 192.0.2.0/24\n"
        )

        result = self.uninstall()

        self.assertEqual(
            ["ip -4 route del blackhole 10.42.0.0/24", "ip -4 route del blackhole 10.42.7.9"],
            self.route_deletes(),
        )
        self.assertIn(
            "[ok]   removed the blackhole routes 10.42.0.0/24, 10.42.7.9 of the pod range"
            " 10.42.0.0/16, which RKE2's uninstall script leaves\n",
            result.stdout,
        )
        calls = self.host.calls().splitlines()
        self.assertLess(calls.index("rke2-uninstall.sh"), calls.index("ip -4 route show"))

    def test_one_route_is_named_in_the_singular(self) -> None:
        self.set_pod_range("blackhole 10.42.0.0/24 proto 80\n")

        result = self.uninstall()

        self.assertIn(
            "[ok]   removed the blackhole route 10.42.0.0/24 of the pod range 10.42.0.0/16,",
            result.stdout,
        )

    def test_without_a_route_of_the_pod_range_nothing_is_said(self) -> None:
        self.set_pod_range("default via 10.0.0.1 dev ens18\nblackhole 192.0.2.0/24\n")

        result = self.uninstall()

        self.assertEqual([], self.route_deletes())
        self.assertNotIn("blackhole", result.stdout + result.stderr)

    def assert_no_route_is_read(self, record: str) -> None:
        self.host.host_file("/etc/meho/install.json", record)
        self.host.answer("ip_route", "blackhole 10.42.0.0/24\n")

        self.uninstall()

        self.assertNotIn("ip -4 route", self.host.calls())

    def test_without_a_pod_range_in_the_record_no_route_is_read(self) -> None:
        self.assert_no_route_is_read("{}\n")

    def test_with_a_pod_range_without_a_prefix_no_route_is_read(self) -> None:
        self.assert_no_route_is_read('{\n  "options": {\n    "cluster_cidr": "10.42.0.0"\n  }\n}\n')

    def test_a_failed_route_delete_is_a_warning_and_uninstall_goes_on(self) -> None:
        self.set_pod_range("blackhole 10.42.0.0/24\n")
        self.host.answer("ip_route_del_rc", "2")

        result = self.uninstall()

        self.assertIn("RTNETLINK answers: Operation not permitted", result.stderr)
        self.assertIn(
            "[WARN] ip could not remove the route blackhole 10.42.0.0/24 of the pod range"
            " 10.42.0.0/16. A new install refuses it. Read its message above, then run:"
            " ip route del blackhole 10.42.0.0/24\n",
            result.stderr,
        )
        self.assertNotIn("removed the blackhole", result.stdout)
        self.assertFalse(self.host.host_path("/var/lib/meho").exists())
        self.assertEqual(KERNEL_LINE, result.stdout.splitlines()[-1])

    def test_a_failed_route_list_is_a_warning_and_uninstall_goes_on(self) -> None:
        self.set_pod_range("blackhole 10.42.0.0/24\n")
        self.host.answer("ip_route_rc", "1")

        result = self.uninstall()

        self.assertEqual([], self.route_deletes())
        self.assertIn(
            "[WARN] ip could not list the routes of this machine, so a blackhole route of the"
            " pod range 10.42.0.0/16 may be left.",
            result.stderr,
        )
        self.assertFalse(self.host.host_path("/var/lib/meho").exists())
        self.assertEqual(KERNEL_LINE, result.stdout.splitlines()[-1])

    def test_uninstall_takes_no_option(self) -> None:
        self.assert_usage_error(self.host.run("uninstall", "--yes"), "uninstall takes no option")


def run_installed_meho_host(machine: FakeMachine, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the meho-host that install.sh put on the fake machine, with two
    yes answers. The install's stubs answer id and systemctl, the stubs of
    host_harness.py answer userdel and groupdel, and find and rmdir are the
    real tools."""
    for tool in ("find", "rmdir"):
        link = machine.tools / tool
        if not link.exists():
            found = shutil.which(tool)
            if found is None:
                raise RuntimeError(f"the tests need '{tool}' on PATH")
            link.symlink_to(found)
    machine.add_stub("userdel", USERDEL_STUB)
    machine.add_stub("groupdel", GROUPDEL_STUB)
    for name, content in ACCOUNT_ANSWERS.items():
        machine.answer(name, content)
    return subprocess.run(
        [str(machine.host_path("/usr/local/sbin/meho-host")), *args],
        capture_output=True,
        text=True,
        env={
            "PATH": f"{machine.stubs}:{machine.tools}",
            "MEHO_TEST_ROOT": str(machine.root),
            "MEHO_FAKE": str(machine.fake),
            "LC_ALL": "C",
        },
        input="yes\nyes\n",
        check=False,
        timeout=60,
    )


class InstallUpdateUninstallTests(InstallTestCase):
    """The record goes from the first install through an update to
    uninstall. The update finds the user and group that the first install
    created, so it must keep the first install's record (#5133)."""

    def update(self) -> None:
        self.machine.mark_installed()
        self.machine.set_download_version("0.37.0")
        self.assert_succeeds(self.machine.run("--confirm-backup"))

    def etc_text(self, name: str) -> str:
        return self.machine.host_path(f"/etc/{name}").read_text()

    def test_the_update_keeps_the_record_and_uninstall_removes_the_account(self) -> None:
        self.assert_succeeds(self.machine.run())
        record = self.machine.host_path(ETCD_RECORD).read_text()
        self.assertEqual(etcd_record("user", "group"), record)
        self.update()
        self.assertEqual(record, self.machine.host_path(ETCD_RECORD).read_text())

        result = run_installed_meho_host(self.machine, "uninstall")

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertNotRegex(self.etc_text("passwd"), r"(?m)^etcd:")
        self.assertNotRegex(self.etc_text("group"), r"(?m)^etcd:")
        self.assertFalse(self.machine.host_path(SYSCTL_FILE).exists())
        self.assertEqual(KERNEL_LINE, result.stdout.splitlines()[-1])

    def test_an_account_from_before_the_install_stays_through_update_and_uninstall(
        self,
    ) -> None:
        users = BASE_USERS + "etcd:x:991:991::/nonexistent:/sbin/nologin\n"
        groups = BASE_GROUPS + "etcd:x:991:\n"
        self.machine.host_file("/etc/passwd", users)
        self.machine.host_file("/etc/group", groups)
        self.assert_succeeds(self.machine.run())
        self.update()
        self.assertFalse(self.machine.host_path(ETCD_RECORD).exists())

        result = run_installed_meho_host(self.machine, "uninstall")

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual(users, self.etc_text("passwd"))
        self.assertEqual(groups, self.etc_text("group"))
        self.assertIn("[note] kept the etcd user and group:", result.stdout)
        self.assertNotIn("userdel", self.machine.calls())


class InstallTests(InstallTestCase):
    def run_help(self, meho_host: Path) -> subprocess.CompletedProcess[str]:
        """Run 'meho-host --help' from the path: it sources its two lib files first."""
        return subprocess.run(
            [str(meho_host), "--help"],
            capture_output=True,
            text=True,
            env={"PATH": str(self.machine.tools), "LC_ALL": "C"},
            check=False,
            timeout=30,
        )

    def test_install_sh_puts_meho_host_and_its_lib_files_on_the_machine(self) -> None:
        result = self.machine.run()

        self.assert_succeeds(result)
        installed = self.machine.host_path("/usr/local/sbin/meho-host")
        self.assertEqual((LINUX_SERVER / "meho-host").read_text(), installed.read_text())
        self.assertEqual(0o755, stat.S_IMODE(installed.stat().st_mode))
        lib = self.machine.host_path(MEHO_HOST_LIB)
        self.assertEqual(sorted(LIB_FILES), sorted(os.listdir(lib)))
        for name in LIB_FILES:
            with self.subTest(file=name):
                self.assertEqual(
                    (LINUX_SERVER / "lib" / name).read_text(), (lib / name).read_text()
                )
                self.assertEqual(0o644, stat.S_IMODE((lib / name).stat().st_mode))
        self.assertIn(
            "[ok]   installed meho-host to /usr/local/sbin/meho-host, and the files it sources "
            "to /usr/local/lib/meho-host",
            result.stdout,
        )
        # The installed meho-host finds the files at ../lib/meho-host.
        help_result = self.run_help(installed)
        self.assertEqual(0, help_result.returncode, help_result.stderr)
        self.assertIn("check [--json]", help_result.stdout)

    def test_meho_host_without_its_lib_files_stops_with_the_fix(self) -> None:
        cases = {
            "no lib file": (),
            "only firewall.sh next to it": ("firewall.sh",),
            "no targets.sh next to it": ("firewall.sh", "cis.sh"),
        }
        for case, next_to_it in cases.items():
            with (
                self.subTest(case=case),
                tempfile.TemporaryDirectory(prefix="meho-host-alone-") as folder,
            ):
                base = Path(folder).resolve()
                alone = base / "sbin" / "meho-host"
                (alone.parent / "lib").mkdir(parents=True)
                shutil.copy2(LINUX_SERVER / "meho-host", alone)
                for name in next_to_it:
                    shutil.copy2(LINUX_SERVER / "lib" / name, alone.parent / "lib" / name)

                result = self.run_help(alone)

                self.assertEqual(1, result.returncode)
                self.assertEqual("", result.stdout)
                self.assertEqual(
                    "[FAIL] meho-host cannot find firewall.sh, cis.sh and targets.sh: neither "
                    f"{base}/sbin/lib nor {base}/lib/meho-host holds all three. Fix: copy "
                    "lib/firewall.sh, lib/cis.sh and lib/targets.sh of the MEHO download to "
                    "/usr/local/lib/meho-host/.\n",
                    result.stderr,
                )


if __name__ == "__main__":
    unittest.main()
