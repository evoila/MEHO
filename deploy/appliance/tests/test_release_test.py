#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Tests of the appliance release test's scripts in release/ (#4816).

No vCenter, no appliance. The Keycloak pages are real pages of Keycloak
26.8.1 with MEHO's realm file (deploy/charts/meho/charts/keycloak/files/
meho-realm.json), saved from one first login on a test machine. Changed
since: no trailing spaces, no code inside the script tags, and the
code-app secret, its QR code and the recovery codes are made-up values.
govc-import-spec.json is what govc 0.56.0's
import.spec prints for the OVF that rewrite-ovf.sh makes. release-test.sh
runs against stand-in govc, nmap, ssh and first-login.exp programs, and
first-login.exp against a stand-in ssh.
"""

from __future__ import annotations

import base64
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import types
import unittest
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

APPLIANCE = Path(__file__).resolve().parents[1]
RELEASE = APPLIANCE / "tests" / "release"
FIXTURES = APPLIANCE / "tests" / "fixtures"
PAGES = FIXTURES / "keycloak-26.8.1-first-login"
SITE = "https://meho.example.test:18099"
START = f"{SITE}/ui/auth/login"
# Made-up values only.
OLD_PASSWORD = "Old-Pass-4816-xyzQ"
NEW_PASSWORD = "New-Pass-4816-Wq7#k"


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, RELEASE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = module  # dataclasses look the module up there
    spec.loader.exec_module(module)
    return module


kc = load("keycloak_first_login")
wizard = load("wizard")
previous = load("previous_release")


def page(name: str) -> str:
    return (PAGES / name).read_text()


class _Reply(io.BytesIO):
    def __init__(self, url: str, html: str) -> None:
        super().__init__(html.encode())
        self._url = url

    def geturl(self) -> str:
        return self._url


class FakeBrowser:
    """Answers each request with the next reply, and keeps what was sent."""

    def __init__(self, replies: list[tuple[str, str] | Exception], *, session_cookie: bool = True) -> None:
        self.replies = list(replies)
        self.sent: list[tuple[str, dict[str, str] | None]] = []
        cookies = urllib.request.HTTPCookieProcessor()
        cookies.cookiejar = [types.SimpleNamespace(name=kc.SESSION_COOKIE)] if session_cookie else []  # type: ignore[assignment]
        self.handlers: list[object] = [cookies]

    def open(self, request, timeout=None):
        data = dict(urllib.parse.parse_qsl(request.data.decode())) if request.data else None
        self.sent.append((request.full_url, data))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return _Reply(*reply)


def keycloak_url(path: str = "login-actions/required-action") -> str:
    return f"{SITE}/auth/realms/meho/{path}?client_id=meho-web"


GOOD_RUN = [
    (keycloak_url("protocol/openid-connect/auth"), page("01-login.html")),
    (keycloak_url(), page("02-code-app.html")),
    (keycloak_url(), page("03-code-app-manual.html")),
    (keycloak_url(), page("04-new-password.html")),
    (keycloak_url(), page("05-profile.html")),
    (keycloak_url(), page("06-recovery-codes.html")),
    (f"{SITE}/ui/", "<html>console</html>"),
]
SECRETS = kc.Secrets("first-admin", OLD_PASSWORD, NEW_PASSWORD)
NOW = 1_796_000_000.0


class KeycloakFirstLoginTests(unittest.TestCase):
    def run_login(self, replies, *, start=START, session_cookie=True):
        browser = FakeBrowser(replies, session_cookie=session_cookie)
        return browser, kc.first_login(browser, start, SECRETS, clock=lambda: NOW)

    def assert_refused(self, replies, message, **kwargs) -> None:
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login(replies, **kwargs)
        self.assertEqual(message, str(caught.exception))

    def test_fills_every_page_in_the_order_keycloak_asks(self) -> None:
        browser, (url, key) = self.run_login(GOOD_RUN)

        self.assertEqual(f"{SITE}/ui/", url)
        sent = [data for _, data in browser.sent]
        self.assertIsNone(sent[0])  # the start page
        self.assertEqual({"username": "first-admin", "password": OLD_PASSWORD}, {k: sent[1][k] for k in ("username", "password")})
        self.assertIsNone(sent[2])  # the manual mode of the code-app page, a link
        manual = page("03-code-app-manual.html")
        shown = re.search(r'id="kc-totp-secret-key"[^>]*>([^<]*)', manual).group(1)
        hidden = re.search(r'name="totpSecret" value="([^"]*)"', manual).group(1)
        # What the page shows decodes to the key Keycloak keeps: the code
        # made from it is the one Keycloak checks.
        self.assertEqual(hidden.encode(), key)
        self.assertEqual(hidden, sent[3]["totpSecret"])
        self.assertEqual(kc.one_time_code(key, NOW), sent[3]["totp"])
        self.assertEqual(kc.code_key(shown), key)
        self.assertEqual({"password-new": NEW_PASSWORD, "password-confirm": NEW_PASSWORD}, {k: sent[4][k] for k in ("password-new", "password-confirm")})
        self.assertEqual(("first-admin@example.com", "Release", "Test"), (sent[5]["email"], sent[5]["firstName"], sent[5]["lastName"]))
        self.assertIn("generatedRecoveryAuthnCodes", sent[6])
        self.assertNotIn("logout-sessions", sent[6])  # a checkbox a person leaves off
        for url_sent, _ in browser.sent[1:]:
            self.assertTrue(url_sent.startswith(f"{SITE}/auth/"), url_sent)

    def test_the_profile_page_shows_errors_before_the_first_try(self) -> None:
        # Why the script fails only on a form that comes back with an error.
        self.assertIn("Please specify this field", kc.parse_page(keycloak_url(), page("05-profile.html")).error)
        self.assertEqual("", kc.parse_page(keycloak_url(), page("02-code-app.html")).error)

    def test_a_wrong_password_stops_with_keycloaks_message(self) -> None:
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login(GOOD_RUN[:1] + [(keycloak_url("login-actions/authenticate"), page("07-login-wrong-password.html"))])
        self.assertEqual("Keycloak refused the login form: Invalid username or password.", str(caught.exception))

    def test_a_refused_new_password_stops(self) -> None:
        refused = page("04-new-password.html").replace(
            '<div id="input-error-container-password-confirm">',
            '<span class="pf-v5-c-helper-text__item-text pf-m-error kc-feedback-text">Invalid password: too short.</span>',
            1,
        )
        replies = GOOD_RUN[:4] + [(keycloak_url(), refused)]
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login(replies)
        self.assertEqual("Keycloak refused the new password form: Invalid password: too short.", str(caught.exception))
        self.assertNotIn(NEW_PASSWORD, str(caught.exception))

    def test_a_page_it_does_not_know_stops(self) -> None:
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login([(keycloak_url(), "<html><title>Terms and Conditions</title><form action='x'><input name='accept'></form></html>")])
        self.assertIn("'Terms and Conditions'", str(caught.exception))

    def test_a_form_to_another_site_is_refused(self) -> None:
        other = page("01-login.html").replace("https://meho.example.test:18099/auth/", "https://evil.example.test/auth/")
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login([(keycloak_url(), other)])
        self.assertEqual("the login form leaves the appliance site.", str(caught.exception))

    def test_nothing_goes_over_plain_http(self) -> None:
        http_site = SITE.replace("https://", "http://")
        login = page("01-login.html").replace(f"{SITE}/auth/", f"{http_site}/auth/")
        self.assert_refused([(keycloak_url(), login)], "the login form leaves the appliance site.")
        code_app = page("02-code-app.html").replace(f'href="{SITE}/auth/', f'href="{http_site}/auth/')
        self.assertNotEqual(code_app, page("02-code-app.html"))
        self.assert_refused(GOOD_RUN[:1] + [(keycloak_url(), code_app)], "the code app's manual-mode link leaves the appliance site.")
        # A redirect to plain HTTP.
        self.assert_refused([(keycloak_url().replace(SITE, http_site), page("01-login.html"))], "the login leaves the appliance site.")
        self.assert_refused([], "the start URL must use https.", start=START.replace(SITE, http_site))

    def test_the_login_must_go_through_every_step(self) -> None:
        # Back in the console right after the code app: no new password, no
        # recovery codes.
        self.assert_refused(GOOD_RUN[:3] + GOOD_RUN[-1:], "the login ended without these steps: new password, recovery codes.")

    def test_the_login_must_end_in_the_console_with_its_session(self) -> None:
        self.assert_refused(GOOD_RUN[:-1] + [(f"{SITE}/", "<html>home</html>")], "the login ended at /, not in the console (/ui/).")
        self.assert_refused(GOOD_RUN, "the console answered at /ui/ but set no session cookie.", session_cookie=False)

    def test_a_code_app_with_other_settings_is_refused(self) -> None:
        replies = GOOD_RUN[:2] + [(keycloak_url(), page("03-code-app-manual.html").replace("SHA1", "SHA256"))]
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login(replies)
        self.assertIn("Algorithm SHA256", str(caught.exception))

    def test_a_login_that_skips_the_code_app_fails(self) -> None:
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login([GOOD_RUN[0], (f"{SITE}/ui/", "<html>console</html>")])
        self.assertEqual("the login ended without these steps: new password, code app, recovery codes.", str(caught.exception))

    def test_network_and_http_errors_stop(self) -> None:
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login([urllib.error.URLError("connection refused")])
        self.assertEqual("cannot reach meho.example.test:18099: connection refused", str(caught.exception))
        error = urllib.error.HTTPError(keycloak_url(), 502, "Bad Gateway", {}, io.BytesIO(b"<title>Bad Gateway</title>"))
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login([error])
        self.assertEqual("HTTP 502 at /auth/realms/meho/login-actions/required-action: Bad Gateway", str(caught.exception))

    def test_a_login_that_never_ends_stops(self) -> None:
        with self.assertRaises(kc.LoginError) as caught:
            self.run_login([(keycloak_url(), page("06-recovery-codes.html"))] * kc.MAX_PAGES)
        self.assertEqual(f"the login did not finish after {kc.MAX_PAGES} pages.", str(caught.exception))

    def test_one_time_code_is_rfc_6238(self) -> None:
        # RFC 6238 appendix B, SHA-1, the last 6 of the 8 digits.
        key = b"12345678901234567890"
        self.assertEqual("287082", kc.one_time_code(key, 59))
        self.assertEqual("081804", kc.one_time_code(key, 1111111109))
        self.assertEqual("005924", kc.one_time_code(key, 1234567890))

    def test_a_secret_that_is_not_base32_stops(self) -> None:
        for text in ("", "   ", "!!!! 0000"):
            with self.subTest(text=text), self.assertRaises(kc.LoginError):
                kc.code_key(text)

    def test_the_key_file_is_for_the_owner_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "code.key"
            kc.keep_key(str(path), b"MadeUpSecretForTests")
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
            self.assertEqual(b"MadeUpSecretForTests", base64.b32decode(path.read_text().strip()))

    def test_no_redirect_to_another_site_is_followed(self) -> None:
        hits: list[str] = []

        class Site(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                hits.append(f"{self.server.server_port}{self.path}")
                if self.path == "/same":
                    self.send_response(302)
                    self.send_header("Location", "/done")
                elif self.path == "/other":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{other.server_port}/callback?code=x")
                else:
                    self.send_response(200)
                self.end_headers()

            def log_message(self, *args) -> None:  # type: ignore[no-untyped-def]
                pass

        servers = [http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site) for _ in range(2)]
        start, other = servers
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        site = f"http://127.0.0.1:{start.server_port}"
        with unittest.mock.patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"}):
            opener = kc.opener_for(f"{site}/", None, None)
            with opener.open(f"{site}/same", timeout=10) as reply:
                self.assertEqual(f"{site}/done", reply.geturl())
            with self.assertRaises(kc.LoginError) as caught:
                opener.open(f"{site}/other", timeout=10)
        # The error names no destination: the job log is public.
        self.assertEqual("a redirect leaves the appliance site.", str(caught.exception))
        # The other site got no request: the code in the redirect never left.
        self.assertEqual([f"{start.server_port}/same", f"{start.server_port}/done", f"{start.server_port}/other"], hits)

    def test_main_wants_the_secrets_in_the_environment(self) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("MEHO_")}
        result = subprocess.run(
            [sys.executable, str(RELEASE / "keycloak_first_login.py"), "--start-url", START, "--code-secret-file", "/dev/null"],
            env=env, capture_output=True, text=True, check=False, timeout=60,
        )
        self.assertEqual(2, result.returncode)
        self.assertIn("set the environment variable MEHO_FIRST_LOGIN_USERNAME", result.stderr)


SPEC = json.loads((FIXTURES / "govc-import-spec.json").read_text())
VALUES = {
    "hostname": "release-test-a.meho.test",
    "net.ntp": "ntp.example.test",
    "net.ip": "192.0.2.10/24",
    "net.gateway": "192.0.2.1",
    "net.dns": "192.0.2.2",
    "net.admin_network": "192.0.2.5",
    "admin.password": OLD_PASSWORD,
    "admin.ssh_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMadeUpMadeUpMadeUpMadeUpMadeUpMadeUp test",
}


class WorkflowVmTests(unittest.TestCase):
    workflow = (APPLIANCE.parent.parent / ".github" / "workflows" / "release-test-appliance.yml").read_text()

    def test_the_vm_names_are_the_ones_no_old_vms_looks_for(self) -> None:
        names = re.findall(r"^      VM_[ABC]: (.+)$", self.workflow, re.MULTILINE)
        self.assertEqual(3, len(names))
        for name in names:
            self.assertTrue(name.startswith("meho-release-test-"), name)

    def test_the_first_login_step_runs_out_of_time_before_the_job(self) -> None:
        # A step that runs out of time fails and keeps the VMs; a job that
        # runs out of time is stopped and deletes them.
        job = int(re.search(r"^    timeout-minutes: (\d+)$", self.workflow, re.MULTILINE).group(1))
        step = int(re.search(r"- name: First Linux login and first start\n(?:        #.*\n)*        timeout-minutes: (\d+)", self.workflow).group(1))
        self.assertLess(step + 60, job)  # 60: the download, the imports and the checks


class WorkflowMaskTests(unittest.TestCase):
    def test_c_host_name_is_lowercased_before_it_is_masked(self) -> None:
        # First start and install.sh print the name in lower case; a mask of
        # a mixed-case spelling would not hide it.
        workflow = (APPLIANCE.parent.parent / ".github" / "workflows" / "release-test-appliance.yml").read_text()
        lower = workflow.index("HOST_C=${HOST_C,,}")
        self.assertLess(lower, workflow.index('"${HOST_C}" "${ADMIN_NETWORK%/*}"'))
        self.assertLess(lower, workflow.index('echo "HOST_C=${HOST_C}"'))
        lowered = subprocess.run(
            ["bash", "-c", 'v=$1; printf %s "${v,,}"', "bash", "Release-C.Lab.Example"],
            capture_output=True, text=True, check=True, timeout=10,
        ).stdout
        self.assertEqual("release-c.lab.example", lowered)

    def test_every_mask_sends_percent_as_25(self) -> None:
        # GitHub decodes %25 in ::add-mask::, so a raw % could mask the wrong
        # text and leave the real value in the log.
        workflow = (APPLIANCE.parent.parent / ".github" / "workflows" / "release-test-appliance.yml").read_text()
        masks = re.findall(r"::add-mask::(\S+?)\"", workflow)
        self.assertEqual(7, len(masks))
        for mask in masks:
            self.assertRegex(mask, r"^\$\{\w+//\\%/%25\}$")
        value = "Ab1%25x%"
        escaped = subprocess.run(
            ["bash", "-c", 'v=$1; printf %s "${v//\\%/%25}"', "bash", value],
            capture_output=True, text=True, check=True, timeout=10,
        ).stdout
        self.assertEqual(value, escaped.replace("%25", "%"))


class OvaNameTests(unittest.TestCase):
    def test_the_workflow_takes_every_version_the_build_takes(self) -> None:
        workflow = (APPLIANCE.parent.parent / ".github" / "workflows" / "release-test-appliance.yml").read_text()
        name_rule = re.search(r'"\$\{name\}" =~ (\S+) \]\]', workflow).group(1)
        version_rule = re.search(r"^readonly VERSION_PATTERN='(.*)'$", (APPLIANCE / "build.sh").read_text(), re.MULTILINE).group(1)
        self.assertEqual(f"^meho-appliance-{version_rule[1:-1]}\\.ova$", name_rule)
        for name in ("meho-appliance-0.49.0.ova", "meho-appliance-1.2.3-rc.1.ova", "meho-appliance-1.2.3-rc-1.ova"):
            self.assertRegex(name, name_rule)
        for name in ("meho-appliance-1.2.ova", "../meho-appliance-1.2.3.ova", "meho-appliance-1.2.3.ova.sh"):
            self.assertNotRegex(name, name_rule)


class WizardTests(unittest.TestCase):
    def test_fills_every_wizard_field_of_the_real_spec(self) -> None:
        options = wizard.fill_spec(SPEC, VALUES, "test-network", "meho-release-test-1-a")

        values = {item["Key"]: item["Value"] for item in options["PropertyMapping"]}
        self.assertEqual({**VALUES, "net.mode": "static", "cluster.join.address": "", "cluster.join.token": "", "cluster.vip": ""}, values)
        self.assertEqual([{"Name": "VM Network", "Network": "test-network"}], options["NetworkMapping"])
        self.assertEqual(("meho-release-test-1-a", "thin", False), (options["Name"], options["DiskProvisioning"], options["PowerOn"]))
        # What the spec says about the import itself stays.
        self.assertEqual((SPEC["IPAllocationPolicy"], SPEC["InjectOvfEnv"]), (options["IPAllocationPolicy"], options["InjectOvfEnv"]))

    def test_fields_match_the_product_section(self) -> None:
        # The wizard's fields are the properties of product-section.xml.
        xml = (APPLIANCE / "product-section.xml").read_text()
        keys = re.findall(r'<Property ovf:key="([^"]+)"', xml)
        self.assertEqual(sorted(keys), sorted([*wizard.FIELDS, *wizard.FIXED]))
        self.assertEqual(keys, [item["Key"] for item in SPEC["PropertyMapping"]])
        ET.fromstring(f'<r xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1">{xml.split("-->", 1)[1]}</r>')

    def test_a_changed_wizard_stops(self) -> None:
        changed = json.loads(json.dumps(SPEC))
        changed["PropertyMapping"][0]["Key"] = "host.name"
        with self.assertRaises(ValueError) as caught:
            wizard.fill_spec(changed, VALUES, "n", "vm")
        self.assertIn("unknown ['host.name'], missing ['hostname']", str(caught.exception))
        for broken in ({**SPEC, "PropertyMapping": None}, {**SPEC, "NetworkMapping": [{"Name": "Other"}]}):
            with self.subTest(broken=broken.get("NetworkMapping")), self.assertRaises(ValueError):
                wizard.fill_spec(broken, VALUES, "n", "vm")

    def test_options_reads_the_environment_and_hides_nothing_on_error(self) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("MEHO_TEST_")}
        env.update({env_name: VALUES[key] for key, env_name in wizard.FIELDS.items()}, GOVC_NETWORK="test-network")
        command = [sys.executable, str(RELEASE / "wizard.py"), "options", str(FIXTURES / "govc-import-spec.json"), "vm-a"]
        result = subprocess.run(command, env=env, capture_output=True, text=True, check=False, timeout=60)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("vm-a", json.loads(result.stdout)["Name"])

        del env["MEHO_TEST_NTP"]
        result = subprocess.run(command, env=env, capture_output=True, text=True, check=False, timeout=60)
        self.assertEqual((1, ""), (result.returncode, result.stdout))
        self.assertIn("MEHO_TEST_NTP is not set", result.stderr)
        self.assertNotIn(OLD_PASSWORD, result.stderr)

    def test_new_passwords_meet_the_rules(self) -> None:
        passwords = {wizard.new_password() for _ in range(200)}
        self.assertEqual(200, len(passwords))
        for password in passwords:
            self.assertTrue(wizard.meets_rules(password), password)
            self.assertLessEqual(set(password), set(wizard.ALPHABET))

    def test_the_rules_refuse_each_kind_of_bad_password(self) -> None:
        self.assertTrue(wizard.meets_rules("Nq7#Lp2!xRv9%Tz4"))
        for bad in ("Nq7#Lp2!xRv9%", "nq7#lp2!xrv9%tz4", "NQ7#LP2!XRV9%TZ4", "Nqx#Lpy!xRvz%Tzw", "Nq7xLp2yxRv9zTz4",
                    "Nq7#Lp2!xxxx%Tz4", "Nq7#Lp2!abcd%Tz4", "Nq7#Lp2!4321%Tz4", "Nq7#ADMIN!x9%Tz4", "Nq7#nimda!x9%Tz4"):
            with self.subTest(bad=bad):
                self.assertFalse(wizard.meets_rules(bad))


def write_program(path: Path, body: str) -> None:
    path.write_text("#!/usr/bin/env bash\n" + textwrap.dedent(body))
    path.chmod(0o755)


class ReleaseTestScriptTests(unittest.TestCase):
    """release-test.sh with stand-in programs. A copy of release/ holds a
    stand-in first-login.exp."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="meho-release-test-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.release = self.tmp / "release"
        shutil.copytree(RELEASE, self.release)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.log = self.tmp / "log"
        self.log.touch()
        key = self.tmp / "key"
        key.write_text("private\n")
        (self.tmp / "key.pub").write_text(VALUES["admin.ssh_key"] + "\n")
        # Start from the real environment (python3 may need LD_LIBRARY_PATH),
        # without the lab settings of a real run.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("MEHO_", "GOVC_"))}
        self.env |= {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "HOME": str(self.tmp),
            "LOG": str(self.log),
            "TMPDIR": str(self.tmp),
            "MEHO_TEST_SSH_KEY_FILE": str(key),
            "MEHO_TEST_KNOWN_HOSTS": str(self.tmp / "known_hosts"),
            "MEHO_ADMIN_OLD_PASSWORD": OLD_PASSWORD,
            "MEHO_ADMIN_NEW_PASSWORD": NEW_PASSWORD,
            # The password the stand-in sudo takes, as on the appliance.
            "APPLIANCE_PASSWORD": NEW_PASSWORD,
            "MEHO_TEST_NTP": "ntp.example.test",
            "MEHO_TEST_GATEWAY": "192.0.2.1",
            "MEHO_TEST_DNS": "192.0.2.2",
            "GOVC_NETWORK": "test-network",
            # One try, one second of waiting, one more try.
            "MEHO_TEST_POLL": "1",
            "MEHO_TEST_FIRST_LOGIN_WAIT": "1",
            "MEHO_TEST_FIRST_START_WAIT": "1",
            "MEHO_TEST_UPDATE_WAIT": "1",
        }

    def run_script(self, *args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.release / "release-test.sh"), *args],
            env=self.env, input=stdin, capture_output=True, text=True, check=False, timeout=60,
        )

    def logged(self) -> list[str]:
        return self.log.read_text().splitlines()

    # --- import -------------------------------------------------------------

    def stub_govc(self, *, find: str = "", destroy_fails: str = "", find_fails: str = "") -> None:
        write_program(self.bin / "govc", f"""\
            echo "govc $*" >> "$LOG"
            case $1 in
                import.spec) cat {FIXTURES / "govc-import-spec.json"} ;;
                import.ova) cp "$5" "$LOG.options" ;;
                find) [[ "$5" != "{find_fails}" ]] || exit 1; [[ " {find} " == *" $5 "* ]] && echo "/dc/vm/$5" || true ;;
                vm.destroy) [[ "$2" != "{destroy_fails}" ]] ;;
            esac
            """)

    def test_import_fills_the_wizard_and_starts_the_vm(self) -> None:
        self.stub_govc()
        result = self.run_script("import", "vm-a", "/ova/meho.ova", "192.0.2.10/24", "release-test-a.meho.test", "192.0.2.5")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            ["govc import.spec /ova/meho.ova", "govc import.ova -name vm-a -options " + self.logged()[1].split()[-2] + " /ova/meho.ova", "govc vm.power -on vm-a"],
            self.logged(),
        )
        options = json.loads(Path(f"{self.log}.options").read_text())
        values = {item["Key"]: item["Value"] for item in options["PropertyMapping"]}
        self.assertEqual(VALUES, {k: values[k] for k in VALUES})
        # The options file with the wizard password is gone.
        self.assertFalse(Path(self.logged()[1].split()[-2]).exists())

    def test_a_failed_import_stops_before_the_power_on(self) -> None:
        self.stub_govc()
        write_program(self.bin / "govc", """\
            echo "govc $*" >> "$LOG"
            [[ $1 != import.ova ]] || exit 1
            [[ $1 != import.spec ]] || echo '{"PropertyMapping": [], "NetworkMapping": []}'
            """)
        result = self.run_script("import", "vm-a", "/ova/meho.ova", "192.0.2.10/24", "release-test-a.meho.test", "192.0.2.5")
        self.assertEqual(1, result.returncode)
        self.assertIn("the OVA's wizard fields changed", result.stderr)
        self.assertNotIn(OLD_PASSWORD, result.stdout + result.stderr)
        self.assertFalse(any("import.ova" in line or "vm.power" in line for line in self.logged()))

    # --- first-login and root -------------------------------------------------

    def stub_login(self, exits: list[int], *, done_after: int = 0, failed: str = "", try_seconds: int = 0, check_seconds: int = 0) -> None:
        counter = self.tmp / "exp-count"
        counter.write_text("0")
        write_program(self.release / "first-login.exp", f"""\
            n=$(( $(<{counter}) + 1 )); echo $n > {counter}
            sleep {try_seconds}
            echo "exp $* old=$MEHO_ADMIN_OLD_PASSWORD" >> "$LOG.secret"
            codes=({" ".join(map(str, exits))})
            exit "${{codes[n-1]:-0}}"
            """)
        checks = self.tmp / "done-count"
        checks.write_text("0")
        # /var/lib/meho is for root only, as on the appliance: admin reads it
        # only through sudo with the new password.
        write_program(self.bin / "ssh", f"""\
            echo "ssh $*" >> "$LOG"
            case "$*" in
                *"sudo -S -p '' test -e /var/lib/meho/firststart.done ")
                    [[ $(cat) == "$APPLIANCE_PASSWORD" ]] || exit 1
                    n=$(( $(<{checks}) + 1 )); echo $n > {checks}; sleep {check_seconds}; (( n > {done_after} )) ;;
                *"sudo -S -p '' cat /var/lib/meho/firststart/failed ")
                    [[ $(cat) == "$APPLIANCE_PASSWORD" ]] || exit 1
                    printf '%s' {failed!r}; [[ -n {failed!r} ]] ;;
                *" /var/lib/meho/"*) echo "Permission denied" >&2; exit 1 ;;
                *) echo "stdin=$(cat)" >> "$LOG" ;;
            esac
            """)

    def test_first_login_waits_for_ssh_then_for_first_start(self) -> None:
        self.stub_login([1, 1, 0], done_after=2)
        self.env.update(MEHO_TEST_FIRST_LOGIN_WAIT="5", MEHO_TEST_FIRST_START_WAIT="5")
        result = self.run_script("first-login", "192.0.2.10")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("[ok]   the first login changed the expired wizard password", result.stdout)
        self.assertIn("[ok]   first start is done", result.stdout)
        self.assertEqual(3, len(Path(f"{self.log}.secret").read_text().splitlines()))
        self.assertNotIn(NEW_PASSWORD, "\n".join(self.logged()))

    def test_first_start_is_not_seen_without_sudo(self) -> None:
        # With the wrong password sudo fails, as admin alone cannot read the
        # folder: the test waits and then stops; it never reads "done".
        self.stub_login([0], done_after=0)
        self.env["MEHO_ADMIN_NEW_PASSWORD"] = "Wrong-Pass-4816-xyQ"
        result = self.run_script("first-login", "192.0.2.10")
        self.assertEqual(1, result.returncode)
        self.assertIn("first start was not done within 0 minutes", result.stderr)

    def test_first_login_stops_when_the_change_is_refused(self) -> None:
        self.stub_login([2])
        result = self.run_script("first-login", "192.0.2.10")
        self.assertEqual(1, result.returncode)
        self.assertIn("the first login as admin was refused", result.stderr)
        self.assertEqual([], self.logged())  # it did not wait for first start

    def test_first_login_gives_up_when_ssh_never_answers(self) -> None:
        self.stub_login([1] * 10)
        result = self.run_script("first-login", "192.0.2.10")
        self.assertEqual(1, result.returncode)
        self.assertIn("could not log in over SSH within 0 minutes", result.stderr)

    def test_the_wait_counts_the_time_of_each_try(self) -> None:
        # Each try takes 2 seconds, as an SSH try that times out takes 10.
        # With 4 seconds to wait and 1 between tries, the second try ends
        # after about 5 seconds: no third try.
        self.stub_login([1] * 10, try_seconds=2)
        self.env["MEHO_TEST_FIRST_LOGIN_WAIT"] = "4"
        result = self.run_script("first-login", "192.0.2.10")
        self.assertEqual(1, result.returncode)
        self.assertIn("could not log in over SSH", result.stderr)
        self.assertEqual("2", (self.tmp / "exp-count").read_text().strip())

    def test_the_first_start_wait_counts_the_time_of_each_check(self) -> None:
        # The same for first start: each check takes 2 seconds, so with 4
        # seconds to wait there are 2 checks, not 5.
        self.stub_login([0], done_after=99, check_seconds=2)
        self.env["MEHO_TEST_FIRST_START_WAIT"] = "4"
        result = self.run_script("first-login", "192.0.2.10")
        self.assertEqual(1, result.returncode)
        self.assertIn("first start was not done within", result.stderr)
        self.assertEqual("2", (self.tmp / "done-count").read_text().strip())

    def test_a_failed_first_start_stops_with_its_line(self) -> None:
        self.stub_login([0], done_after=99, failed="[FAIL] The clock did not synchronise.")
        result = self.run_script("first-login", "192.0.2.10")
        self.assertEqual(1, result.returncode)
        self.assertIn("first start stopped: [FAIL] The clock did not synchronise.", result.stderr)

    def test_first_start_that_never_ends_stops(self) -> None:
        self.stub_login([0], done_after=99)
        result = self.run_script("first-login", "192.0.2.10")
        self.assertEqual(1, result.returncode)
        self.assertIn("first start was not done within 0 minutes", result.stderr)

    def test_root_sends_the_password_on_standard_input_only(self) -> None:
        self.stub_login([0])
        result = self.run_script("root", "192.0.2.10", "meho-host", "admin-network", "192.0.2.1")

        self.assertEqual(0, result.returncode, result.stderr)
        command, stdin = self.logged()
        self.assertNotIn(NEW_PASSWORD, command)
        self.assertIn("admin@192.0.2.10 sudo -S -p '' meho-host admin-network 192.0.2.1", command)
        self.assertEqual(f"stdin={NEW_PASSWORD}", stdin)

    def stub_meho_host(self, *, refuse: bool = False) -> None:
        # The stand-in ssh runs the remote command here, with a stand-in sudo
        # and a meho-host that warns and asks "Type yes" as the real one does.
        # Its warning names the address the SSH session comes from.
        write_program(self.bin / "ssh", """\
            echo "ssh $*" >> "$LOG"
            bash -c "${!#}"
            """)
        write_program(self.bin / "sudo", """\
            read -r password; [[ $password == "$APPLIANCE_PASSWORD" ]] || exit 1
            [[ "$1 $2 $3" == "-S -p " ]] || exit 1
            shift 3; exec "$@"
            """)
        write_program(self.bin / "meho-host", f"""\
            echo "[WARN] This SSH session comes from 198.51.100.17, which is outside $2." >&2
            printf 'Change the SSH rule anyway? Type yes to go on: '
            read -r answer || true
            [[ $answer == yes ]] || {{ echo "Stopped. Nothing was changed."; exit 1; }}
            {"echo '[FAIL] nft refused the rule for 198.51.100.17.' >&2; exit 1" if refuse else ""}
            echo "meho-host $*" >> "$LOG"
            """)

    def test_admin_network_answers_meho_hosts_question(self) -> None:
        self.stub_meho_host()
        result = self.run_script("admin-network", "192.0.2.10", "192.0.2.1")

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual("meho-host admin-network 192.0.2.1", self.logged()[-1])
        self.assertIn("[ok]   meho-host changed the admin network", result.stdout)
        self.assertNotIn(NEW_PASSWORD, "\n".join(self.logged()))
        # The address SSH comes from is a lab address: the job log is public.
        self.assertNotIn("198.51.100.17", result.stdout + result.stderr)

    def test_a_failed_admin_network_shows_no_address(self) -> None:
        self.stub_meho_host(refuse=True)
        result = self.run_script("admin-network", "192.0.2.10", "192.0.2.1")

        self.assertEqual(1, result.returncode)
        self.assertIn("[FAIL] nft refused the rule for <address>.", result.stderr)
        self.assertIn("meho-host admin-network failed", result.stderr)
        self.assertNotIn("198.51.100.17", result.stdout + result.stderr)

    # --- ports ------------------------------------------------------------------

    def stub_scan(self, ports: list[int], ssh_answer: str = "admin@192.0.2.10: Permission denied (publickey).", nmap_rc: int = 0) -> None:
        open_ports = ", ".join(f"{p}/open/tcp//x///" for p in ports)
        write_program(self.bin / "nmap", f"""\
            echo "nmap $*" >> "$LOG"
            echo "# Nmap 7.94 scan initiated"
            {'echo "Host: 192.0.2.10 ()	Ports: ' + open_ports + '	Ignored State: filtered (65532)"' if ports else 'echo "Host: 192.0.2.10 ()	Status: Up"'}
            exit {nmap_rc}
            """)
        write_program(self.bin / "ssh", f"""\
            echo "ssh $*" >> "$LOG"
            echo {ssh_answer!r} >&2
            exit 255
            """)

    def test_ports_with_ssh_open_for_the_admin_network(self) -> None:
        self.stub_scan([22, 80, 443])
        result = self.run_script("ports", "192.0.2.10", "open")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("[ok]   only the TCP ports 22 80 443 answer", result.stdout)
        self.assertIn("[ok]   SSH takes keys only: Permission denied (publickey)", result.stdout)
        self.assertIn("-p-", self.logged()[0])

    def test_ports_with_ssh_closed(self) -> None:
        self.stub_scan([80, 443])
        result = self.run_script("ports", "192.0.2.10", "closed")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(any(line.startswith("ssh ") for line in self.logged()))

    def test_ports_refuse_every_other_answer(self) -> None:
        cases = [
            ([22, 80, 443], "closed", "are '22 80 443', not '80 443'"),
            ([80, 443, 6443], "closed", "are '80 443 6443', not '80 443'"),
            ([80, 443], "open", "are '80 443', not '22 80 443'"),
            ([], "closed", "are 'none', not '80 443'"),
        ]
        for ports, ssh, message in cases:
            with self.subTest(ports=ports, ssh=ssh):
                self.stub_scan(ports)
                result = self.run_script("ports", "192.0.2.10", ssh)
                self.assertEqual(1, result.returncode)
                self.assertIn(message, result.stderr)

    def test_ssh_that_takes_a_password_fails(self) -> None:
        for answer, message in (
            ("admin@192.0.2.10: Permission denied (publickey,password).", "offers a password login"),
            ("admin@192.0.2.10: Permission denied (publickey,keyboard-interactive).", "offers a password login"),
            ("ssh: connect to host 192.0.2.10 port 22: Connection timed out", "gave no 'Permission denied' answer"),
        ):
            with self.subTest(answer=answer):
                self.stub_scan([22, 80, 443], ssh_answer=answer)
                result = self.run_script("ports", "192.0.2.10", "open")
                self.assertEqual(1, result.returncode)
                self.assertIn(message, result.stderr)

    def test_a_failed_scan_is_not_an_empty_list(self) -> None:
        self.stub_scan([], nmap_rc=1)
        result = self.run_script("ports", "192.0.2.10", "closed")
        self.assertEqual(1, result.returncode)
        self.assertIn("nmap could not scan 192.0.2.10", result.stderr)

    # --- the update part -------------------------------------------------------

    def stub_remote(self, cases: str) -> None:
        """A stand-in ssh that runs the remote command here, as the
        appliance's shell does, with a stand-in sudo; and a stand-in scp."""
        write_program(self.bin / "ssh", """\
            echo "ssh $*" >> "$LOG"
            bash -c "${!#}"
            """)
        write_program(self.bin / "sudo", """\
            read -r password; [[ $password == "$APPLIANCE_PASSWORD" ]] || exit 1
            [[ "$1 $2 $3" == "-S -p " ]] || exit 1
            shift 3; exec "$@"
            """)
        write_program(self.bin / "scp", 'echo "scp $*" >> "$LOG"\n')
        for name, body in json.loads(cases).items():
            write_program(self.bin / name, body)

    def test_cis_prints_one_line_per_rule_and_takes_failing_rules(self) -> None:
        # oscap exits 2 when a rule fails, and prints a CR before each tab.
        scan = "Title\r\tx\nRule\r\txccdf_org.ssgproject.content_rule_a\nResult\r\tpass\n" \
            "Rule\r\txccdf_org.ssgproject.content_rule_b\nResult\r\tfail\n"
        self.stub_remote(json.dumps({"oscap": f"echo \"oscap $*\" >> \"$LOG\"\nprintf %b {scan!r}\nexit 2\n"}))
        result = self.run_script("cis", "192.0.2.10")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("pass a\nfail b\n", result.stdout)
        oscap = [line for line in self.logged() if line.startswith("oscap ")]
        self.assertIn("--profile xccdf_com.evoila.meho_profile_appliance /opt/meho/appliance/cis/ssg-ubuntu2404-ds.xml", oscap[0])

    def test_cis_with_a_second_address_scans_with_its_files(self) -> None:
        # The stand-in ssh runs every command here, so "both appliances" are
        # this machine: only the copy and the scanned folder are checked.
        scan = "Rule\r\txccdf_org.ssgproject.content_rule_a\nResult\r\tpass\n"
        self.stub_remote(json.dumps({
            "oscap": f"echo \"oscap $*\" >> \"$LOG\"\nprintf %b {scan!r}\n",
            "cat": 'echo "cat $*" >> "$LOG"\n',
            "mkdir": 'echo "mkdir $*" >> "$LOG"\n',
        }))
        result = self.run_script("cis", "192.0.2.11", "192.0.2.10")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("pass a\n", result.stdout)
        log = self.logged()
        self.assertIn("cat /opt/meho/appliance/cis/tailoring.xml", log)
        self.assertIn("cat /opt/meho/appliance/cis/ssg-ubuntu2404-ds.xml", log)
        copies = [line for line in log if line.startswith("scp ") and "admin@192.0.2.11:/home/admin/cis-candidate/" in line]
        self.assertEqual(2, len(copies))
        oscap = next(line for line in log if line.startswith("oscap "))
        self.assertIn("/home/admin/cis-candidate/tailoring.xml", oscap)
        self.assertIn("/home/admin/cis-candidate/ssg-ubuntu2404-ds.xml", oscap)

    def test_dns_asks_as_install_sh_does(self) -> None:
        resolvectl = 'echo "resolvectl $*" >> "$LOG"\nprintf "%s\\n" "$ANSWER"\n'
        getent = 'echo "getent $*" >> "$LOG"\nprintf "%s\\n" "$ANSWER"\n'
        for resolved, answer, code in (
            (True, "c.lab.example: 192.0.2.10                      -- link: ens160", 0),
            # systemd-resolved with --synthesize=no leaves /etc/hosts out:
            # no record, no answer.
            (True, "", 1),
            (True, "c.lab.example: 192.0.2.100                     -- link: ens160", 1),
            (False, "192.0.2.10      STREAM c.lab.example", 0),
            (False, "", 1),
            # The other columns of getent do not count.
            (False, "192.0.2.99      STREAM c.lab.example 192.0.2.10", 1),
        ):
            with self.subTest(resolved=resolved, answer=answer):
                self.log.write_text("")
                self.stub_remote(json.dumps({
                    "systemctl": "exit 0\n" if resolved else "exit 3\n",
                    "resolvectl": resolvectl,
                    "getent": getent,
                }))
                self.env["ANSWER"] = answer
                result = self.run_script("dns", "192.0.2.10", "c.lab.example")

                self.assertEqual(code, result.returncode, result.stdout + result.stderr)
                if code:
                    self.assertIn("c.lab.example does not resolve to 192.0.2.10 through DNS", result.stderr)
                lookup = [line for line in self.logged() if line.startswith(("resolvectl ", "getent "))]
                if resolved:
                    self.assertEqual(["resolvectl query --legend=no --synthesize=no --cache=no -4 c.lab.example"], lookup)
                else:
                    self.assertEqual(["getent -s dns ahostsv4 c.lab.example"], lookup)

    def test_dns_refuses_a_name_that_holds_an_address(self) -> None:
        # The update's output hides addresses, so the name would show cut.
        self.stub_remote(json.dumps({"resolvectl": 'echo "resolvectl $*" >> "$LOG"\n'}))
        result = self.run_script("dns", "192.0.2.10", "192.0.2.10.lab.example")

        self.assertEqual(1, result.returncode, result.stdout)
        self.assertIn("holds an IPv4 address", result.stderr)
        self.assertNotIn("lab.example", result.stdout + result.stderr)
        self.assertFalse(any(line.startswith("resolvectl ") for line in self.logged()))

    def test_cis_stops_when_oscap_cannot_scan(self) -> None:
        self.stub_remote(json.dumps({"oscap": "exit 1\n"}))
        result = self.run_script("cis", "192.0.2.10")

        self.assertEqual(1, result.returncode)
        self.assertIn("oscap could not scan 192.0.2.10", result.stderr)

    def write_list(self, name: str, text: str) -> str:
        path = self.tmp / name
        path.write_text(textwrap.dedent(text))
        return str(path)

    def test_not_worse_fails_on_a_rule_that_passed_on_the_fresh_appliance(self) -> None:
        fresh = self.write_list("fresh", "pass a\npass b\nfail c\nnotapplicable d\n")
        cases = [
            ("pass a\npass b\nfail c\nfail d\n", 0, "passes every CIS rule the fresh one passes"),
            ("pass a\npass b\npass c\n", 0, "passes every CIS rule the fresh one passes"),
            ("pass a\nfail b\nfail c\n", 1, "pass on the fresh appliance and not on the updated one: b: fail"),
            ("pass a\nerror b\n", 1, "b: error"),
            ("pass a\nfail c\n", 1, "b: missing"),
        ]
        for updated, code, message in cases:
            with self.subTest(updated=updated):
                result = self.run_script("not-worse", fresh, self.write_list("updated", updated))
                self.assertEqual(code, result.returncode, result.stdout + result.stderr)
                self.assertIn(message, result.stdout + result.stderr)

    def test_secrets_hashes_the_data_on_the_appliance(self) -> None:
        kubectl = self.bin / "kubectl"
        write_program(kubectl, """\
            echo "kubectl $*" >> "$LOG"
            printf '%s\\n' 'meho-db password=c2VjcmV0;user=bWVobw==;' 'meho-tls tls.crt=Y2VydA==;'
            """)
        self.env["MEHO_TEST_KUBECTL"] = str(kubectl)
        self.stub_remote("{}")
        result = self.run_script("secrets", "192.0.2.10")

        self.assertEqual(0, result.returncode, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(["meho-db", "meho-tls"], [line.split()[0] for line in lines])
        for line in lines:
            self.assertRegex(line, r"^\S+ [0-9a-f]{64}$")
        self.assertNotIn("c2VjcmV0", result.stdout + result.stderr)
        call = next(line for line in self.logged() if line.startswith("kubectl "))
        self.assertIn("-n meho get secrets --field-selector type!=helm.sh/release.v1", call)
        self.assertIn('{{range $k, $v := .data}}{{$k}}={{$v}};{{end}}{{"\\n"}}', call)

    def test_secrets_stops_on_a_read_or_a_hash_that_fails_partway(self) -> None:
        kubectl = self.bin / "kubectl"
        self.env["MEHO_TEST_KUBECTL"] = str(kubectl)
        for kubectl_body, sha256sum_body in (
            # kubectl prints one Secret, then fails.
            ("printf '%s\\n' 'meho-db password=c2VjcmV0;'\nexit 1\n", None),
            ("printf '%s\\n' 'meho-db password=c2VjcmV0;' 'meho-tls tls.crt=Y2VydA==;'\n", "exit 1\n"),
        ):
            with self.subTest(sha256sum_fails=sha256sum_body is not None):
                write_program(kubectl, kubectl_body)
                self.stub_remote(json.dumps({"sha256sum": sha256sum_body} if sha256sum_body else {}))
                result = self.run_script("secrets", "192.0.2.10")

                self.assertEqual(1, result.returncode, result.stdout)
                self.assertIn("could not read the Secrets of 192.0.2.10", result.stderr)
                self.assertEqual("", result.stdout)

    def test_secrets_kept_names_what_is_gone_or_changed(self) -> None:
        before = self.write_list("before", "a 111\nb 222\nc 333\n")
        result = self.run_script("secrets-kept", before, self.write_list("after", "a 111\nb 222\nc 333\nd 444\n"))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("kept all 3 Secrets", result.stdout)

        result = self.run_script("secrets-kept", before, self.write_list("after", "a 111\nb 999\n"))
        self.assertEqual(1, result.returncode)
        self.assertIn("did not keep these Secrets: b (other data) c (gone)", result.stderr)

    def stub_update(
        self, *, install_rc: int = 0, reboot: bool = True, check_ok_after: int = 0,
        meho: str = "0.50.0", keyring: str = "0.50.0",
    ) -> None:
        boots = self.tmp / "boots"
        boots.write_text("0")
        checks = self.tmp / "checks"
        checks.write_text("0")
        self.stub_remote("{}")
        # The remote commands, matched as the appliance's shell gets them.
        write_program(self.bin / "ssh", f"""\
            echo "ssh $*" >> "$LOG"
            cmd="$*"
            case $cmd in
                *" tar -xf "*) exit 0 ;;
            esac
            [[ $(cat) == "$APPLIANCE_PASSWORD" ]] || exit 1
            case $cmd in
                *install.sh*) echo "[ok]   updated 10.20.30.40 to the new version"; exit {install_rc} ;;
                *"test -e /run/reboot-required"*) {"exit 0" if reboot else "exit 1"} ;;
                *boot_id*) echo "boot-$(<{boots})" ;;
                *"systemctl reboot"*) echo 1 > {boots}; exit 255 ;;
                *"meho-host check"*) n=$(( $(<{checks}) + 1 )); echo $n > {checks}; (( n > {check_ok_after} )) ;;
                *"cat /etc/meho/install.json"*) printf '{{\n  "meho_version": "%s"\n}}\n' {meho} ;;
                *dpkg-query*meho-os-packages-keyring*) printf %s {keyring} ;;
                *) exit 3 ;;
            esac
            """)

    def test_update_follows_the_guide_and_restarts_when_asked(self) -> None:
        self.stub_update(check_ok_after=1)
        self.env["MEHO_TEST_UPDATE_WAIT"] = "10"
        result = self.run_script("update", "192.0.2.10", "/dl/meho-linux-0.50.0-amd64.tar", "/dl/meho-appliance-0.50.0-os-packages.tar", "0.50.0")

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        log = "\n".join(self.logged())
        self.assertIn("scp -q", log)
        self.assertIn("/dl/meho-linux-0.50.0-amd64.tar /dl/meho-appliance-0.50.0-os-packages.tar admin@192.0.2.10:", log)
        self.assertIn("admin@192.0.2.10 tar -xf meho-linux-0.50.0-amd64.tar", log)
        install = next(line for line in self.logged() if "install.sh" in line)
        self.assertIn("/home/admin/meho-linux-0.50.0-amd64 /home/admin/meho-appliance-0.50.0-os-packages.tar", install)
        self.assertIn("--confirm-backup", install)
        self.assertIn("[ok]   updated <address> to the new version", result.stdout)
        self.assertNotIn("10.20.30.40", result.stdout + result.stderr)
        self.assertIn("restarted 192.0.2.10, as the new packages ask", result.stdout)
        self.assertIn("has no red line after the update", result.stdout)
        self.assertIn("has MEHO 0.50.0 and the OS packages of 0.50.0", result.stdout)
        self.assertNotIn(NEW_PASSWORD, log)

    def test_an_update_that_leaves_the_old_versions_stops(self) -> None:
        for meho, keyring, message in (
            ("0.49.0", "0.50.0~rc.1", "has MEHO '0.49.0' after the update, not 0.50.0-rc.1"),
            ("0.50.0-rc.1", "0.49.0", "has meho-os-packages-keyring '0.49.0' after the update, not 0.50.0~rc.1"),
        ):
            with self.subTest(meho=meho, keyring=keyring):
                self.stub_update(reboot=False, meho=meho, keyring=keyring)
                result = self.run_script("update", "192.0.2.10", "/dl/meho-linux-0.50.0-rc.1-amd64.tar", "/dl/p.tar", "0.50.0-rc.1")
                self.assertEqual(1, result.returncode, result.stdout)
                self.assertIn(message, result.stderr)

    def test_an_update_to_a_pre_release_checks_the_package_version_with_a_tilde(self) -> None:
        self.stub_update(reboot=False, meho="0.50.0-rc.1", keyring="0.50.0~rc.1")
        result = self.run_script("update", "192.0.2.10", "/dl/meho-linux-0.50.0-rc.1-amd64.tar", "/dl/p.tar", "0.50.0-rc.1")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_update_without_a_restart_request_does_not_restart(self) -> None:
        self.stub_update(reboot=False)
        result = self.run_script("update", "192.0.2.10", "/dl/meho-linux-0.50.0-amd64.tar", "/dl/p.tar", "0.50.0")

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertFalse(any("systemctl reboot" in line for line in self.logged()))

    def test_a_failed_restart_check_is_not_no_restart(self) -> None:
        self.stub_update()
        ssh = self.bin / "ssh"
        before = ssh.read_text()
        ssh.write_text(before.replace('reboot-required"*) exit 0', 'reboot-required"*) exit 255'))
        self.assertNotEqual(before, ssh.read_text())
        result = self.run_script("update", "192.0.2.10", "/dl/meho-linux-0.50.0-amd64.tar", "/dl/p.tar", "0.50.0")

        self.assertEqual(1, result.returncode)
        self.assertIn("could not check whether 192.0.2.10 asks for a restart", result.stderr)
        self.assertFalse(any("meho-host check" in line for line in self.logged()))

    def test_a_failed_update_stops(self) -> None:
        self.stub_update(install_rc=1)
        result = self.run_script("update", "192.0.2.10", "/dl/meho-linux-0.50.0-amd64.tar", "/dl/p.tar", "0.50.0")

        self.assertEqual(1, result.returncode)
        self.assertIn("install.sh --os-packages failed on 192.0.2.10", result.stderr)
        self.assertFalse(any("meho-host check" in line for line in self.logged()))

    def test_an_update_that_never_gets_healthy_stops(self) -> None:
        self.stub_update(reboot=False, check_ok_after=1000)
        result = self.run_script("update", "192.0.2.10", "/dl/meho-linux-0.50.0-amd64.tar", "/dl/p.tar", "0.50.0")

        self.assertEqual(1, result.returncode)
        self.assertIn("still has a red line", result.stderr)

    def test_host_check_needs_the_firewall_and_the_cis_profile(self) -> None:
        for checks, code in (
            ([("firewall", "ok"), ("cis-profile", "ok"), ("disk", "ok")], 0),
            ([("firewall", "ok"), ("cis-profile", "fail")], 1),
            ([("firewall", "ok")], 1),
        ):
            with self.subTest(checks=checks):
                answer = json.dumps({"checks": [{"name": n, "status": s, "detail": "host 10.9.8.7"} for n, s in checks]})
                write_program(self.bin / "ssh", f"""\
                    cat >/dev/null
                    echo {answer!r}
                    """)
                result = self.run_script("host-check", "192.0.2.10")
                self.assertEqual(code, result.returncode, result.stdout + result.stderr)
                self.assertNotIn("10.9.8.7", result.stdout + result.stderr)

    # --- destroy and usage ----------------------------------------------------

    def test_destroy_deletes_what_exists_and_goes_on_after_a_failure(self) -> None:
        self.stub_govc(find="vm-a vm-b", destroy_fails="vm-a")
        result = self.run_script("destroy", "vm-a", "vm-b", "vm-c")

        self.assertEqual(1, result.returncode)
        self.assertIn("[FAIL] could not delete vm-a; delete it by hand in vCenter.", result.stderr)
        self.assertIn("[ok]   deleted vm-b", result.stdout)
        self.assertIn("[ok]   vm-c is not there", result.stdout)
        self.assertNotIn("govc vm.destroy vm-c", self.logged())

    def test_a_failed_lookup_is_not_a_deleted_vm(self) -> None:
        self.stub_govc(find="vm-b", find_fails="vm-a")
        result = self.run_script("destroy", "vm-a", "vm-b")

        self.assertEqual(1, result.returncode)
        self.assertIn("[FAIL] could not look up vm-a; check in vCenter that it is gone.", result.stderr)
        self.assertNotIn("vm-a is not there", result.stdout)
        self.assertIn("[ok]   deleted vm-b", result.stdout)

    def stub_find(self, output: str, rc: int = 0) -> None:
        write_program(self.bin / "govc", f"""\
            echo "govc $*" >> "$LOG"
            printf '%b' {output!r}
            exit {rc}
            """)

    def test_old_test_vms_stop_the_run(self) -> None:
        self.stub_find("/lab-dc/vm/lab-folder/meho-release-test-41-a\n/lab-dc/vm/lab-folder/meho-release-test-41-b\n")
        result = self.run_script("no-old-vms")

        self.assertEqual(1, result.returncode)
        self.assertEqual(["govc find -type m -name meho-release-test-*"], self.logged())
        self.assertIn("still there: meho-release-test-41-a meho-release-test-41-b.", result.stderr)
        # Names only: the path names the lab's datacenter and folder.
        self.assertNotIn("lab-", result.stdout + result.stderr)

    def test_no_old_test_vms_is_fine(self) -> None:
        self.stub_find("")
        result = self.run_script("no-old-vms")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("[ok]   no VMs of an earlier test run", result.stdout)

    def test_a_failed_search_for_old_vms_stops_the_run(self) -> None:
        self.stub_find("", rc=1)
        result = self.run_script("no-old-vms")
        self.assertEqual(1, result.returncode)
        self.assertIn("could not look for old test VMs", result.stderr)

    def test_wrong_usage_is_exit_2(self) -> None:
        for args in ((), ("nothing",), ("ports", "192.0.2.10", "maybe"), ("import", "vm-a"), ("no-old-vms", "x")):
            with self.subTest(args=args):
                self.assertEqual(2, self.run_script(*args).returncode)


class PreviousReleaseTests(unittest.TestCase):
    """previous_release.py against a stand-in bucket that cannot be listed:
    a missing file is 403, as on Google Cloud Storage."""

    def test_a_pre_release_sorts_before_its_release(self) -> None:
        versions = ["0.50.0", "0.50.0-rc.10", "0.49.1", "0.50.0-rc.2", "0.51.0-rc.1"]
        self.assertEqual(
            ["0.49.1", "0.50.0-rc.2", "0.50.0-rc.10", "0.50.0", "0.51.0-rc.1"],
            sorted(versions, key=previous.order),
        )

    def bucket(self, present: set[str], broken: bool = False) -> tuple[str, list[str]]:
        asked: list[str] = []

        class Bucket(http.server.BaseHTTPRequestHandler):
            def do_HEAD(self) -> None:
                asked.append(self.path)
                code = 500 if broken else 200 if self.path in present else 403
                self.send_response(code)
                self.end_headers()

            def log_message(self, *args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Bucket)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        # Cleanups run last first: stop serving, then close the socket.
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}/bucket/", asked

    def find(self, current: str, tags: str, url: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(RELEASE / "previous_release.py"), current, url],
            input=tags, capture_output=True, text=True, check=False, timeout=60,
        )

    @staticmethod
    def releases(*rows: tuple[str, ...]) -> str:
        return "".join("\t".join(row) + "\n" for row in rows)

    @staticmethod
    def marker(version: str) -> str:
        return f"meho-appliance-{version}-published.txt"

    def test_the_newest_marked_release_below_this_one(self) -> None:
        url, asked = self.bucket({"/bucket/0.50.0-rc.1/SHA256SUMS"})
        releases = self.releases(
            ("v0.51.0", self.marker("0.51.0")),
            ("v0.50.0", "meho-linux-0.50.0-amd64.tar"),
            ("v0.50.0-rc.2", "meho-linux-0.50.0-rc.2-amd64.tar"),
            ("v0.50.0-rc.1", "meho-linux-0.50.0-rc.1-amd64.tar", self.marker("0.50.0-rc.1")),
            ("v0.49.0", self.marker("0.49.0")),
            ("not-a-tag", self.marker("not-a-tag")),
        )
        result = self.find("0.50.0", releases, url)

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("0.50.0-rc.1\n", result.stdout)
        self.assertEqual(["/bucket/0.50.0-rc.1/SHA256SUMS"], asked)

    def test_no_marked_release_prints_nothing_and_asks_nothing(self) -> None:
        url, asked = self.bucket(set())
        # A release with no files, and one with the marker of another version.
        releases = self.releases(("v0.49.0",), ("v0.48.0", self.marker("0.47.0")))
        result = self.find("0.50.0", releases, url)

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("", result.stdout)
        self.assertEqual([], asked)

    def test_a_marked_release_the_bucket_refuses_fails(self) -> None:
        # 403 is "missing" or "refused": for a marked release, both are errors.
        # This is also the next release after an upload that failed after
        # its marker: it stops until the files are in the bucket.
        url, _ = self.bucket(set())
        result = self.find("0.50.0", self.releases(("v0.49.0", self.marker("0.49.0"))), url)

        self.assertEqual(1, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn("0.49.0 is marked as an appliance release, but the bucket did not give its SHA256SUMS", result.stderr)

    def test_another_answer_of_the_bucket_stops(self) -> None:
        url, _ = self.bucket(set(), broken=True)
        result = self.find("0.50.0", self.releases(("v0.49.0", self.marker("0.49.0"))), url)

        self.assertEqual(1, result.returncode)
        self.assertIn("did not give its SHA256SUMS", result.stderr)

    def test_the_upload_job_writes_the_marker_the_finder_reads(self) -> None:
        build = (APPLIANCE.parent.parent / ".github" / "workflows" / "appliance-build.yml").read_text()
        self.assertEqual("meho-appliance-{version}-published.txt", previous.MARKER)
        self.assertIn('name="meho-appliance-${TAG#v}-published.txt"', build)
        # The marker comes before the bucket upload, so an upload that fails
        # after it blocks the next release (see the test above) instead of
        # letting it skip the update test.
        self.assertLess(
            build.index("- name: Mark the GitHub release as an appliance release"),
            build.index("- name: Upload the files to the release bucket"),
        )

    def test_wrong_usage_is_exit_2(self) -> None:
        self.assertEqual(2, self.find("latest", "", "http://x").returncode)

    def run_marker_step(self, assets: str, view_fails: bool = False) -> tuple[subprocess.CompletedProcess[str], list[str], Path]:
        """The marker step of appliance-build.yml's upload job, run with a
        stand-in gh."""
        build = (APPLIANCE.parent.parent / ".github" / "workflows" / "appliance-build.yml").read_text()
        step = build[build.index("- name: Mark the GitHub release as an appliance release"):
                     build.index("- name: Upload the files to the release bucket")]
        script = textwrap.dedent(step.split("run: |\n", 1)[1])
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "bin").mkdir()
        log = tmp / "log"
        log.write_text("")
        write_program(tmp / "bin" / "gh", """\
            echo "gh $*" >> "$LOG"
            case "$1 $2" in
                "release view") [[ -z $VIEW_FAILS ]] || exit 1; printf '%s\\n' $ASSETS ;;
                "release upload") cp "$4" "$RUNNER_TEMP/uploaded" ;;
                *) exit 3 ;;
            esac
            """)
        env = {
            **os.environ, "PATH": f"{tmp / 'bin'}:{os.environ['PATH']}", "LOG": str(log),
            "TAG": "v0.50.0", "RUNNER_TEMP": str(tmp), "GITHUB_REPOSITORY": "evoila/meho",
            "ASSETS": assets, "VIEW_FAILS": "1" if view_fails else "",
        }
        result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False, timeout=30)
        return result, log.read_text().splitlines(), tmp

    def test_the_marker_step_adds_a_missing_marker(self) -> None:
        result, log, tmp = self.run_marker_step("meho-linux-0.50.0-amd64.tar")

        self.assertEqual(0, result.returncode, result.stderr)
        upload = [line for line in log if line.startswith("gh release upload ")]
        self.assertEqual(1, len(upload))
        self.assertIn("meho-appliance-0.50.0-published.txt", upload[0])
        self.assertNotIn("--clobber", upload[0])
        self.assertIn("folder 0.50.0/", (tmp / "uploaded").read_text())

    def test_a_second_run_keeps_the_marker(self) -> None:
        # gh --clobber deletes the old file first: a failed upload after
        # that would leave no marker, and the next release would skip its
        # update test.
        result, log, _ = self.run_marker_step("meho-linux-0.50.0-amd64.tar meho-appliance-0.50.0-published.txt")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("already has the marker", result.stdout)
        self.assertFalse(any(line.startswith("gh release upload ") for line in log))

    def test_the_marker_step_stops_when_it_cannot_read_the_release(self) -> None:
        result, log, _ = self.run_marker_step("", view_fails=True)

        self.assertNotEqual(0, result.returncode)
        self.assertFalse(any(line.startswith("gh release upload ") for line in log))


@unittest.skipUnless(shutil.which("expect"), "expect is not installed")
class FirstLoginExpectTests(unittest.TestCase):
    """first-login.exp against a stand-in ssh that prints what Ubuntu 24.04's
    sshd and passwd print for an expired password."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="meho-expect-test-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        (self.tmp / "bin").mkdir()

    def run_exp(self, ssh_body: str) -> subprocess.CompletedProcess[str]:
        write_program(self.tmp / "bin" / "ssh", ssh_body)
        env = {
            **os.environ,
            "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}",
            "MEHO_ADMIN_OLD_PASSWORD": OLD_PASSWORD,
            "MEHO_ADMIN_NEW_PASSWORD": NEW_PASSWORD,
            "LOG": str(self.tmp / "log"),
        }
        return subprocess.run(
            [str(RELEASE / "first-login.exp"), "192.0.2.10", "/key", "/known_hosts"],
            env=env, capture_output=True, text=True, check=False, timeout=120,
        )

    EXPIRED = """\
        printf 'WARNING: Your password has expired.\\r\\nYou must change your password now and login again!\\r\\nChanging password for admin.\\r\\nCurrent password: '
        read -r old; echo "old=$old" >> "$LOG"
        """

    def test_changes_the_expired_password(self) -> None:
        result = self.run_exp(self.EXPIRED + """\
            printf 'New password: '; read -r a
            printf 'Retype new password: '; read -r b
            echo "new=$a again=$b" >> "$LOG"
            printf 'passwd: password updated successfully\\r\\nConnection to 192.0.2.10 closed.\\r\\n'
            """)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([f"old={OLD_PASSWORD}", f"new={NEW_PASSWORD} again={NEW_PASSWORD}"], (self.tmp / "log").read_text().splitlines())
        self.assertNotIn(NEW_PASSWORD, result.stdout + result.stderr)

    def test_a_wrong_old_password_is_exit_2(self) -> None:
        result = self.run_exp(self.EXPIRED + """\
            printf 'passwd: Authentication token manipulation error\\r\\n'
            """)
        self.assertEqual(2, result.returncode)
        self.assertIn("refused the old password", result.stderr)

    def test_a_weak_new_password_is_exit_2(self) -> None:
        result = self.run_exp(self.EXPIRED + """\
            printf 'New password: '; read -r a
            printf 'BAD PASSWORD: The password fails the dictionary check\\r\\nNew password: '; read -r a
            """)
        self.assertEqual(2, result.returncode)
        self.assertIn("BAD PASSWORD: The password fails the dictionary check", result.stderr)

    def test_a_password_that_is_not_expired_is_exit_2(self) -> None:
        result = self.run_exp("printf 'Welcome\\r\\nadmin@meho:~$ '; sleep 5\n")
        self.assertEqual(2, result.returncode)
        self.assertIn("the wizard password is not expired", result.stderr)

    def test_ssh_that_lets_nobody_in_yet_is_exit_1(self) -> None:
        for answer in ("admin@192.0.2.10: Permission denied (publickey).", "ssh: connect to host 192.0.2.10 port 22: Connection refused"):
            with self.subTest(answer=answer):
                result = self.run_exp(f"echo {answer!r}\nexit 255\n")
                self.assertEqual(1, result.returncode)
                self.assertIn("SSH does not let admin in yet", result.stderr)


if __name__ == "__main__":
    unittest.main()
