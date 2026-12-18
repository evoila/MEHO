# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Test the live security check against recorded answers.

No install is contacted. Each test starts from the answers of an install
where every check passes, breaks one thing, and checks that the script
names it with ``[FAIL]`` and exit code 1.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/acceptance"))

import live_security_check as lsc

URL = "https://meho.example.test"
GRANTS, BUDGETS = lsc.ADMIN_ROUTES
ADMIN = "made-up-admin-token-7f3a9c"
READER = "made-up-reader-token-1b2d4e"
SESSION = "made-up-session-cookie-9e8d7c"
ENV = {
    "LSC_ADMIN_TOKEN": ADMIN,
    "LSC_READER_TOKEN": READER,
    "LSC_OTHER_TENANT": "second-tenant",
    "LSC_UI_SESSION": SESSION,
}

LOGIN_HEADERS = [
    [
        "location",
        "https://login.example.test/auth?redirect_uri=https%3A%2F%2Fmeho.example.test%2Fui%2Fauth%2Fcallback",
    ],
    ["content-security-policy", "frame-ancestors 'none'"],
    ["x-frame-options", "DENY"],
    ["strict-transport-security", "max-age=31536000"],
    ["set-cookie", "meho_login_abc=xyz; HttpOnly; Path=/; SameSite=lax; Secure"],
]


def good_answers() -> dict[str, Any]:
    """The answers of an install where every check passes."""
    http: dict[str, Any] = {
        "http_root": {
            "status": 308,
            "headers": [["location", "https://meho.example.test/"]],
        },
        "login_page": {"status": 302, "headers": LOGIN_HEADERS},
        "csrf_no_session": {
            "status": 302,
            "headers": [["location", "/ui/auth/login?return_to=/ui/"]],
        },
        "csrf_cross_site": {"status": 403, "headers": []},
        "csrf_no_token": {"status": 403, "headers": []},
        "metrics": {"status": 401, "headers": []},
        "metrics wrong token": {"status": 401, "headers": []},
        "ready": {
            "status": 200,
            "headers": [],
            "body": '{"status": "ready", "checks": {}}',
        },
        "spoof ui": {
            "status": 302,
            "headers": [["location", "/ui/auth/login?return_to=/ui/"]],
        },
        "spoof login": {"status": 302, "headers": LOGIN_HEADERS},
        f"other tenant {GRANTS}": {"status": 404, "headers": []},
        "version": {"status": 200, "headers": [], "body": '{"version": "0.51.1"}'},
    }
    for path in lsc.MUST_BE_ABSENT:
        http[f"absent {path}"] = {"status": 404, "headers": []}
    for path in lsc.ADMIN_ROUTES:
        http[f"admin {path}"] = {"status": 200, "headers": []}
        http[f"anonymous {path}"] = {"status": 401, "headers": []}
        http[f"reader {path}"] = {"status": 403, "headers": []}
    tls: dict[str, Any] = {
        "default": {
            "outcome": "accepted",
            "version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
        }
    }
    for variant in ("tls1.0", "tls1.1", *(f"weak:{g}" for g in lsc.WEAK_CIPHERS)):
        tls[variant] = {"outcome": "refused", "reason": "TLSV1_ALERT_PROTOCOL_VERSION"}
    return {
        "ports": {"80": "open", "443": "open"},
        "tls": tls,
        "http": http,
        "nuclei": {"exit_code": 0, "findings": []},
    }


class Run:
    def __init__(self, code: int, out: str, evidence: dict[str, Any] | None) -> None:
        self.code = code
        self.out = out
        self.evidence = evidence

    def line(self, check: str, name: str) -> str:
        for line in self.out.splitlines():
            if f" {check}" in line and f" {name}:" in line:
                return line
        raise AssertionError(f"no line for {check} {name} in:\n{self.out}")


def run(answers: dict[str, Any], *extra: str, env: dict[str, str] | None = None) -> Run:
    with tempfile.TemporaryDirectory() as tmp:
        replay = Path(tmp) / "answers.json"
        replay.write_text(json.dumps(answers), encoding="utf-8")
        evidence = Path(tmp) / "evidence.json"
        out = io.StringIO()
        with (
            unittest.mock.patch.dict(os.environ, env if env is not None else ENV, clear=True),
            contextlib.redirect_stdout(out),
        ):
            code = lsc.main(
                [
                    "--url",
                    URL,
                    "--form",
                    "2",
                    "--replay",
                    str(replay),
                    "--evidence",
                    str(evidence),
                    "--nuclei",
                    *extra,
                ]
            )
        data = json.loads(evidence.read_text(encoding="utf-8")) if evidence.exists() else None
        raw = evidence.read_text(encoding="utf-8") if evidence.exists() else ""
    return Run(code, out.getvalue() + raw, data)


class GoodInstallTest(unittest.TestCase):
    def test_every_check_passes_and_evidence_is_written(self) -> None:
        result = run(good_answers())
        self.assertEqual(result.code, 0, result.out)
        self.assertNotIn("[FAIL]", result.out)
        self.assertNotIn("[skip]", result.out)
        assert result.evidence is not None
        self.assertEqual(result.evidence["verdict"], "pass")
        self.assertEqual(result.evidence["form"], "2")
        self.assertEqual(result.evidence["counts"]["fail"], 0)

    def test_no_secret_in_output_or_evidence(self) -> None:
        answers = good_answers()
        # An install that echoes the token back must not put it in the output.
        answers["http"]["reader /api/v1/agent-budgets"] = {
            "status": 200,
            "headers": [],
            "body": READER,
        }
        answers["http"]["metrics"] = {
            "status": 200,
            "headers": [],
            "body": f"Bearer {ADMIN} {SESSION}",
        }
        answers["nuclei"] = {"error": f"failed with {ADMIN}"}
        result = run(answers)
        for secret in (ADMIN, READER, SESSION):
            self.assertNotIn(secret, result.out)


class FindsProblemsTest(unittest.TestCase):
    def assert_fails(self, answers: dict[str, Any], check: str, name: str, *extra: str) -> Run:
        result = run(answers, *extra)
        self.assertEqual(result.code, 1, result.out)
        self.assertIn("[FAIL]", result.line(check, name))
        assert result.evidence is not None
        self.assertEqual(result.evidence["verdict"], "fail")
        return result

    def test_opened_debug_route(self) -> None:
        answers = good_answers()
        # The RBAC test route was mounted: it answers 401 instead of 404.
        answers["http"]["absent /api/v1/rbac-test/admin"] = {
            "status": 401,
            "headers": [],
        }
        self.assertIn(
            "must not be there",
            self.assert_fails(answers, "lockdown", "/api/v1/rbac-test/admin").out,
        )

    def test_api_docs_turned_on(self) -> None:
        answers = good_answers()
        answers["http"]["absent /docs"] = {"status": 200, "headers": []}
        self.assert_fails(answers, "lockdown", "/docs")

    def test_missing_frame_header(self) -> None:
        answers = good_answers()
        answers["http"]["login_page"]["headers"] = [
            h for h in LOGIN_HEADERS if h[0] != "x-frame-options"
        ]
        self.assertIn(
            "missing",
            self.assert_fails(answers, "headers", "X-Frame-Options").line(
                "headers", "X-Frame-Options"
            ),
        )

    def test_missing_or_short_hsts(self) -> None:
        for value in (None, "max-age=300", "max-age=abc"):
            answers = good_answers()
            headers = [h for h in LOGIN_HEADERS if h[0] != "strict-transport-security"]
            if value:
                headers.append(["strict-transport-security", value])
            answers["http"]["login_page"]["headers"] = headers
            with self.subTest(value=value):
                self.assert_fails(answers, "headers", "Strict-Transport-Security")

    def test_unexpected_open_port(self) -> None:
        answers = good_answers()
        answers["ports"]["8080"] = "open"
        self.assert_fails(answers, "ports", "8080")

    def test_port_without_clear_answer_fails(self) -> None:
        answers = good_answers()
        answers["ports"]["22"] = "unknown"
        self.assert_fails(answers, "ports", "22", "--allow-port", "22")

    def test_console_port_closed(self) -> None:
        answers = good_answers()
        answers["ports"]["443"] = "closed"
        self.assert_fails(answers, "ports", "443")

    def test_port_80_serves_instead_of_redirecting(self) -> None:
        answers = good_answers()
        answers["http"]["http_root"] = {"status": 200, "headers": []}
        self.assert_fails(answers, "ports", "80 redirects to https")

    def test_port_80_redirects_somewhere_else(self) -> None:
        for location in (
            "https://meho.example.test.evil.test/",
            "https://meho.example.testevil.test/",
            "https://user@meho.example.test/",
            "https://user:pw@meho.example.test/",
            "https://meho.example.test:8443/",
            "http://meho.example.test/",
            "//meho.example.test/",
            "https://[bad/",
            "",
        ):
            answers = good_answers()
            answers["http"]["http_root"]["headers"] = [["location", location]]
            with self.subTest(location=location):
                self.assert_fails(answers, "ports", "80 redirects to https")

    def test_old_tls_or_weak_cipher_accepted(self) -> None:
        for variant in ("tls1.0", "weak:RC4"):
            answers = good_answers()
            answers["tls"][variant] = {
                "outcome": "accepted",
                "version": "TLSv1",
                "cipher": "RC4-SHA",
            }
            with self.subTest(variant=variant):
                self.assert_fails(answers, "tls", variant)

    def test_bad_certificate_or_no_answer(self) -> None:
        for answer in (
            {"outcome": "cert_error", "reason": "self-signed"},
            {"outcome": "accepted", "version": "TLSv1.1"},
            {"outcome": "error", "reason": "timed out"},
        ):
            answers = good_answers()
            answers["tls"]["default"] = answer
            with self.subTest(answer=answer):
                self.assert_fails(answers, "tls", "default handshake")

    def test_cookie_without_flags(self) -> None:
        answers = good_answers()
        answers["http"]["login_page"]["headers"] = [
            *[h for h in LOGIN_HEADERS if h[0] != "set-cookie"],
            ["set-cookie", "meho_login_abc=xyz; Path=/; SameSite=lax"],
        ]
        line = self.assert_fails(answers, "cookies", "meho_login_abc").line(
            "cookies", "meho_login_abc"
        )
        self.assertIn("secure, httponly", line)

    def test_cookie_samesite_none_or_empty(self) -> None:
        for flag in ("SameSite=None", "SameSite=", "SameSite"):
            answers = good_answers()
            answers["http"]["login_page"]["headers"] = [
                *[h for h in LOGIN_HEADERS if h[0] != "set-cookie"],
                ["set-cookie", f"meho_login_abc=xyz; HttpOnly; Path=/; {flag}; Secure"],
            ]
            with self.subTest(flag=flag):
                line = self.assert_fails(answers, "cookies", "meho_login_abc").line(
                    "cookies", "meho_login_abc"
                )
                self.assertIn("SameSite=Lax or Strict", line)

    def test_login_page_without_cookies(self) -> None:
        answers = good_answers()
        answers["http"]["login_page"]["headers"] = [
            h for h in LOGIN_HEADERS if h[0] != "set-cookie"
        ]
        self.assert_fails(answers, "cookies", "login page cookies")

    def test_csrf_write_goes_through(self) -> None:
        for key, name in (
            ("csrf_cross_site", "write from another site"),
            ("csrf_no_token", "write without its token"),
            ("csrf_no_session", "write without a session"),
        ):
            answers = good_answers()
            answers["http"][key] = {"status": 404, "headers": []}
            with self.subTest(key=key):
                self.assert_fails(answers, "csrf", name)

    def test_metrics_open(self) -> None:
        answers = good_answers()
        answers["http"]["metrics wrong token"] = {"status": 200, "headers": []}
        self.assert_fails(answers, "lockdown", "/metrics wrong token")

    def test_ready_shows_features_or_bad_body(self) -> None:
        for body in ('{"status": "ready", "features": {}}', "not json", "[]", ""):
            answers = good_answers()
            answers["http"]["ready"]["body"] = body
            with self.subTest(body=body):
                self.assert_fails(answers, "lockdown", "/ready")

    def test_spoofed_forwarded_host_in_redirect(self) -> None:
        answers = good_answers()
        answers["http"]["spoof ui"] = {
            "status": 302,
            "headers": [["location", f"http://{lsc.SPOOF_HOST}/ui/auth/login"]],
        }
        self.assertIn("faked header", self.assert_fails(answers, "forwarded", "/ui/").out)

    def test_spoofed_host_url_encoded_in_redirect_uri(self) -> None:
        answers = good_answers()
        answers["http"]["spoof login"] = {
            "status": 302,
            "headers": [
                [
                    "location",
                    "https://login.example.test/auth?redirect_uri=https%3A%2F%2Fspoofed.example.test%2Fcb",
                ]
            ],
        }
        self.assert_fails(answers, "forwarded", "/ui/auth/login")

    def test_forwarded_http_scheme_encoded_twice(self) -> None:
        answers = good_answers()
        answers["http"]["spoof login"] = {
            "status": 302,
            "headers": [
                [
                    "location",
                    "https://login.example.test/auth?redirect_uri=HTTP%253A%252F%252Fmeho.example.test%252Fcb",
                ]
            ],
        }
        self.assert_fails(answers, "forwarded", "/ui/auth/login")

    def test_forwarded_without_redirect(self) -> None:
        for answer in (
            {"status": 200, "headers": []},
            {"status": 302, "headers": []},
            {"status": 302, "headers": [["location", ""]]},
        ):
            answers = good_answers()
            answers["http"]["spoof ui"] = answer
            with self.subTest(answer=answer):
                self.assert_fails(answers, "forwarded", "/ui/")

    def test_reader_reaches_admin_route(self) -> None:
        answers = good_answers()
        answers["http"][f"reader {GRANTS}"] = {"status": 200, "headers": []}
        self.assert_fails(answers, "rbac", f"{GRANTS} as reader")

    def test_anonymous_reaches_admin_route(self) -> None:
        answers = good_answers()
        answers["http"][f"anonymous {BUDGETS}"] = {"status": 200, "headers": []}
        self.assert_fails(answers, "rbac", f"{BUDGETS} without a login")

    def test_admin_control_fails_so_refusals_prove_nothing(self) -> None:
        for status in (404, 403, 422):
            answers = good_answers()
            answers["http"][f"admin {BUDGETS}"] = {"status": status, "headers": []}
            with self.subTest(status=status):
                result = self.assert_fails(answers, "rbac", BUDGETS)
                self.assertIn("proves nothing", result.out)

    def test_second_tenant_check_needs_the_admin_control(self) -> None:
        # The admin's own call fails, so a 404 for the second tenant proves
        # nothing and must not pass.
        answers = good_answers()
        answers["http"][f"admin {GRANTS}"] = {"status": 403, "headers": []}
        name = "admin picks a tenant it is not a member of"
        result = self.assert_fails(answers, "rbac", name)
        self.assertIn("proves nothing", result.line("rbac", name))

    def test_admin_reads_second_tenant(self) -> None:
        answers = good_answers()
        answers["http"][f"other tenant {GRANTS}"] = {"status": 200, "headers": []}
        self.assert_fails(answers, "rbac", "admin picks a tenant it is not a member of")

    def test_nuclei_finding_or_error(self) -> None:
        finding = {
            "template-id": "exposed-debug",
            "info": {"severity": "high"},
            "matched-at": URL + "/debug",
        }
        for answer, name in (
            ({"exit_code": 0, "findings": [finding]}, "exposed-debug"),
            ({"error": "nuclei is not on PATH"}, "scan"),
            ({"exit_code": 2, "findings": []}, "scan"),
        ):
            answers = good_answers()
            answers["nuclei"] = answer
            with self.subTest(answer=answer):
                self.assert_fails(answers, "nuclei", name)

    def test_missing_answer_fails_closed(self) -> None:
        answers = good_answers()
        del answers["http"]["metrics"]
        del answers["tls"]["tls1.1"]
        result = self.assert_fails(answers, "lockdown", "/metrics")
        self.assertIn("[FAIL]", result.line("tls", "tls1.1"))


class SkipTest(unittest.TestCase):
    def test_missing_inputs_skip_but_do_not_pass(self) -> None:
        result = run(good_answers(), env={})
        self.assertEqual(result.code, 0, result.out)
        self.assertIn("[skip]", result.line("rbac", "role checks"))
        self.assertIn("[skip]", result.line("csrf", "write from another site"))
        assert result.evidence is not None
        self.assertGreater(result.evidence["counts"]["skip"], 0)

    def test_tls_probe_this_machine_cannot_make(self) -> None:
        answers = good_answers()
        answers["tls"]["tls1.0"] = {
            "outcome": "client_cannot",
            "reason": "NO_PROTOCOLS_AVAILABLE",
        }
        result = run(answers)
        self.assertEqual(result.code, 0, result.out)
        self.assertIn("[skip]", result.line("tls", "tls1.0"))

    def test_allowed_port_passes(self) -> None:
        answers = good_answers()
        answers["ports"]["22"] = "open"
        self.assertEqual(run(answers, "--allow-port", "22").code, 0)
        self.assertEqual(run(answers).code, 1)


class UsageTest(unittest.TestCase):
    def usage_error(self, argv: list[str], env: dict[str, str]) -> None:
        with (
            unittest.mock.patch.dict(os.environ, env, clear=True),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as raised,
        ):
            lsc.main(argv)
        self.assertEqual(raised.exception.code, 2)

    def test_bad_url(self) -> None:
        for url in (
            "http://meho.example.test",
            "https://",
            "https://meho.example.test/ui",
            "",
        ):
            with self.subTest(url=url):
                self.usage_error(["--url", url, "--form", "2"], ENV)

    def test_bad_form(self) -> None:
        self.usage_error(["--url", URL, "--form", "1"], ENV)

    def test_same_login_for_admin_and_reader(self) -> None:
        self.usage_error(["--url", URL, "--form", "3"], {**ENV, "LSC_READER_TOKEN": ADMIN})


class ProbeTest(unittest.TestCase):
    def test_replay_without_answer_is_an_error(self) -> None:
        probe = lsc.ReplayProbe({})
        self.assertIn("error", probe.http("x", "GET", "/", {}))
        self.assertEqual(probe.tls("default")["outcome"], "error")
        self.assertIn("error", probe.nuclei(URL))

    def test_live_port_state_on_closed_local_port(self) -> None:
        probe = lsc.LiveProbe("https://127.0.0.1:1", None)
        self.assertEqual(probe.port_state(1), "closed")

    def test_live_port_state_without_dns(self) -> None:
        probe = lsc.LiveProbe("https://no-such-host.invalid", None)
        self.assertEqual(probe.port_state(443), "unknown")

    def test_live_context_never_offers_old_tls(self) -> None:
        context = lsc.LiveProbe(URL, None)._context()
        self.assertEqual(context.minimum_version, lsc.ssl.TLSVersion.TLSv1_2)
        self.assertTrue(context.check_hostname)

    def test_live_tls_refused_connection_is_an_error(self) -> None:
        probe = lsc.LiveProbe("https://127.0.0.1:1", None)
        self.assertEqual(probe.tls("default")["outcome"], "error")

    def test_live_weak_group_this_library_lacks(self) -> None:
        probe = lsc.LiveProbe("https://127.0.0.1:1", None)
        self.assertEqual(probe.tls("weak:NO-SUCH-CIPHER")["outcome"], "client_cannot")

    def test_live_old_tls_on_refused_connection_is_an_error(self) -> None:
        probe = lsc.LiveProbe("https://127.0.0.1:1", None)
        self.assertEqual(probe.tls("tls1.0")["outcome"], "error")

    def test_old_tls_without_openssl_is_a_skip(self) -> None:
        probe = lsc.LiveProbe("https://127.0.0.1:1", None)
        with unittest.mock.patch.object(lsc.shutil, "which", return_value=None):
            self.assertEqual(probe.tls("tls1.1")["outcome"], "client_cannot")


class ParseSClientTest(unittest.TestCase):
    """Real ``openssl s_client -brief`` output, as OpenSSL 3.0 prints it."""

    def test_handshake(self) -> None:
        out = (
            "CONNECTION ESTABLISHED\nProtocol version: TLSv1\n"
            "Ciphersuite: ECDHE-RSA-AES128-SHA\nPeer certificate: CN = x\n"
        )
        self.assertEqual(
            lsc.parse_s_client(out),
            {
                "outcome": "accepted",
                "version": "TLSv1",
                "cipher": "ECDHE-RSA-AES128-SHA",
            },
        )

    def test_refusals(self) -> None:
        for out in (
            "4057:error:0A000410:SSL routines:ssl3_read_bytes:"
            "sslv3 alert handshake failure:x.c:1599:SSL alert number 40",
            "4057:error:0A00042E:SSL routines:ssl3_read_bytes:"
            "tlsv1 alert protocol version:x.c:1599:SSL alert number 70",
            "4057:error:0A000102:SSL routines::unsupported protocol:x.c:1:",
        ):
            with self.subTest(out=out):
                self.assertEqual(lsc.parse_s_client(out)["outcome"], "refused")

    def test_client_cannot(self) -> None:
        for out in (
            "4057:error:0A0000BF:SSL routines:tls_setup_handshake:no protocols available:x.c:104:",
            "Call to SSL_CONF_cmd(-cipher, RC4:@SECLEVEL=0) failed\n"
            "4057:error:0A0000B9:SSL routines:SSL_CTX_set_cipher_list:"
            "no cipher match:x.c:2779:",
        ):
            with self.subTest(out=out):
                self.assertEqual(lsc.parse_s_client(out)["outcome"], "client_cannot")

    def test_anything_else_is_an_error(self) -> None:
        for out in (
            "",
            "4067:error:8000006F:system library:BIO_connect:"
            "Connection refused:x.c:114:\nconnect:errno=111",
            "something new",
        ):
            with self.subTest(out=out):
                self.assertEqual(lsc.parse_s_client(out)["outcome"], "error")


if __name__ == "__main__":
    unittest.main()
