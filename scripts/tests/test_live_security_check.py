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
from pathlib import Path
from typing import Any
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/acceptance"))

import live_security_check as lsc

URL = "https://meho.example.test"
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
        "other tenant /api/v1/agent-budgets": {"status": 404, "headers": []},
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
            mock.patch.dict(os.environ, env if env is not None else ENV, clear=True),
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
        data = (
            json.loads(evidence.read_text(encoding="utf-8"))
            if evidence.exists()
            else None
        )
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
    def assert_fails(
        self, answers: dict[str, Any], check: str, name: str, *extra: str
    ) -> Run:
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
        self.assertIn(
            "faked header", self.assert_fails(answers, "forwarded", "/ui/").out
        )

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

    def test_forwarded_without_redirect(self) -> None:
        answers = good_answers()
        answers["http"]["spoof ui"] = {"status": 200, "headers": []}
        self.assert_fails(answers, "forwarded", "/ui/")

    def test_reader_reaches_admin_route(self) -> None:
        answers = good_answers()
        answers["http"]["reader /api/v1/agents/grants"] = {"status": 200, "headers": []}
        self.assert_fails(answers, "rbac", "/api/v1/agents/grants as reader")

    def test_anonymous_reaches_admin_route(self) -> None:
        answers = good_answers()
        answers["http"]["anonymous /api/v1/agent-budgets"] = {
            "status": 200,
            "headers": [],
        }
        self.assert_fails(answers, "rbac", "/api/v1/agent-budgets without a login")

    def test_admin_control_fails_so_refusals_prove_nothing(self) -> None:
        answers = good_answers()
        answers["http"]["admin /api/v1/agent-budgets"] = {"status": 404, "headers": []}
        result = self.assert_fails(answers, "rbac", "/api/v1/agent-budgets")
        self.assertIn("proves nothing", result.out)

    def test_admin_reads_second_tenant(self) -> None:
        answers = good_answers()
        answers["http"]["other tenant /api/v1/agent-budgets"] = {
            "status": 200,
            "headers": [],
        }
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
            mock.patch.dict(os.environ, env, clear=True),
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
        self.usage_error(
            ["--url", URL, "--form", "3"], {**ENV, "LSC_READER_TOKEN": ADMIN}
        )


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

    def test_live_tls_refused_connection_is_an_error(self) -> None:
        probe = lsc.LiveProbe("https://127.0.0.1:1", None)
        self.assertEqual(probe.tls("default")["outcome"], "error")

    def test_live_weak_group_this_library_lacks(self) -> None:
        probe = lsc.LiveProbe("https://127.0.0.1:1", None)
        self.assertEqual(probe.tls("weak:NO-SUCH-CIPHER")["outcome"], "client_cannot")


if __name__ == "__main__":
    unittest.main()
