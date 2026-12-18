#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Probe a running MEHO install from outside, the way an attacker would.

Run it against a release candidate on a test install of form 2 (Linux
server) or form 3 (your Kubernetes). It checks, from the network:

* ports: only 80 and 443 answer (more with ``--allow-port``);
* port 80 answers only with a redirect to https;
* TLS: TLS 1.0, TLS 1.1 and weak ciphers are refused, and the default
  handshake is TLS 1.2 or newer with a certificate that checks out;
* headers: the console sends the frame headers and the proxy sends HSTS;
* cookies: every cookie of the login page is Secure, HttpOnly and SameSite;
* CSRF: a console write from another site, or without its token, is refused;
* lockdown: ``/docs``, ``/redoc``, ``/openapi.json`` and the RBAC test
  routes are not there, ``/metrics`` needs its token, and ``/ready`` shows
  its feature list only to that token;
* forwarded headers: a fake ``X-Forwarded-Host`` or ``-Proto`` never shows
  up in a redirect;
* RBAC: a reader is refused on tenant-admin routes, a request without a
  login is refused, and a login cannot pick a tenant it is not a member of.
  The tenant admin's own call must answer 200 first, so a refusal proves
  the rule and not a missing route;
* nuclei (with ``--nuclei``): no finding of medium or higher.

Every check prints ``[ok]``, ``[FAIL]`` or ``[skip]``. A probe that gets no
clear answer (timeout, reset, a body that is not JSON) is ``[FAIL]``, never
``[ok]``. ``[skip]`` is only for a check whose input was not given, or a TLS
probe this machine's TLS library cannot make; it is listed in the evidence.

Exit code 0: no ``[FAIL]``. 1: at least one ``[FAIL]``. 2: usage error.

Logins come from the environment, never from flags, and never show up in
the output or the evidence file:

* ``LSC_ADMIN_TOKEN``: a tenant admin of the tenant under test (not a
  platform admin, who counts as tenant admin in every tenant).
* ``LSC_READER_TOKEN``: a reader of the same tenant.
* ``LSC_OTHER_TENANT``: the name of a second tenant the admin is not a
  member of.
* ``LSC_UI_SESSION`` (optional): the value of a signed-in console session
  cookie. Without it the CSRF checks only prove that a write without a
  session is refused.

How to run it: docs/acceptance/live-security-check.md.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

# The ports a scan tries. Ports 80 and 443 are the ones a test install
# should answer on; the rest are ports a debug or admin service often uses.
# fmt: off
SCAN_PORTS = (
    21, 22, 23, 25, 53, 80, 111, 443, 2375, 2376, 2379, 2380, 3000, 3306,
    5000, 5432, 5601, 6379, 6443, 8000, 8001, 8080, 8200, 8443, 8888, 9000,
    9090, 9093, 9100, 9200, 9345, 10250, 10255, 10256, 30000, 32000,
)
# fmt: on
EXPECTED_OPEN = frozenset({80, 443})

# Cipher groups that must never be agreed. Each runs as its own handshake.
WEAK_CIPHERS = ("aNULL", "eNULL", "EXPORT", "RC4", "DES", "3DES", "MD5")

# Routes that a debug build or a wrong setting would open.
MUST_BE_ABSENT = (
    "/docs",
    "/redoc",
    "/openapi.json",
    "/api/v1/rbac-test/admin",
    "/api/v1/rbac-test/operator",
)

# GET routes that only a tenant admin may read. The budgets route needs a
# principal to show; a made-up one answers 200 with empty caps.
ADMIN_ROUTES = (
    "/api/v1/agents/grants",
    "/api/v1/agent-budgets?principal_sub=meho-security-check",
)

# A path under /ui/ that no route serves: a write to it changes nothing,
# but the CSRF check runs before the routes do.
CSRF_PROBE_PATH = "/ui/meho-security-check"

SPOOF_HOST = "spoofed.example.test"
SPOOF_HEADERS = {
    "X-Forwarded-Host": SPOOF_HOST,
    "X-Forwarded-Proto": "http",
    "X-Forwarded-For": "203.0.113.7",
    "Forwarded": f"for=203.0.113.7;host={SPOOF_HOST};proto=http",
}

REDIRECTS = frozenset({301, 302, 303, 307, 308})
TIMEOUT = 8.0


@dataclass
class Result:
    check: str
    name: str
    status: str  # "ok", "fail" or "skip"
    detail: str


# --------------------------------------------------------------- probes ---


class LiveProbe:
    """Makes the real network calls. Every method returns a plain dict."""

    def __init__(self, url: str, cacert: str | None) -> None:
        parsed = urllib.parse.urlsplit(url)
        self.host = parsed.hostname or ""
        self.port = parsed.port or 443
        self.cacert = cacert

    def port_state(self, port: int) -> str:
        """Return "open", "closed" or "unknown"."""
        try:
            with socket.create_connection((self.host, port), timeout=2.0):
                return "open"
        except (ConnectionRefusedError, TimeoutError):
            return "closed"
        except OSError:
            # DNS failure, no route, ...: the scan cannot tell.
            return "unknown"

    def _context(self) -> ssl.SSLContext:
        """Python's own TLS setup: checks the certificate, never offers below TLS 1.2."""
        context = ssl.create_default_context(cafile=self.cacert)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def tls(self, variant: str) -> dict[str, Any]:
        """Try one handshake. ``variant`` is "default", "tls1.0", "tls1.1" or "weak:<group>"."""
        if variant != "default":
            return self._openssl(variant)
        try:
            with (
                socket.create_connection((self.host, self.port), timeout=TIMEOUT) as raw,
                self._context().wrap_socket(
                    raw, server_hostname=self.host
                ) as tls,
            ):
                return {
                    "outcome": "accepted",
                    "version": tls.version(),
                    "cipher": (tls.cipher() or ("",))[0],
                }
        except ssl.SSLCertVerificationError as exc:
            return {"outcome": "cert_error", "reason": exc.verify_message or str(exc)}
        except ssl.SSLError as exc:
            return {"outcome": "refused", "reason": exc.reason or str(exc)}
        except OSError as exc:
            return {"outcome": "error", "reason": f"{type(exc).__name__}: {exc}"}

    def _openssl(self, variant: str) -> dict[str, Any]:
        """Offer an old TLS version or a weak cipher group with ``openssl s_client``.

        Python's own TLS setup stays at its safe defaults; the old offers go
        through the openssl tool, which can still make them.
        """
        binary = shutil.which("openssl")
        if binary is None:
            return {"outcome": "client_cannot", "reason": "openssl is not on PATH"}
        if variant in ("tls1.0", "tls1.1"):
            offer = ["-tls1" if variant == "tls1.0" else "-tls1_1"]
            offer += ["-cipher", "ALL:@SECLEVEL=0"]
        else:
            offer = ["-tls1_2", "-cipher", variant.removeprefix("weak:") + ":@SECLEVEL=0"]
        cmd = [
            binary,
            "s_client",
            "-brief",
            "-connect",
            f"{self.host}:{self.port}",
            "-servername",
            self.host,
            *offer,
        ]
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"outcome": "error", "reason": "openssl got no answer in time"}
        return parse_s_client(proc.stdout + proc.stderr)

    def http(
        self,
        key: str,
        method: str,
        path: str,
        headers: dict[str, str],
        *,
        plain: bool = False,
    ) -> dict[str, Any]:
        """Send one request, follow no redirect. ``key`` names it in the evidence."""
        del key
        if plain:
            conn: http.client.HTTPConnection = http.client.HTTPConnection(
                self.host, 80, timeout=TIMEOUT
            )
        else:
            conn = http.client.HTTPSConnection(
                self.host,
                self.port,
                timeout=TIMEOUT,
                context=self._context(),
            )
        try:
            body = b"" if method in ("POST", "PUT", "PATCH", "DELETE") else None
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            return {
                "status": resp.status,
                "headers": [[k.lower(), v] for k, v in resp.getheaders()],
                "body": resp.read(8192).decode("utf-8", "replace"),
            }
        except (OSError, http.client.HTTPException) as exc:
            return {"error": f"{type(exc).__name__}: {exc}"}
        finally:
            conn.close()

    def nuclei(self, url: str) -> dict[str, Any]:
        binary = shutil.which("nuclei")
        if binary is None:
            return {"error": "nuclei is not on PATH"}
        cmd = [
            binary,
            "-u",
            url,
            "-jsonl",
            "-silent",
            "-disable-update-check",
            "-severity",
            "medium,high,critical",
            "-tags",
            "misconfig,exposure,debug,default-login",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, check=False)
        except subprocess.TimeoutExpired:
            return {"error": "nuclei ran longer than 30 minutes"}
        findings = []
        for line in proc.stdout.splitlines():
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                return {"error": "nuclei wrote a line that is not JSON"}
        return {"exit_code": proc.returncode, "findings": findings}


def parse_s_client(output: str) -> dict[str, Any]:
    """Read the outcome of one ``openssl s_client -brief`` run.

    Anything that is not a clear handshake or a clear refusal is an error,
    so the check fails instead of passing.
    """
    text = output.lower()
    if "connection established" in text:
        fields = {}
        for line in output.splitlines():
            name, _, value = line.partition(":")
            fields[name.strip().lower()] = value.strip()
        return {
            "outcome": "accepted",
            "version": fields.get("protocol version", "?"),
            "cipher": fields.get("ciphersuite", "?"),
        }
    for reason in ("no protocols available", "no cipher match"):
        if reason in text:
            return {"outcome": "client_cannot", "reason": reason}
    for reason in (
        "handshake failure",
        "protocol version",
        "unsupported protocol",
        "no shared cipher",
        "insufficient security",
        "wrong version number",
    ):
        if reason in text:
            return {"outcome": "refused", "reason": reason}
    last = output.strip().splitlines()[-1:] or ["no output"]
    return {"outcome": "error", "reason": last[0][:200]}


class ReplayProbe:
    """Answers every probe from a file of recorded answers (for the tests).

    A probe that the file does not answer gets an error, so a missing answer
    fails its check instead of passing it.
    """

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers

    def port_state(self, port: int) -> str:
        return str(self.answers.get("ports", {}).get(str(port), "closed"))

    def tls(self, variant: str) -> dict[str, Any]:
        return dict(
            self.answers.get("tls", {}).get(variant, {"outcome": "error", "reason": "no answer"})
        )

    def http(
        self,
        key: str,
        method: str,
        path: str,
        headers: dict[str, str],
        *,
        plain: bool = False,
    ) -> dict[str, Any]:
        del method, path, headers, plain
        return dict(self.answers.get("http", {}).get(key, {"error": "no recorded answer"}))

    def nuclei(self, url: str) -> dict[str, Any]:
        del url
        return dict(self.answers.get("nuclei", {"error": "no recorded answer"}))


# --------------------------------------------------------------- checks ---


def _header(answer: dict[str, Any], name: str) -> list[str]:
    return [v for k, v in answer.get("headers", []) if k == name.lower()]


def _said(answer: dict[str, Any]) -> str:
    if "error" in answer:
        return f"no answer ({answer['error']})"
    return f"HTTP {answer.get('status')}"


class Suite:
    def __init__(
        self,
        probe: LiveProbe | ReplayProbe,
        url: str,
        *,
        allow_ports: Iterable[int],
        tokens: dict[str, str],
        other_tenant: str,
        run_nuclei: bool,
    ) -> None:
        self.probe = probe
        self.url = url.rstrip("/")
        self.host = urllib.parse.urlsplit(url).hostname or ""
        self.port = urllib.parse.urlsplit(url).port or 443
        self.allowed = EXPECTED_OPEN | frozenset(allow_ports)
        self.tokens = tokens
        self.other_tenant = other_tenant
        self.run_nuclei = run_nuclei
        self.results: list[Result] = []
        self.admin_ok: set[str] = set()

    def add(self, check: str, name: str, ok: bool, detail: str) -> None:
        self.results.append(Result(check, name, "ok" if ok else "fail", detail))

    def skip(self, check: str, name: str, detail: str) -> None:
        self.results.append(Result(check, name, "skip", detail))

    def get(
        self,
        key: str,
        path: str,
        who: str | None = None,
        extra: dict[str, str] | None = None,
        method: str = "GET",
        plain: bool = False,
    ) -> dict[str, Any]:
        headers = dict(extra or {})
        if who is not None:
            headers["Authorization"] = f"Bearer {self.tokens[who]}"
        return self.probe.http(key, method, path, headers, plain=plain)

    def run(self) -> list[Result]:
        steps: list[Callable[[], None]] = [
            self.ports,
            self.http_redirect,
            self.tls,
            self.headers,
            self.cookies,
            self.csrf,
            self.lockdown,
            self.forwarded,
            self.rbac,
            self.nuclei,
        ]
        for step in steps:
            step()
        return self.results

    def ports(self) -> None:
        for port in SCAN_PORTS:
            state = self.probe.port_state(port)
            if state == "unknown":
                self.add("ports", str(port), False, "the scan got no clear answer")
            elif state == "open" and port not in self.allowed:
                self.add("ports", str(port), False, "open, but only 80 and 443 should answer")
            elif state == "closed" and port == 443:
                self.add("ports", str(port), False, "closed: the console port must answer")
            else:
                self.add("ports", str(port), True, state)

    def _goes_home(self, location: str) -> bool:
        """True when ``location`` is an https address of the console itself."""
        try:
            target = urllib.parse.urlsplit(location)
            port = target.port or 443
        except ValueError:
            return False
        return (
            target.scheme == "https"
            and target.hostname == self.host.lower()
            and target.username is None
            and target.password is None
            and port == self.port
        )

    def http_redirect(self) -> None:
        answer = self.get("http_root", "/", plain=True)
        location = (_header(answer, "location") or [""])[0]
        ok = answer.get("status") in REDIRECTS and self._goes_home(location)
        self.add(
            "ports",
            "80 redirects to https",
            ok,
            f"{_said(answer)} to {location or 'nowhere'}",
        )

    def tls(self) -> None:
        default = self.probe.tls("default")
        ok = default.get("outcome") == "accepted" and default.get("version") in (
            "TLSv1.2",
            "TLSv1.3",
        )
        self.add(
            "tls",
            "default handshake",
            ok,
            f"{default.get('outcome')} "
            f"{default.get('version') or default.get('reason', '')}".strip(),
        )
        for variant in (
            "tls1.0",
            "tls1.1",
            *(f"weak:{group}" for group in WEAK_CIPHERS),
        ):
            answer = self.probe.tls(variant)
            outcome = answer.get("outcome")
            if outcome == "client_cannot":
                self.skip(
                    "tls",
                    variant,
                    f"this machine's TLS library cannot offer it ({answer.get('reason')})",
                )
            elif outcome == "refused":
                self.add("tls", variant, True, f"refused ({answer.get('reason')})")
            elif outcome == "accepted":
                self.add(
                    "tls",
                    variant,
                    False,
                    f"accepted: {answer.get('version')} {answer.get('cipher')}",
                )
            else:
                self.add("tls", variant, False, f"no clear answer ({answer.get('reason')})")

    def headers(self) -> None:
        answer = self.get("login_page", "/ui/auth/login")
        if "error" in answer:
            self.add("headers", "login page", False, _said(answer))
            return
        csp = " ".join(_header(answer, "content-security-policy"))
        self.add(
            "headers",
            "Content-Security-Policy",
            "frame-ancestors 'none'" in csp,
            csp or "missing",
        )
        xfo = _header(answer, "x-frame-options")
        self.add(
            "headers",
            "X-Frame-Options",
            [v.upper() for v in xfo] == ["DENY"],
            ", ".join(xfo) or "missing",
        )
        hsts = " ".join(_header(answer, "strict-transport-security"))
        max_age = 0
        for part in hsts.split(";"):
            name, _, value = part.strip().partition("=")
            if name.lower() == "max-age" and value.strip().isdigit():
                max_age = int(value.strip())
        self.add(
            "headers",
            "Strict-Transport-Security",
            max_age >= 15552000,
            hsts or "missing: set it on the proxy (docs-site/install/tls-ingress.md)",
        )

    def cookies(self) -> None:
        answer = self.get("login_page", "/ui/auth/login")
        cookies = _header(answer, "set-cookie")
        if "error" in answer or not cookies:
            self.add(
                "cookies",
                "login page cookies",
                False,
                _said(answer) + ("" if cookies else ", and it set no cookie to check"),
            )
            return
        for cookie in cookies:
            name = cookie.split("=", 1)[0].strip()
            flags = {}
            for part in cookie.split(";")[1:]:
                key, _, value = part.strip().partition("=")
                flags[key.strip().lower()] = value.strip().lower()
            missing = [flag for flag in ("secure", "httponly") if flag not in flags]
            if flags.get("samesite") not in ("lax", "strict"):
                missing.append("SameSite=Lax or Strict")
            self.add(
                "cookies",
                name,
                not missing,
                "missing " + ", ".join(missing)
                if missing
                else f"Secure, HttpOnly, SameSite={flags['samesite']}",
            )

    def csrf(self) -> None:
        cross = {"Sec-Fetch-Site": "cross-site", "Origin": f"https://{SPOOF_HOST}"}
        answer = self.get("csrf_no_session", CSRF_PROBE_PATH, extra=cross, method="POST")
        status = answer.get("status")
        location = (_header(answer, "location") or [""])[0]
        refused = status in (401, 403) or (status in REDIRECTS and "/ui/auth/login" in location)
        self.add("csrf", "write without a session", refused, _said(answer))
        session = self.tokens.get("session", "")
        if not session:
            for name in ("write from another site", "write without its token"):
                self.skip("csrf", name, "LSC_UI_SESSION is not set")
            return
        cookie = {"Cookie": f"__Host-meho_session={session}"}
        for key, name, extra in (
            ("csrf_cross_site", "write from another site", {**cookie, **cross}),
            (
                "csrf_no_token",
                "write without its token",
                {**cookie, "Sec-Fetch-Site": "same-origin"},
            ),
        ):
            answer = self.get(key, CSRF_PROBE_PATH, extra=extra, method="POST")
            self.add("csrf", name, answer.get("status") == 403, _said(answer))

    def lockdown(self) -> None:
        for path in MUST_BE_ABSENT:
            answer = self.get(f"absent {path}", path)
            self.add(
                "lockdown",
                path,
                answer.get("status") == 404,
                _said(answer)
                + (
                    ": it must not be there"
                    if answer.get("status") in range(200, 500) and answer.get("status") != 404
                    else ""
                ),
            )
        for key, extra in (
            ("metrics", {}),
            ("metrics wrong token", {"Authorization": "Bearer not-the-token"}),
        ):
            answer = self.get(key, "/metrics", extra=extra)
            self.add(
                "lockdown",
                key.replace("metrics", "/metrics", 1),
                answer.get("status") == 401,
                _said(answer),
            )
        answer = self.get("ready", "/ready")
        try:
            body = json.loads(answer.get("body", ""))
        except json.JSONDecodeError:
            body = None
        if not isinstance(body, dict) or answer.get("status") not in (200, 503):
            self.add(
                "lockdown",
                "/ready",
                False,
                f"{_said(answer)}, body is not a JSON object",
            )
        else:
            self.add(
                "lockdown",
                "/ready",
                "features" not in body,
                "shows features without the token" if "features" in body else "no features block",
            )

    def forwarded(self) -> None:
        for key, path in (("spoof ui", "/ui/"), ("spoof login", "/ui/auth/login")):
            answer = self.get(key, path, extra=SPOOF_HEADERS)
            raw = (_header(answer, "location") or [""])[0]
            if "error" in answer or answer.get("status") not in REDIRECTS or not raw:
                self.add(
                    "forwarded",
                    path,
                    False,
                    f"{_said(answer)}, expected a redirect to check",
                )
                continue
            # Decode twice: a redirect_uri inside the query is encoded once more.
            location = urllib.parse.unquote(urllib.parse.unquote(raw)).lower()
            leaked = SPOOF_HOST in location or "http://" in location
            self.add(
                "forwarded",
                path,
                not leaked,
                f"the redirect took the faked header: {location}"
                if leaked
                else "redirect ignores the faked headers",
            )

    def rbac(self) -> None:
        if not (self.tokens.get("admin") and self.tokens.get("reader")):
            self.skip("rbac", "role checks", "LSC_ADMIN_TOKEN and LSC_READER_TOKEN are needed")
            return
        for path in ADMIN_ROUTES:
            control = self.get(f"admin {path}", path, "admin")
            if control.get("status") != 200:
                self.add(
                    "rbac",
                    path,
                    False,
                    f"the tenant admin got {_said(control)}, not 200, so a refusal proves nothing",
                )
                continue
            self.admin_ok.add(path)
            anon = self.get(f"anonymous {path}", path)
            self.add(
                "rbac",
                f"{path} without a login",
                anon.get("status") == 401,
                _said(anon),
            )
            reader = self.get(f"reader {path}", path, "reader")
            self.add("rbac", f"{path} as reader", reader.get("status") == 403, _said(reader))
        if not self.other_tenant:
            self.skip("rbac", "other tenant", "LSC_OTHER_TENANT is not set")
            return
        path = ADMIN_ROUTES[0]
        if path not in self.admin_ok:
            self.add(
                "rbac",
                "admin picks a tenant it is not a member of",
                False,
                f"the tenant admin's own call to {path} did not answer 200, "
                "so a refusal proves nothing",
            )
            return
        answer = self.get(f"other tenant {path}", path, "admin", {"Meho-Tenant": self.other_tenant})
        self.add(
            "rbac",
            "admin picks a tenant it is not a member of",
            answer.get("status") in (403, 404),
            _said(answer),
        )

    def nuclei(self) -> None:
        if not self.run_nuclei:
            self.skip("nuclei", "scan", "--nuclei was not given")
            return
        answer = self.probe.nuclei(self.url)
        if "error" in answer or answer.get("exit_code") != 0:
            self.add(
                "nuclei",
                "scan",
                False,
                answer.get("error") or f"exit code {answer.get('exit_code')}",
            )
            return
        findings = answer.get("findings", [])
        self.add(
            "nuclei",
            "scan",
            not findings,
            f"{len(findings)} findings of medium or higher",
        )
        for finding in findings:
            info = finding.get("info", {})
            self.add(
                "nuclei",
                str(finding.get("template-id", "?")),
                False,
                f"{info.get('severity', '?')}: {finding.get('matched-at', '?')}",
            )


# ----------------------------------------------------------------- main ---


def redact(text: str, secrets: Iterable[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[hidden]")
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Probe a running MEHO test install from outside.")
    parser.add_argument("--url", required=True, help="The console address, https://...")
    parser.add_argument(
        "--form", choices=("2", "3"), required=True, help="Install form under test."
    )
    parser.add_argument("--cacert", help="CA file of the install's certificate.")
    parser.add_argument(
        "--allow-port",
        type=int,
        action="append",
        default=[],
        help="One more port that may answer (for example 22 from the admin network).",
    )
    parser.add_argument("--nuclei", action="store_true", help="Also run nuclei (must be on PATH).")
    parser.add_argument("--evidence", help="Write the results as JSON to this file.")
    parser.add_argument("--replay", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    parsed = urllib.parse.urlsplit(args.url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/"):
        parser.error("--url must be https://<host>[:port] with no path")

    tokens = {
        "admin": os.environ.get("LSC_ADMIN_TOKEN", "").strip(),
        "reader": os.environ.get("LSC_READER_TOKEN", "").strip(),
        "session": os.environ.get("LSC_UI_SESSION", "").strip(),
    }
    if tokens["admin"] and tokens["admin"] == tokens["reader"]:
        parser.error("LSC_ADMIN_TOKEN and LSC_READER_TOKEN must be two different logins")

    if args.replay:
        with open(args.replay, encoding="utf-8") as fh:
            probe: LiveProbe | ReplayProbe = ReplayProbe(json.load(fh))
    else:
        probe = LiveProbe(args.url, args.cacert)

    started = datetime.now(UTC).isoformat(timespec="seconds")
    suite = Suite(
        probe,
        args.url,
        allow_ports=args.allow_port,
        tokens=tokens,
        other_tenant=os.environ.get("LSC_OTHER_TENANT", "").strip(),
        run_nuclei=args.nuclei,
    )
    results = suite.run()
    version = suite.get("version", "/version")

    counts = {status: sum(r.status == status for r in results) for status in ("ok", "fail", "skip")}
    secrets = tokens.values()
    for r in results:
        label = {"ok": "[ok]  ", "fail": "[FAIL]", "skip": "[skip]"}[r.status]
        print(redact(f"{label} {r.check:<9} {r.name}: {r.detail}", secrets))
    verdict = "fail" if counts["fail"] else "pass"
    print(
        f"\n{verdict.upper()}: {counts['ok']} ok, {counts['fail']} failed, {counts['skip']} skipped"
    )

    if args.evidence:
        evidence = {
            "suite": "live-security-check",
            "url": args.url,
            "form": args.form,
            "version": version.get("body", "") if version.get("status") == 200 else _said(version),
            "started": started,
            "finished": datetime.now(UTC).isoformat(timespec="seconds"),
            "verdict": verdict,
            "counts": counts,
            "results": [asdict(r) for r in results],
        }
        with open(args.evidence, "w", encoding="utf-8") as fh:
            fh.write(redact(json.dumps(evidence, indent=2), secrets) + "\n")
    return 1 if counts["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
