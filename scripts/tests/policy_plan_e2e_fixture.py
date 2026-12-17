# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A made-up install of MEHO for the tests of ``policy_plan_e2e.py``.

:class:`FakeInstall` is a small HTTP server on 127.0.0.1. It answers the
routes the runner calls (health, preview, call, MCP, explain, audit rows,
approval requests, reject) as a build that equals the plan does: it reads
the answers from the plan's data file. A test breaks one thing with its
knobs. A stand-in ``meho`` program sends its questions to the same server.
Nothing here contacts a real install.

The audit rule of each answer comes from :data:`FAKE_RULES`, not from the
generator, so a wrong rule in the generator shows as a failed line. The
answers for an operation that leaves out a fact come from
:data:`FAKE_MISSING` the same way.

The fake also has a token address (:data:`TOKEN_PATH`): it renews a token
with a refresh token, as the identity provider of an install does.

With *tls*, the fake answers HTTPS with a certificate from a made-up CA of
its own (:func:`make_ca`), as an install with its own CA does.
"""

from __future__ import annotations

import json
import ssl
import subprocess
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts/acceptance"))

import policy_plan_cases as cases_module

PLAN = cases_module.load_plan(cases_module.PLAN)

LOGINS = {
    "admin": {"kind": "person", "role": "Admin"},
    "operator": {"kind": "person", "role": "Operator"},
    "reader": {"kind": "person", "role": "Reader"},
    "platform": {"kind": "person", "role": "Platform Admin"},
    "agent": {"kind": "agent", "role": "Operator"},
    # An agent login with nobody known behind it.
    "lone": {"kind": "agent", "role": "Operator"},
    # A service login: MEHO reads standing grants only for its calls.
    "service": {"kind": "service", "role": "Operator"},
}

#: The made-up tokens of the logins, made at run time: no file holds one.
#: A test searches every output for them.
TOKENS = {name: "-".join(("made", "up", name, uuid.uuid4().hex[:10])) for name in LOGINS}
#: The platform login's token holds a quote, a backslash and a letter that
#: JSON writes escaped.
TOKENS["platform"] = " ".join((TOKENS["platform"], '"x"', "w" + chr(0xF6) + "rd" + chr(0x5C)))
SECRET = TOKENS["platform"]
#: The made-up refresh tokens of the logins, made at run time.
REFRESH = {
    name: "-".join(("made", "up", "refresh", name, uuid.uuid4().hex[:10])) for name in LOGINS
}

#: The token address of the fake, and the client name it accepts.
TOKEN_PATH = "/oidc/token"
CLIENT_ID = "meho-test-cli"

#: The made-up tenant: its ID, and a short name that names it too.
TENANT = str(uuid.uuid5(uuid.NAMESPACE_DNS, "lab-test.example.test"))
TENANT_NAMES = {"lab-test": TENANT}

#: The audit rule of the fake's answers, by (level, column of the caller).
FAKE_RULES = {
    **{("safe", c): "model:safe_runs" for c in ("person", "personal_agent", "service_agent")},
    ("caution", "person"): "model:person_runs_caution",
    ("caution", "personal_agent"): "model:waits_for_person",
    ("caution", "service_agent"): "model:waits_for_person",
    **{
        ("dangerous", c): "model:waits_for_person"
        for c in ("person", "personal_agent", "service_agent")
    },
    **{
        ("destructive", c): "model:destructive_waits"
        for c in ("person", "personal_agent", "service_agent")
    },
}

_WAITS = ("wait", "model:waits_for_person")
_ALL = ("person", "personal_agent", "service_agent")
#: What the fake answers for an operation that leaves out a fact, by row of
#: the plan's ``missing_attribute``: the level in force (a preview shows it as
#: ``safety_level``), the level a preview shows as ``registered_level``, and
#: the answer and rule for each kind of caller.
#: Written by hand here, not read from the plan.
FAKE_MISSING: dict[str, dict[str, Any]] = {
    "package_caution_marked": {
        "level": "dangerous",
        "shown": "caution",
        "cells": dict.fromkeys(_ALL, _WAITS),
    },
    "package_caution": {
        "level": "caution",
        "shown": "caution",
        "cells": {
            "person": ("run", "model:person_runs_caution"),
            "personal_agent": _WAITS,
            "service_agent": _WAITS,
        },
    },
    "package_safe": {
        "level": "safe",
        "shown": "safe",
        "cells": dict.fromkeys(_ALL, ("run", "model:safe_runs")),
    },
    "import_with_preview": {
        "level": "destructive",
        "shown": "caution",
        "cells": dict.fromkeys(_ALL, ("wait", "model:destructive_waits")),
    },
    "import_no_preview": {
        "level": "dangerous",
        "shown": "caution",
        "cells": dict.fromkeys(_ALL, ("wait", "model:always_waits")),
    },
}

#: How far an agent call may run, by the role of its login (``ROLE_LIMITS``
#: of ``backend/src/meho_backplane/policy/model.py``).
ROLE_LIMITS = {
    "Reader": "safe",
    "Operator": "caution",
    "Admin": "dangerous",
    "Platform Admin": "dangerous",
}

#: How far an agent rule can let a role run (``ROLE_LIMITS`` of
#: ``backend/src/meho_backplane/policy/agent_rules.py``). A platform admin
#: counts as ``Admin``.
RULE_ROLE_LIMITS = {"Reader": "safe", "Operator": "caution", "Admin": "dangerous"}

#: ``principal_kind`` of a request, by the kind of the login that made it.
PRINCIPAL_KINDS = {"person": "user", "agent": "agent", "service": "service"}

#: The one target of the stand-in operations, as MEHO's target read shows it.
TARGET = {
    "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, "demo-a.example.test")),
    "name": "demo-a",
    "product": "demo",
}


#: The target with the mark "high risk", as MEHO's target read shows it.
MARKED_TARGET = {
    "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, "demo-hr.example.test")),
    "name": "demo-hr",
    "product": "demo",
    "high_risk": True,
}


def grant(**fields: Any) -> dict[str, Any]:
    """An active grant of the service login for the destructive operation on the target.

    ``delete_grant`` is false, as MEHO shows it on every grant now.
    """
    return {
        "id": str(uuid.uuid4()),
        "principal_sub": "service",
        "op_id": "demo.destructive",
        "connector_id": "demo-1.0",
        "target_id": TARGET["id"],
        "target_product": None,
        "target_name_pattern": None,
        "expires_at": None,
        "revoked_at": None,
        "delete_grant": False,
        **fields,
    }


#: The operation of each level, and of each rule of the rule table.
LEVEL_OPS = {level: f"demo.{level}" for level in PLAN["levels"]}
RULE_OPS = {
    row["rule"]: (f"demo.rule.{row['rule']}", row["level"])
    for row in PLAN["rule_table"]
    if "level" in row
}
#: The operation of each row of an operation that leaves out a fact.
MISSING_OPS = {row: f"demo.missing.{row}" for row in FAKE_MISSING}
#: The operation of each rule of the high-risk raise: stored at caution, and
#: destructive in force (a change of rights).
HIGH_RISK_OPS = {"high_risk_target": "demo.hr.grant_role", "inside_meho": "meho.hr.grant_role"}
#: The imported operation of each cell of ``imported_level`` (``<stored>:<facts>``).
IMPORTED_OPS = {
    f"{stored}:{facts}": f"demo.imported.{stored}.{facts}"
    for stored in PLAN["levels"]
    for facts in PLAN["levels"]
}


def imported_level(cell: str) -> str:
    """The level in force of an imported operation: the higher of stored and facts.

    Worked out here, not read from the plan's table.
    """
    order = ["safe", "caution", "dangerous", "destructive"]
    return max(cell.split(":"), key=order.index)


def stand_in_text(url: str, cli: str | None) -> str:
    """A stand-in file for the made-up install; every part filled in."""
    logins = {}
    for name, login in LOGINS.items():
        logins[name] = {**login, "token_env": f"PPE_{name.upper()}_TOKEN"}
    data: dict[str, Any] = {
        "install": url,
        "admin": "admin",
        "logins": logins,
        "callers": {
            "person": "operator",
            "personal_agent": "operator",
            "service_agent": "agent",
        },
        "roles": {"Reader": "reader", "Operator": "operator", "Admin": "admin"},
        "requesters": {"any_agent": "agent", "unknown_requester": "lone"},
        "levels": {
            level: {
                "connector": "demo-1.0",
                "op_id": op,
                "target": "demo-a",
                # The safe operation takes no parameters: explain can ask its call.
                "params": {} if level == "safe" else {"name": "x"},
                "may_run": True,
            }
            for level, op in LEVEL_OPS.items()
        },
        "rules": {
            rule: {"connector": "demo-1.0", "op_id": op} for rule, (op, _) in RULE_OPS.items()
        },
        "missing_attribute": {
            # No parameters: explain can ask the same call.
            row: {"connector": "demo-1.0", "op_id": op, "target": "demo-a", "may_run": True}
            for row, op in MISSING_OPS.items()
        },
    }
    data["roles"]["Platform Admin"] = "platform"
    if cli:
        data["cli"] = cli
    return json.dumps(data, indent=2)


def with_covers(data: dict[str, Any]) -> None:
    """An edit of the stand-in file: name the logins of the agent-rule and standing-grant cases."""
    data["callers"].update(
        {
            "personal_agent_with_rule": "operator",
            "service_agent_with_rule": "agent",
            "service_agent_with_grant": "service",
        }
    )


def with_raised(data: dict[str, Any]) -> None:
    """An edit of the stand-in file: name the operations of ``high_risk`` and ``imported_level``."""
    data["high_risk"] = {
        "high_risk_target": {
            "connector": "demo-1.0",
            "op_id": HIGH_RISK_OPS["high_risk_target"],
            "target": MARKED_TARGET["name"],
        },
        "inside_meho": {"connector": "meho-1.0", "op_id": HIGH_RISK_OPS["inside_meho"]},
    }
    data["imported_level"] = {
        cell: {"connector": "demo-1.0", "op_id": op, "target": "demo-a"}
        for cell, op in IMPORTED_OPS.items()
    }


def stand_in_env() -> dict[str, str]:
    env = {f"PPE_{name.upper()}_TOKEN": token for name, token in TOKENS.items()}
    env.update({f"PPE_{name.upper()}_REFRESH": token for name, token in REFRESH.items()})
    return env


def with_renewal(url: str) -> Any:
    """An edit of the stand-in file: every login gets a refresh token, and ``renew`` is set."""

    def edit(data: dict[str, Any]) -> None:
        data["renew"] = {"token_url": url + TOKEN_PATH, "client_id": CLIENT_ID}
        for name, login in data["logins"].items():
            login["refresh_token_env"] = f"PPE_{name.upper()}_REFRESH"

    return edit


def _answer(level: str, column: str) -> str:
    row = next(r for r in PLAN["default_policy"] if r["level"] == level)
    return row[column]["answer"]


def _at_or_below(level: str, limit: str) -> bool:
    return bool(PLAN["levels"].index(level) <= PLAN["levels"].index(limit))


def _relation_kind(column: str) -> str:
    """The relation of a second person to the request explain is asked about.

    Explain asks about a service login by its groups: nobody is known behind it.
    """
    return {"person": "other_person", "service_agent": "unknown_requester"}.get(column, "any_agent")


#: The openssl settings of :func:`make_ca`: no questions, and the parts of a CA
#: and of a server certificate that a strict TLS check asks for.
_OPENSSL_CONFIG = """\
[req]
distinguished_name = name
prompt = no
[name]
CN = made-up-ca
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


def make_ca(folder: Path) -> tuple[Path, ssl.SSLContext]:
    """A made-up CA, and a server certificate from it for 127.0.0.1, made with openssl.

    Gives the CA's PEM file and the TLS context of a server with that certificate.
    """
    (folder / "openssl.cnf").write_text(_OPENSSL_CONFIG, encoding="utf-8")

    def openssl(args: str) -> None:
        command = ["openssl", *args.split()]
        subprocess.run(command, cwd=folder, check=True, capture_output=True, timeout=30)

    new_key = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -config openssl.cnf"
    openssl(f"req -x509 {new_key} -extensions ca -days 2 -keyout ca.key -out ca.pem")
    openssl(f"req -new {new_key} -subj /CN=127.0.0.1 -keyout server.key -out server.csr")
    openssl(
        "x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 "
        "-extfile openssl.cnf -extensions server -out server.pem"
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(folder / "server.pem", folder / "server.key")
    return folder / "ca.pem", context


class FakeInstall:
    """The made-up install. Each knob below breaks one thing."""

    def __init__(self, tls: ssl.SSLContext | None = None) -> None:
        self.health: dict[str, Any] = {"status": "ok", "sandbox_mode": "off", "yolo_mode": "on"}
        #: (level, column) whose REST call answers the other way.
        self.wrong_rest_answer: tuple[str, str] | None = None
        #: A text that the wrong answer echoes in its error.
        self.echo: str = ""
        #: (level, column) whose audit row names a wrong rule. For an operation
        #: that leaves out a fact, the row of ``missing_attribute`` stands for the level.
        self.wrong_rule: tuple[str, str] | None = None
        #: row of ``missing_attribute`` -> fields put over :data:`FAKE_MISSING` for it.
        self.missing: dict[str, dict[str, Any]] = {}
        #: op_id -> fields put over the preview of a high-risk or an imported operation.
        self.raised: dict[str, dict[str, Any]] = {}
        #: The target read shows no mark "high risk" on the marked target.
        self.mark_gone = False
        #: The reason text of an answer that waits names no level in force.
        self.no_level_in_reason = False
        #: (row of ``missing_attribute``, column) whose reason text names a wrong
        #: rule. Its audit row keeps the right rule.
        self.wrong_reason_rule: tuple[str, str] | None = None
        #: The reason text of an answer that waits names no rule.
        self.no_rule_in_reason = False
        #: (level, column) whose REST call stores its request and then gives no answer.
        self.no_reply: tuple[str, str] | None = None
        #: (code, address): every route answers with this redirect.
        self.redirect: tuple[int, str] | None = None
        #: Logins whose previews answer HTTP 500.
        self.preview_fails: set[str] = set()
        #: Logins whose previews get no HTTP answer: the connection closes first.
        self.preview_drops: set[str] = set()
        #: op_id -> the status its preview answers with HTTP 200.
        self.preview_status: dict[str, str] = {}
        #: The tenants of each login (default: the one made-up tenant).
        self.tenants: dict[str, set[str]] = {}
        #: A value explain shows as the only role that may approve.
        self.approvers_echo = ""
        #: A role explain leaves out of its list of who may approve.
        self.approvers_without = ""
        #: Explain names the roles in the other order: the highest first.
        self.approvers_reversed = False
        #: The status every MCP preview answers with HTTP 200.
        self.mcp_preview_status = ""
        #: The lookup at the end shows the requests without their id.
        self.lookup_without_id = False
        #: Fields put over each answer: "preview", "call", "row" (audit) or "approval".
        self.override: dict[str, dict[str, Any]] = {}
        #: (code, body) of every reject; and a reject whose answer breaks off.
        self.reject_answer: tuple[int, Any] | None = None
        self.broken_reject_once = False
        self.no_approvers = False
        self.no_may_approve = False
        #: Someone approved every request before the end: a reject answers 409.
        self.approved_first = False
        #: Kinds of caller that an agent rule of the tenant lets run at
        #: caution and dangerous, and the rule MEHO names for such a call.
        self.agent_rule_columns: set[str] = set()
        self.agent_rule_name = "model:agent_cell_runs"
        #: The agent rules of the tenant's policy file (``agents``: caller,
        #: roles, up_to) and the outer limits of the install's file
        #: (``limits``). The fake reads them as the new policy model does.
        self.agent_rules: list[dict[str, Any]] = []
        self.agent_limits: dict[str, str] = {}
        #: The connector that MEHO picks for every call, whatever the call
        #: names (default: the connector the call names).
        self.picked_connector: str | None = None
        #: login -> ``principal_kind`` on its requests (default: by its kind).
        self.principal_kinds: dict[str, str | None] = {}
        #: login -> ``caller_kind`` on the audit rows of its calls (default: by its kind).
        self.row_kinds: dict[str, str] = {}
        #: (login, way, fields): the first call of that login on that way
        #: ("rest" or "mcp") answers HTTP 401; the renewal that follows
        #: gives every grant these fields (it ends or is revoked).
        self.end_grants_on_401: tuple[str, str, dict[str, Any]] | None = None
        self._gave_401 = False
        self._renewal_ends_grants: str | None = None
        #: With :attr:`end_grants_on_401`: the grants get the fields not at
        #: the renewal, but while the renewed token opens its MCP session.
        self.end_grants_at_mcp_start = False
        self._mcp_start_ends_grants: str | None = None
        #: (login, n, code): the n-th read by ID of a request that this login
        #: made answers with this HTTP code.
        self.request_read_fails: tuple[str, int, int] | None = None
        self._request_reads: dict[str, int] = {}
        #: (login, n, fields): while the n-th preview of that login runs,
        #: every grant gets these fields (it ends or is revoked).
        self.end_grants_on_preview: tuple[str, int, dict[str, Any]] | None = None
        self.previews_of: dict[str, int] = {}
        #: The reads ("target", "grants", "audit") that answer HTTP 403 insufficient_role.
        self.refused_reads: set[str] = set()
        #: After this many grants reads, every grants read answers that 403.
        self.refuse_grants_after: int | None = None
        #: Logins whose read of the approvals list answers HTTP 503.
        self.approvals_list_fails: set[str] = set()
        #: The standing grants of the tenant, and the query of each grants read.
        self.grants: list[dict[str, Any]] = []
        self.grant_reads: list[dict[str, list[str]]] = []
        #: The HTTP code of every grants read (default: the grants).
        self.grants_code: int | None = None
        #: After this many grants reads, every grant gets these fields (it
        #: ends or is revoked between two checks).
        self.end_grants_after: tuple[int, dict[str, Any]] | None = None
        #: (login, level): MEHO refuses the call of that login at that level
        #: with HTTP 403 insufficient_role, after a good preview.
        self.call_refused: set[tuple[str, str]] = set()
        #: Per agent login: what its requests say in people_behind_known.
        self.people_behind_known: dict[str, bool] = {"agent": True, "lone": False}
        #: The detail of the 403 that a Reader gets when it reads a request.
        self.reader_403_detail = "insufficient_role"
        #: A request ID that every waiting call gives back instead of its own.
        self.call_gives_request: str | None = None
        #: The lookup by work reference finds nothing (the request comes later).
        self.lookup_empty = False
        #: A reject that answers well but changes nothing.
        self.reject_does_nothing = False
        #: (level, login) whose waiting call saves its request and then fails.
        self.audit_commit_failed: tuple[str, str] | None = None
        #: The HTTP code of every audit row read by its ID (default: the row).
        self.audit_show_code: int | None = None
        #: How many calls each token may make before it ends (None: no end).
        self.token_uses: int | None = None
        #: The ``expires_in`` of each renewed token (None: not given).
        self.expires_in: int | None = None
        #: After this many renewals, every renewal fails and every token ends.
        self.fail_renewals_after: int | None = None
        self.all_expired = False
        #: (code, body) of every answer of the token address, when set.
        self.token_answer: tuple[int, Any] | None = None
        #: The next reject answers HTTP 401 with a body that breaks off.
        self.broken_reject_401_once = False
        #: After this many renewals, the token address gives an HTTP 503 whose body breaks off.
        self.broken_renewals_after: int | None = None
        #: Renewed token -> login; refresh token that still works -> login.
        self.issued: dict[str, str] = {}
        self.refresh_of: dict[str, str] = {token: name for name, token in REFRESH.items()}
        #: Every refresh token the fake gave out, and the login of each renewal.
        self.given_refresh: list[str] = []
        self.renewals: list[str] = []
        #: The raw address of each token request, and how many calls answered HTTP 401.
        self.token_paths: list[str] = []
        self.unauthorized = 0
        self._uses: dict[str, int] = {}
        self.log: list[dict[str, Any]] = []
        self.requests: dict[str, dict[str, Any]] = {}
        self.rows: dict[str, dict[str, Any]] = {}
        #: The path of each HEAD request: the runner's check that a place answers.
        self.reached: list[str] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        scheme = "http"
        if tls is not None:
            # A client that does not trust the certificate ends the handshake: no route runs.
            self._server.socket = tls.wrap_socket(self._server.socket, server_side=True)
            scheme = "https"
        self.url = f"{scheme}://127.0.0.1:{self._server.server_address[1]}"
        # A short poll interval: shutdown() waits for the next poll, 0.5 s by default, in every test.
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    def __enter__(self) -> FakeInstall:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._server.server_close()

    # --- who calls ----------------------------------------------------------

    def login_of(self, headers: Any) -> str | None:
        auth = headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ")
        name = next((name for name, t in TOKENS.items() if t == token), self.issued.get(token))
        if name is None or self.all_expired:
            return None
        self._uses[token] = self._uses.get(token, 0) + 1
        if self.token_uses is not None and self._uses[token] > self.token_uses:
            return None
        return name

    def renew(self, form: dict[str, str]) -> tuple[int, Any]:
        """The token address: the refresh token grant (RFC 6749 section 6)."""
        if self.token_answer is not None:
            return self.token_answer
        login = self.refresh_of.get(form.get("refresh_token", ""))
        if form.get("grant_type") != "refresh_token" or form.get("client_id") != CLIENT_ID:
            return 400, {"error": "invalid_request"}
        if login is None:
            return 400, {"error": "invalid_grant"}
        if self.fail_renewals_after is not None and len(self.renewals) >= self.fail_renewals_after:
            self.all_expired = True
            return 400, {"error": "invalid_grant", "error_description": form["refresh_token"]}
        token = "-".join(("made", "up", login, "renewed", uuid.uuid4().hex[:10]))
        refresh = "-".join(("made", "up", "refresh", login, uuid.uuid4().hex[:10]))
        # Each renewal gives a new refresh token, and the old one stops working.
        del self.refresh_of[form["refresh_token"]]
        self.refresh_of[refresh] = login
        self.issued[token] = login
        self.given_refresh.append(refresh)
        self.renewals.append(login)
        self.log[-1]["renewed"] = login
        if self.end_grants_on_401 is not None and self._renewal_ends_grants == login:
            self._renewal_ends_grants = None
            if self.end_grants_at_mcp_start:
                self._mcp_start_ends_grants = login
            else:
                for one in self.grants:
                    one.update(self.end_grants_on_401[2])
        reply: dict[str, Any] = {
            "access_token": token,
            "token_type": "Bearer",
            "refresh_token": refresh,
        }
        if self.expires_in is not None:
            reply["expires_in"] = self.expires_in
        return 200, reply

    @staticmethod
    def column_of(login: str) -> str:
        return "personal_agent" if LOGINS[login]["kind"] == "person" else "service_agent"

    # --- answers ------------------------------------------------------------

    def level_of(self, op_id: str) -> str | None:
        for level, op in LEVEL_OPS.items():
            if op == op_id:
                return level
        return next((lvl for op, lvl in RULE_OPS.values() if op == op_id), None)

    def approver_roles(self, level: str, column: str) -> list[str]:
        """The roles explain names for a request at *level*: the plan's, the lowest first."""
        relation = _relation_kind(column)
        return [
            row["role"]
            for row in PLAN["approve"]
            if row["level"] == level and row[relation] == "yes"
        ]

    def decide(self, level: str, column: str, login: str, op_id: str) -> tuple[str, str]:
        """The answer and its rule: the plan's cell, with the fake's own rule names.

        An agent rule of the tenant lets its kind of caller run at caution and
        dangerous, as the new policy model does: a login of that kind runs
        up to the limit of its role, and above it waits
        (``model:above_limit_waits``).
        """
        if level in ("caution", "dangerous") and self.cell_runs(column, level):
            limits = [ROLE_LIMITS[LOGINS[login]["role"]]]
            if column not in self.agent_rule_columns:
                limits.append(self.agent_limits.get(column, "safe"))
            if all(_at_or_below(level, limit) for limit in limits):
                return "run", self.agent_rule_name
            return "wait", "model:above_limit_waits"
        return _answer(level, column), FAKE_RULES[(level, column)]

    def cell_runs(self, column: str, level: str) -> bool:
        """Whether the agent rules let *column* run at *level*.

        As ``_cell_runs`` of ``backend/src/meho_backplane/policy/model.py``:
        every role that can reach *level* needs a rule, and each of its rules
        must reach *level*.
        """
        if column in self.agent_rule_columns:
            return True
        rules = [rule for rule in self.agent_rules if rule["caller"] == column]
        roles = [role for role, limit in RULE_ROLE_LIMITS.items() if _at_or_below(level, limit)]
        for role in roles:
            of_role = [rule for rule in rules if role in rule["roles"]]
            if not of_role or any(not _at_or_below(level, rule["up_to"]) for rule in of_role):
                return False
        return bool(roles)

    # --- an operation that leaves out a fact ----------------------------------

    def missing_of(self, op_id: str) -> tuple[str, dict[str, Any]] | None:
        """The row of ``missing_attribute`` that *op_id* stands for, with the fake's answers."""
        row = next((row for row, op in MISSING_OPS.items() if op == op_id), None)
        if row is None:
            return None
        return row, {**FAKE_MISSING[row], **self.missing.get(row, {})}

    def _missing_reason(self, row: str, facts: dict[str, Any], column: str) -> str | None:
        """The reason text as MEHO writes it: only an answer that waits has one."""
        answer, rule = facts["cells"][column]
        if answer != "wait":
            return None
        if self.wrong_reason_rule == (row, column):
            rule = "model:wrong"
        level = "code_level" if self.no_level_in_reason else f"level in force: {facts['level']}"
        if self.no_rule_in_reason:
            return f"a person approves this call ({level}; code_level)"
        return f"a person approves this call ({level}; code_level; rule {rule})"

    def _missing_preview(
        self, row: str, facts: dict[str, Any], body: dict[str, Any], login: str
    ) -> Any:
        column = self.column_of(login)
        answer = facts["cells"][column][0]
        reply = {
            "status": "ok",
            "connector_id": body.get("connector_id"),
            "safety_level": facts["level"],
            "registered_level": facts["shown"],
            "policy_verdict": {"run": "auto-execute", "wait": "needs-approval"}[answer],
            "policy_reason": self._missing_reason(row, facts, column),
        }
        return {**reply, **self.override.get("preview", {})}

    def _missing_call(
        self, row: str, facts: dict[str, Any], body: dict[str, Any], login: str, ref: str
    ) -> dict[str, Any]:
        column = self.column_of(login)
        answer, rule = facts["cells"][column]
        row_id = str(uuid.uuid4())
        self.rows[row_id] = {
            "id": row_id,
            "op_id": body["op_id"],
            "work_ref": ref,
            "policy_decision": answer,
            "policy_rule": "model:wrong" if self.wrong_rule == (row, column) else rule,
            "caller_kind": self.row_kinds.get(login, column),
            **self.override.get("row", {}),
        }
        reply: dict[str, Any] = {"status": "ok" if answer == "run" else "awaiting_approval"}
        reply["audit_id"] = row_id
        if answer == "wait" and self.call_gives_request:
            reply["extras"] = {"approval_request_id": self.call_gives_request}
        elif answer == "wait":
            request = str(uuid.uuid4())
            self.requests[request] = {
                "id": request,
                "status": "pending",
                "level": facts["level"],
                "login": login,
                "via": "token",
                "column": column,
                "work_ref": ref,
            }
            reply["extras"] = {"approval_request_id": request}
        return {**reply, **self.override.get("call", {})}

    def _missing_explain(self, row: str, facts: dict[str, Any], column: str) -> dict[str, Any]:
        answer = facts["cells"][column][0]
        today = {"verdict": answer, "reason": self._missing_reason(row, facts, column)}
        return {"status": "ok", "answer": answer, "today": today}

    def _raised_preview(self, op_id: str, login: str) -> dict[str, Any] | None:
        """The preview of a high-risk or an imported operation; None for any other operation.

        It shows the stored level as ``registered_level``, the level in force as
        ``safety_level``, ``source_kind``, and the level in force with its real MEHO reason tags in the reason text of an
        answer that waits.
        """
        high_risk_rule = next((r for r, op in HIGH_RISK_OPS.items() if op == op_id), None)
        if high_risk_rule is not None:
            stored, level = "caution", "destructive"
            source_kind = "typed"
            level_reasons = f"code_level, {high_risk_rule}"
        else:
            cell = next((c for c, op in IMPORTED_OPS.items() if op == op_id), None)
            if cell is None:
                return None
            stored, facts = cell.split(":")
            level = imported_level(cell)
            source_kind = "ingested"
            order = ("safe", "caution", "dangerous", "destructive")
            level_reasons = (
                "imported_by_table"
                if order.index(facts) >= order.index(stored)
                else "imported_stored_level"
            )
        answer, rule = self.decide(level, self.column_of(login), login, op_id)
        reply = {
            "status": "ok",
            "connector_id": "demo-1.0",
            "source_kind": source_kind,
            "safety_level": level,
            "registered_level": stored,
            "policy_verdict": {"run": "auto-execute", "wait": "needs-approval"}[answer],
            "policy_reason": (
                f"a person approves this call "
                f"(level in force: {level}; {level_reasons}; rule {rule})"
                if answer == "wait"
                else None
            ),
        }
        return {**reply, **self.raised.get(op_id, {})}

    def preview(self, body: dict[str, Any], login: str) -> dict[str, Any]:
        raised = self._raised_preview(body.get("op_id", ""), login)
        if raised is not None:
            return raised
        missing = self.missing_of(body.get("op_id", ""))
        if missing is not None:
            return self._missing_preview(*missing, body, login)
        level = self.level_of(body.get("op_id", ""))
        if level is None:
            return {"status": "error", "extras": {"error_code": "unknown_op"}}
        self.previews_of[login] = self.previews_of.get(login, 0) + 1
        ends = self.end_grants_on_preview
        if ends is not None and (login, self.previews_of[login]) == ends[:2]:
            for one in self.grants:
                one.update(ends[2])
        answer = "run"
        if level in LEVEL_OPS:
            answer = self.decide(level, self.column_of(login), login, body["op_id"])[0]
        verdict = {"run": "auto-execute", "wait": "needs-approval"}[answer]
        reply = {
            "status": self.preview_status.get(body["op_id"], "ok"),
            "connector_id": self.picked_connector or body.get("connector_id"),
            "safety_level": level,
            "registered_level": level,
            "policy_verdict": verdict,
            "preview_hash": f"hash-{level}",
        }
        return {**reply, **self.override.get("preview", {})}

    def call(
        self, body: dict[str, Any], login: str, ref: str, column: str, way: str
    ) -> dict[str, Any]:
        missing = self.missing_of(body.get("op_id", ""))
        if missing is not None:
            return self._missing_call(*missing, body, login, ref)
        level = self.level_of(body.get("op_id", ""))
        if level is None:
            return {"status": "error", "extras": {"error_code": "unknown_op"}}
        if level == "destructive" and way != "console" and not body.get("preview_hash"):
            return {"status": "error", "extras": {"error_code": "preview_required"}}
        answer, rule = self.decide(level, column, login, body["op_id"])
        wrong = way == "rest" and self.wrong_rest_answer == (level, column)
        if wrong:
            answer, rule = ("run", "model:agent_cell_runs") if answer == "wait" else ("wait", "")
        row_id = str(uuid.uuid4())
        self.rows[row_id] = {
            "id": row_id,
            "op_id": body["op_id"],
            "work_ref": ref,
            "policy_decision": answer,
            "policy_rule": "model:wrong" if self.wrong_rule == (level, column) else rule,
            "caller_kind": self.row_kinds.get(login, column),
            **self.override.get("row", {}),
        }
        reply: dict[str, Any] = {"status": "ok" if answer == "run" else "awaiting_approval"}
        if wrong and self.echo:
            reply["error"] = self.echo
        reply["audit_id"] = row_id if way != "console" else None
        if answer == "wait" and self.call_gives_request:
            reply["extras"] = {"approval_request_id": self.call_gives_request}
        elif answer == "wait":
            request = str(uuid.uuid4())
            self.requests[request] = {
                "id": request,
                "status": "pending",
                "level": level,
                "login": login,
                "via": "console" if way == "console" else "token",
                "column": column,
                "work_ref": ref,
            }
            reply["extras"] = {"approval_request_id": request}
            if self.audit_commit_failed == (level, login):
                # The request is saved, but the call fails after it (MEHO's
                # ``audit_commit_failed`` answer): the answer still names it.
                reply = {
                    "status": "error",
                    "audit_id": None,
                    "extras": {
                        "error_code": "audit_commit_failed",
                        "execution_outcome": "uncertain",
                        "approval_request_id": request,
                    },
                }
        return {**reply, **self.override.get("call", {})}

    def explain(self, body: dict[str, Any]) -> dict[str, Any]:
        principal, via = body.get("principal", "person"), body.get("via")
        column = (
            "service_agent"
            if principal != "person"
            else ("person" if via == "web" else "personal_agent")
        )
        missing = self.missing_of(body.get("op_id", ""))
        if missing is not None:
            return self._missing_explain(*missing, column)
        level = self.level_of(body.get("op_id", ""))
        if level is None:
            return {"status": "error"}
        answer = _answer(level, column)
        reply: dict[str, Any] = {"status": "ok", "answer": answer}
        if answer == "wait" and not self.no_approvers:
            roles = [r for r in self.approver_roles(level, column) if r != self.approvers_without]
            if self.approvers_reversed:
                roles.reverse()
            if self.approvers_echo:
                roles = [self.approvers_echo]
            reply["approvers"] = {"roles": roles, "rule": None}
        return reply

    def approval(self, request: str, reader: str) -> tuple[int, Any]:
        found = self.requests.get(request)
        if found is None:
            return 404, {"detail": "approval_request_not_found"}
        fails = self.request_read_fails
        if fails is not None and found["login"] == fails[0]:
            self._request_reads[fails[0]] = self._request_reads.get(fails[0], 0) + 1
            if self._request_reads[fails[0]] == fails[1]:
                return fails[2], {"detail": "unavailable"}
        role = LOGINS[reader]["role"]
        if role == "Reader":
            return 403, {"detail": self.reader_403_detail}
        requester = found["login"]
        known = None
        if found["login"] == reader:
            relation = "own" if found["via"] == "console" else "own_agent"
        elif LOGINS[requester]["kind"] != "person":
            known = self.people_behind_known.get(requester, True)
            relation = "any_agent" if requester != "lone" else "unknown_requester"
        else:
            relation = "other_person" if found["via"] == "console" else "any_agent"
        row = next(r for r in PLAN["approve"] if r["role"] == role and r["level"] == found["level"])
        may = found["status"] == "pending" and row[relation] == "yes"
        reply = {**found, "may_approve": may, "may_approve_reason": "ok" if may else "role_too_low"}
        kind = PRINCIPAL_KINDS[LOGINS[requester]["kind"]]
        reply["principal_kind"] = self.principal_kinds.get(requester, kind)
        if known is not None and LOGINS[reader]["kind"] == "person":
            reply["people_behind_known"] = known
        reply.update(self.override.get("approval", {}))
        if self.no_may_approve:
            del reply["may_approve"]
        return 200, reply

    # --- the HTTP side --------------------------------------------------------

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        install = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None:
                return

            def _send(self, code: int, body: Any, extra: dict[str, str] | None = None) -> None:
                data = json.dumps(body).encode()
                kind = "application/json"
                if (extra or {}).pop("X-Fake-Sse", None):
                    # The MCP server may answer as server-sent events.
                    data = b"event: message\ndata: " + data + b"\n\n"
                    kind = "text/event-stream"
                self.send_response(code)
                self.send_header("Content-Type", kind)
                for key, value in (extra or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _body(self) -> Any:
                size = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(size)
                if self.headers.get("Content-Type") == "application/x-www-form-urlencoded":
                    return {k: v[0] for k, v in parse_qs(raw.decode()).items()}
                return json.loads(raw or b"null")

            def do_GET(self) -> None:
                install.route(self, "GET", None)

            def do_POST(self) -> None:
                install.route(self, "POST", self._body())

            def do_HEAD(self) -> None:
                install.reached.append(self.path)
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()

        return Handler

    def route(self, h: Any, method: str, body: Any) -> None:
        parts = urlsplit(h.path)
        path, query = parts.path, parse_qs(parts.query)
        login = self.login_of(h.headers)
        ref = h.headers.get("Meho-Work-Ref", "")
        tenant = h.headers.get("Meho-Tenant")
        self.log.append({"method": method, "path": path, "login": login, "tenant": tenant})
        if self.redirect:
            h.send_response(self.redirect[0])
            h.send_header("Location", self.redirect[1])
            h.send_header("Content-Length", "0")
            h.end_headers()
            return
        if path == "/api/v1/policy/explain" and h.headers.get("X-Fake-Cli") == "1":
            h._send(200, self.explain(body))
            return
        # The token address answers with or without a slash at its end.
        if path.rstrip("/") == TOKEN_PATH and method == "POST":
            self.token_paths.append(h.path)
            after = self.broken_renewals_after
            if after is not None and len(self.renewals) >= after:
                h.send_response(503)
                h.send_header("Content-Type", "application/json")
                h.send_header("Content-Length", "100")
                h.end_headers()
                h.wfile.write(b'{"err')
                h.close_connection = True
                return
            h._send(*self.renew(body))
            return
        if login is None:
            self.unauthorized += 1
            h._send(401, {"detail": "not signed in"})
            return
        if path == "/api/v1/health":
            h._send(*self.health_of(login, tenant))
            return
        if path == "/api/v1/operations/preview" and LOGINS[login]["role"] == "Reader":
            h._send(403, {"detail": "insufficient_role"})
            return
        if path.endswith("/reject") and self.broken_reject_401_once:
            self.broken_reject_401_once = False
            h.send_response(401)
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", "100")
            h.end_headers()
            h.wfile.write(b'{"de')
            h.close_connection = True
            return
        if path.endswith("/reject") and self.broken_reject_once:
            self.broken_reject_once = False
            h.send_response(200)
            h.send_header("Content-Length", "100")
            h.end_headers()
            h.wfile.write(b'{"de')
            h.close_connection = True
            return
        if path == "/api/v1/operations/preview" and login in self.preview_drops:
            h.close_connection = True
            return
        if path == "/api/v1/operations/preview" and login in self.preview_fails:
            h._send(500, {"detail": "internal error"})
            return
        is_call = path == "/api/v1/operations/call"
        if self._first_call_401(login, "rest" if is_call else self._mcp_call(path, body)):
            h._send(401, {"detail": "not signed in"})
            return
        if is_call and (login, self.level_of(body.get("op_id", ""))) in self.call_refused:
            h._send(403, {"detail": "insufficient_role"})
            return
        if path == "/api/v1/operations/call" and self.no_reply:
            level = self.level_of(body.get("op_id", ""))
            if (level, self.column_of(login)) == self.no_reply:
                # The request is stored, but the caller gets no answer.
                self.call(body, login, ref, self.column_of(login), "rest")
                h.close_connection = True
                return
        h._send(*self._answer(method, path, query, body, login, ref, h))

    @staticmethod
    def _mcp_call(path: str, body: Any) -> str | None:
        """``"mcp"`` for an MCP ``call_operation``; else None."""
        if path != "/mcp" or not isinstance(body, dict) or body.get("method") != "tools/call":
            return None
        return "mcp" if body["params"]["name"] == "call_operation" else None

    def _first_call_401(self, login: str, way: str | None) -> bool:
        """Whether this call answers HTTP 401 for :attr:`end_grants_on_401`; at most once."""
        ends = self.end_grants_on_401
        if ends is None or self._gave_401 or (login, way) != ends[:2]:
            return False
        self._gave_401 = True
        self._renewal_ends_grants = login
        return True

    def health_of(self, login: str, tenant: str | None) -> tuple[int, Any]:
        """Health as MEHO answers it: the tenant check first, then the role check."""
        tenants = self.tenants.get(login, {TENANT})
        wanted = TENANT_NAMES.get(tenant, tenant) if tenant else None
        if wanted is None and len(tenants) > 1:
            return 200, {"yolo_mode": self.health.get("yolo_mode"), "operator": {"tenant_id": None}}
        if wanted is not None and wanted not in tenants:
            return 403, {"detail": "tenant_not_member: this login is not in that tenant"}
        if LOGINS[login]["role"] == "Reader":
            return 403, {"detail": "insufficient_role"}
        operator = {"tenant_id": wanted or next(iter(tenants)), "sub": login}
        return 200, {**self.health, "operator": operator}

    def _answer(
        self, method: str, path: str, query: Any, body: Any, login: str, ref: str, h: Any
    ) -> tuple[Any, ...]:
        if path == "/api/v1/operations/preview":
            return 200, self.preview(body, login)
        if path == "/api/v1/operations/call":
            return 200, self.call(body, login, ref, self.column_of(login), "rest")
        if path == "/api/v1/policy/explain":
            return 200, self.explain(body)
        if path == "/mcp":
            return self.mcp(body, login, ref)
        if path.startswith("/api/v1/audit/") and "audit" in self.refused_reads:
            return 403, {"detail": "insufficient_role"}
        if path.startswith("/api/v1/audit/show/"):
            if self.audit_show_code:
                return self.audit_show_code, {"detail": "unavailable"}
            row = self.rows.get(path.rsplit("/", 1)[1])
            return (200, row) if row else (404, {})
        if path.startswith("/api/v1/audit/by-work-ref/"):
            wanted = unquote(path.removeprefix("/api/v1/audit/by-work-ref/"))
            return 200, {"rows": [r for r in self.rows.values() if r["work_ref"] == wanted]}
        if path == "/api/v1/service-principals/grants":
            self.grant_reads.append(query)
            if self.end_grants_after and len(self.grant_reads) > self.end_grants_after[0]:
                for one in self.grants:
                    one.update(self.end_grants_after[1])
            after = self.refuse_grants_after
            if "grants" in self.refused_reads or (
                after is not None and len(self.grant_reads) > after
            ):
                return 403, {"detail": "insufficient_role"}
            if self.grants_code:
                return self.grants_code, {"detail": "unavailable"}
            sub = query.get("principal_sub", [None])[0]
            offset, limit = int(query["offset"][0]), int(query["limit"][0])
            found = [g for g in self.grants if sub is None or g["principal_sub"] == sub]
            return 200, {"grants": found[offset : offset + limit]}
        if path.startswith("/api/v1/targets/") and "target" in self.refused_reads:
            return 403, {"detail": "insufficient_role"}
        if path.startswith("/api/v1/targets/"):
            name = unquote(path.removeprefix("/api/v1/targets/"))
            if name == MARKED_TARGET["name"]:
                return 200, {**MARKED_TARGET, "high_risk": not self.mark_gone}
            return (200, TARGET) if name == TARGET["name"] else (404, {"detail": "not found"})
        if path == "/api/v1/approvals" and LOGINS[login]["role"] == "Reader":
            return 403, {"detail": self.reader_403_detail}
        if path == "/api/v1/approvals" and login in self.approvals_list_fails:
            return 503, {"detail": "unavailable"}
        if path == "/api/v1/approvals":
            wanted = query.get("work_ref", [None])[0]
            status = query.get("status", ["pending"])[0]
            found = [
                r
                for r in self.requests.values()
                if status in ("all", r["status"]) and r["work_ref"] == wanted
            ]
            if self.lookup_empty:
                found = []
            if self.lookup_without_id and status == "all":
                found = [{k: v for k, v in r.items() if k != "id"} for r in found]
            return 200, found
        if path.endswith("/reject"):
            request = self.requests.get(path.split("/")[-2])
            if request is None:
                return 404, {}
            if self.approved_first:
                request["status"] = "approved"
                return 409, {"detail": "approval_request_already_approved"}
            if self.reject_answer:
                return self.reject_answer
            answer = {"approval_request_id": request["id"], "decision": "rejected"}
            if self.reject_does_nothing:
                return 200, answer
            request["status"] = "rejected"
            request["reason"] = body["reason"]
            return 200, {**answer, "reason": body["reason"]}
        if path.startswith("/api/v1/approvals/"):
            return self.approval(path.rsplit("/", 1)[1], login)
        return 404, {"detail": "no such route"}

    def mcp(self, body: Any, login: str, ref: str) -> tuple[Any, ...]:
        if body.get("method") == "initialize":
            if self.end_grants_on_401 is not None and self._mcp_start_ends_grants == login:
                self._mcp_start_ends_grants = None
                for one in self.grants:
                    one.update(self.end_grants_on_401[2])
            return 200, {"jsonrpc": "2.0", "id": 1, "result": {}}, {"Mcp-Session-Id": "s-1"}
        if body.get("method") != "tools/call":
            return 202, {}
        args = body["params"]["arguments"]
        if body["params"]["name"] == "preview_operation":
            result = self.preview(args, login)
            result["status"] = self.mcp_preview_status or result["status"]
        else:
            result = self.call(args, login, ref, self.column_of(login), "mcp")
        message = {"jsonrpc": "2.0", "id": 2, "result": {"structuredContent": result}}
        return 200, message, {"X-Fake-Sse": "1"}


#: The stand-in meho program. It asks the made-up install's explain route.
CLI_SCRIPT = """#!{python}
import json, os, sys, urllib.request
args = sys.argv[1:]
def flag(name):
    return args[args.index(name) + 1] if name in args else None
body = {{"connector_id": args[2], "op_id": args[3], "groups": [flag("--groups")],
        "principal": flag("--principal")}}
if flag("--via"):
    body["via"] = flag("--via")
request = urllib.request.Request(flag("--backplane") + "/api/v1/policy/explain",
    data=json.dumps(body).encode(), method="POST",
    headers={{"X-Fake-Cli": "1", "Content-Type": "application/json",
             "Meho-Tenant": os.environ.get("MEHO_TENANT", "")}})
print(urllib.request.urlopen(request, timeout=10).read().decode())
"""


def write_cli(folder: Path) -> Path:
    path = folder / "meho"
    path.write_text(CLI_SCRIPT.format(python=sys.executable), encoding="utf-8")
    path.chmod(0o755)
    return path
