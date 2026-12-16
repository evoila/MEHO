# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read the stand-in file of ``policy_plan_e2e.py``.

The stand-in file says, for one install, which real operation stands for
each risk level, each rule of the rule table, each row of an operation
that leaves out a fact (``missing_attribute``), each rule of the high-risk
raise (``high_risk``) and each cell of the level of an imported operation
(``imported_level``, keyed ``<stored>:<facts>``), and which logins make the
calls. It names each login's token by the name of an environment variable:
the file holds no secret. A login may also name a refresh token the same
way; then ``renew`` gives the token address and the client name of the install.
``ca_file`` names the CA that HTTPS trusts, for an install with a CA of its
own. Its shape is in
docs/acceptance/policy-plan-e2e.md and in the example
``scripts/acceptance/policy-plan-e2e.example.yaml``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from policy_plan_install import Hider, Key, Renewal, opener

LOGIN_KINDS = ("person", "agent", "service")
ROLES = ("Reader", "Operator", "Admin", "Platform Admin")

#: The keys of ``callers``: a kind of caller; and the login of a kind of
#: caller that an agent rule names (``*_with_rule``) or that a standing grant
#: covers (``service_agent_with_grant``).
CALLER_KEYS = (
    "person",
    "personal_agent",
    "service_agent",
    "personal_agent_with_rule",
    "service_agent_with_rule",
    "service_agent_with_grant",
)

#: The highest role an agent login acts with: MEHO reads a higher one as Operator.
AGENT_ROLES = ("Reader", "Operator")

#: The keys of ``requesters``: how an approver is related to the request of
#: an agent or service login. The person who writes the stand-in file knows
#: whether MEHO knows the people behind that login; the runner does not.
REQUESTER_KEYS = ("any_agent", "unknown_requester")

#: The only hosts the install address may name with plain http.
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")

#: The six entries of ``rules`` that a stand-in file may no longer have: a
#: rule of a fact that is not declared has no case of its own. A file that
#: still has one stops the run (:func:`_no_retired_rules`).
RETIRED_RULES = (
    "effect_not_declared",
    "runs_caller_code_not_declared",
    "turns_off_safeguard_not_declared",
    "interrupts_service_not_declared",
    "deletes_not_declared",
    "cannot_be_undone_not_declared",
)
#: What the run says then. The names come from :data:`RETIRED_RULES`, not from the file.
RETIRED = (
    "{found}: retired. A rule of a fact that is not declared has no case of its own any "
    "more. Remove each of these entries. In their place, the part missing_attribute names "
    "one operation for each row of an operation that leaves out a fact{rows} (see "
    'docs/acceptance/policy-plan-e2e.md, "Write the stand-in file")'
)


class StandInError(ValueError):
    """The stand-in file is wrong, or a variable it names is not set.

    Its text names a place only with the words of this module (section and
    key names such as ``logins`` or ``callers``) and with positions, never
    with a name, key, value or tag from the file.
    """


#: The fixed sentence of every fault met while reading the stand-in file.
CANNOT_USE = "the stand-in file cannot be used"


@dataclass(frozen=True)
class Login:
    name: str
    kind: str
    role: str
    #: The login's token, renewed during the run when it has a refresh token.
    key: Key


@dataclass(frozen=True)
class Operation:
    connector: str
    op_id: str
    target: str | None = None
    params: dict[str, Any] = field(default_factory=dict)
    may_run: bool = False

    def body(self) -> dict[str, Any]:
        """The body of a call or a preview."""
        body: dict[str, Any] = {
            "connector_id": self.connector,
            "op_id": self.op_id,
            "params": self.params,
        }
        if self.target:
            body["target"] = self.target
        return body


@dataclass(frozen=True)
class StandIn:
    install: str
    cli: str | None
    tenant: str | None
    admin: Login
    callers: dict[str, Login]
    roles: dict[str, Login]
    levels: dict[str, Operation]
    rules: dict[str, Operation]
    logins: dict[str, Login]
    #: row of ``missing_attribute`` -> the operation that stands for it.
    missing_attribute: dict[str, Operation] = field(default_factory=dict)
    #: rule of ``high_risk`` -> the operation that stands for it.
    high_risk: dict[str, Operation] = field(default_factory=dict)
    #: cell of ``imported_level`` (``<stored>:<facts>``) -> the operation that stands for it.
    imported_level: dict[str, Operation] = field(default_factory=dict)
    requesters: dict[str, Login] = field(default_factory=dict)
    #: The PEM file of the CA that HTTPS trusts (None: the system's CA list).
    ca_file: str | None = None
    #: Where a login renews its token (None: no login renews).
    renew: Renewal | None = None


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise StandInError(f"{where}: must be a text")
    return value.strip()


def _secret(env: Mapping[str, str], name: Any, where: str, hider: Hider) -> str:
    variable = _text(name, where)
    value = env.get(variable, "")
    if not value:
        raise StandInError(f"{where}: the variable it names is not set")
    hider.add(value)
    return value


def _login(
    name: str,
    position: int,
    data: Any,
    env: Mapping[str, str],
    hider: Hider,
    renewal: Renewal | None,
) -> Login:
    where = f"logins (entry {position})"
    if not isinstance(data, dict):
        raise StandInError(f"{where}: must be a mapping")
    kind = data.get("kind")
    if kind not in LOGIN_KINDS:
        raise StandInError(f"{where}.kind: one of {', '.join(LOGIN_KINDS)}")
    role = data.get("role")
    if role not in ROLES:
        raise StandInError(f"{where}.role: one of {', '.join(ROLES)}")
    if kind == "agent" and role not in AGENT_ROLES:
        raise StandInError(
            f"{where}.role: an agent login acts as an Operator at most; "
            f"one of {', '.join(AGENT_ROLES)}"
        )
    token = _secret(env, data.get("token_env"), f"{where}.token_env", hider)
    refresh = None
    if data.get("refresh_token_env") is not None:
        if renewal is None:
            raise StandInError(f"{where}.refresh_token_env: needs renew (token_url and client_id)")
        refresh = _secret(env, data["refresh_token_env"], f"{where}.refresh_token_env", hider)
    return Login(name=name, kind=kind, role=role, key=Key(name, token, hider, refresh, renewal))


def _operation(where: str, data: Any) -> Operation:
    if not isinstance(data, dict):
        raise StandInError(f"{where}: must be a mapping")
    params = data.get("params", {})
    if not isinstance(params, dict):
        raise StandInError(f"{where}.params: must be a mapping")
    may_run = data.get("may_run", False)
    if not isinstance(may_run, bool):
        raise StandInError(f"{where}.may_run: true or false")
    target = data.get("target")
    return Operation(
        connector=_text(data.get("connector"), f"{where}.connector"),
        op_id=_text(data.get("op_id"), f"{where}.op_id"),
        target=_text(target, f"{where}.target") if target is not None else None,
        params=params,
        may_run=may_run,
    )


def _pick(
    logins: dict[str, Login], data: Any, where: str, keys: tuple[str, ...]
) -> dict[str, Login]:
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise StandInError(f"{where}: must be a mapping")
    picked = {}
    for position, (key, name) in enumerate(data.items(), start=1):
        if key not in keys:
            raise StandInError(
                f"{where} (entry {position}): not a known key; known: {', '.join(keys)}"
            )
        if name not in logins:
            raise StandInError(f"{where}.{key}: names no login of the file")
        picked[key] = logins[name]
    return picked


def _check_callers(callers: dict[str, Login]) -> None:
    """Check the kind of each caller's login, also of the logins with a rule or a grant."""
    for key, login in callers.items():
        kind = key.removesuffix("_with_rule").removesuffix("_with_grant")
        if kind == "person" and login.kind != "person":
            raise StandInError(f"callers.{key}: a person's login")
        if kind == "personal_agent" and login.kind != "person":
            raise StandInError(f"callers.{key}: a person's login (its token is the personal agent)")
        if kind == "service_agent" and login.kind == "person":
            raise StandInError(f"callers.{key}: an agent or service login")
        if key == "service_agent_with_grant" and login.kind != "service":
            # MEHO reads standing grants only for a call of a service login.
            raise StandInError(f"callers.{key}: a service login (kind: service)")


def _requesters(logins: dict[str, Login], data: Any) -> dict[str, Login]:
    requesters = _pick(logins, data, "requesters", REQUESTER_KEYS)
    for key, login in requesters.items():
        if login.kind == "person":
            raise StandInError(f"requesters.{key}: an agent or service login")
    return requesters


def _address(value: Any, where: str) -> str:
    """*value* as it is written, when it is a safe address."""
    url = _text(value, where)
    parts = urlsplit(url)
    if parts.username or parts.password:
        raise StandInError(f"{where}: no user name or password in the address")
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS):
        return url
    raise StandInError(
        f"{where}: must be https://, or http:// for localhost or the loopback address"
    )


def _renewal(data: Any, ca_file: str | None) -> Renewal | None:
    """The token address and the client name of the install (``renew``), when given."""
    if data is None:
        return None
    if not isinstance(data, dict):
        raise StandInError("renew: must be a mapping")
    return Renewal(
        token_url=_address(data.get("token_url"), "renew.token_url"),
        client_id=_text(data.get("client_id"), "renew.client_id"),
        ca_file=ca_file,
    )


def _ca_file(value: Any) -> str | None:
    """The PEM file of the CA that HTTPS trusts (``ca_file``), when given and readable."""
    if value is None:
        return None
    path = _text(value, "ca_file")
    try:
        opener(path)
    except (OSError, ValueError):
        raise StandInError("ca_file: must name a readable PEM file with a CA certificate") from None
    return path


def _read(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise StandInError("the file: must be a mapping")
    return data


def _admin(logins: dict[str, Login], name: Any) -> Login:
    if name not in logins:
        raise StandInError("admin: must name a login")
    admin = logins[name]
    if admin.kind != "person" or admin.role not in ("Admin", "Platform Admin"):
        raise StandInError("admin: must be a person with the role Admin or Platform Admin")
    return admin


def _roles(logins: dict[str, Login], data: Any) -> dict[str, Login]:
    roles = _pick(logins, data, "roles", ROLES)
    for role, login in roles.items():
        if login.kind != "person" or login.role != role:
            raise StandInError(f"roles.{role}: a person's login with the role {role}")
    return roles


def _operations(data: Any, part: str, known: list[str]) -> dict[str, Operation]:
    block = data or {}
    if not isinstance(block, dict):
        raise StandInError(f"{part}: must be a mapping")
    for position, key in enumerate(block, start=1):
        if key not in known:
            raise StandInError(
                f"{part} (entry {position}): not a known key; known: {', '.join(known)}"
            )
    return {k: _operation(f"{part}.{k}", v) for k, v in block.items()}


def _no_retired_rules(data: Any, rows: list[str]) -> None:
    """Stop when ``rules`` still has an entry of :data:`RETIRED_RULES`, and name each one found."""
    if not isinstance(data, dict):
        return
    found = [f"rules.{rule}" for rule in RETIRED_RULES if rule in data]
    if found:
        named = f": {', '.join(rows)}" if rows else ""
        raise StandInError(RETIRED.format(found=", ".join(found), rows=named))


def load_stand_in(
    path: Path,
    env: Mapping[str, str],
    hider: Hider,
    levels: list[str],
    rules: list[str],
    missing: list[str] | None = None,
    high_risk: list[str] | None = None,
    imported: list[str] | None = None,
) -> StandIn:
    """Read *path*. Every token and password it names is added to *hider*.

    One catch holds the whole read and check of the file. Its error says a
    fixed sentence, the kind of the fault (its class name), and the line when
    the YAML parser gives one. Only this module's own fault adds where, in
    its own words and positions. No text from the file, and no text of
    another fault, reaches an output.
    """
    try:
        known = {"high_risk": high_risk or [], "imported_level": imported or []}
        return _load(path, env, hider, levels, rules, missing or [], known)
    except StandInError as exc:
        raise StandInError(f"{CANNOT_USE} (StandInError): {exc.args[0]}") from None
    except Exception as exc:
        mark = getattr(exc, "problem_mark", None)
        line = getattr(mark, "line", None)
        where = f", line {line + 1}" if isinstance(line, int) else ""
        raise StandInError(f"{CANNOT_USE} ({type(exc).__name__}{where})") from None


def _load(
    path: Path,
    env: Mapping[str, str],
    hider: Hider,
    levels: list[str],
    rules: list[str],
    missing: list[str],
    known: dict[str, list[str]],
) -> StandIn:
    data = _read(path)
    raw_logins = data.get("logins")
    if not isinstance(raw_logins, dict) or not raw_logins:
        raise StandInError("logins: must name at least one login")
    ca_file = _ca_file(data.get("ca_file"))
    renewal = _renewal(data.get("renew"), ca_file)
    logins = {
        str(n): _login(str(n), i, d, env, hider, renewal)
        for i, (n, d) in enumerate(raw_logins.items(), start=1)
    }
    callers = _pick(logins, data.get("callers"), "callers", CALLER_KEYS)
    _check_callers(callers)
    _no_retired_rules(data.get("rules"), missing)
    cli, tenant = data.get("cli"), data.get("tenant")
    return StandIn(
        install=_address(data.get("install"), "install").rstrip("/"),
        cli=_text(cli, "cli") if cli is not None else None,
        tenant=_text(tenant, "tenant") if tenant is not None else None,
        admin=_admin(logins, data.get("admin")),
        callers=callers,
        roles=_roles(logins, data.get("roles")),
        levels=_operations(data.get("levels"), "levels", levels),
        rules=_operations(data.get("rules"), "rules", rules),
        logins=logins,
        missing_attribute=_operations(data.get("missing_attribute"), "missing_attribute", missing),
        **{part: _operations(data.get(part), part, keys) for part, keys in known.items()},
        requesters=_requesters(logins, data.get("requesters")),
        ca_file=ca_file,
        renew=renewal,
    )
