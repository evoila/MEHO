# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""#4592 — the company login of the realm stage against a real Keycloak.

One Keycloak runs two realms. Realm ``meho`` comes from the subchart's realm
file, as in ``test_core_bootstrap_keycloak.py``, plus the two roles that
the chart's realm ConfigMap gives ``meho-admin`` when the company login is
on. A second realm, ``company``, plays the company login system: it has a
confidential client for MEHO's Keycloak, two groups and one person. The
realm stage then sets up the company login in realm ``meho`` from the
second realm's discovery document, exactly as the Job does (the stage logs
in as ``meho-admin``, so this also proves that the two roles are enough).

The test drives a browser login with ``httpx``: realm ``meho`` sends the
person straight to the company login (auto-redirect), the person types the
password there, and Keycloak sends them back with a MEHO token. Keycloak
reads the company login's addresses inside the container
(``http://localhost:8080``); the test's browser reaches the same Keycloak at
the mapped port, so it swaps that prefix in every address it calls. Realm
``company`` has that inside address as its front-end address, so its
tokens carry one issuer, whichever port the browser used.

1. A person in a mapped company group gets ``tenant_id``, ``tenant_role``
   and ``groups`` of the mapped MEHO group.
2. After the person leaves the company group and logs in again, the fields
   are gone.
3. A second run changes nothing, and no secret is in the output.
4. A changed ``groupMap`` line changes its mapper and takes the person out
   of the old group; the next login gives the new group only.
5. A removed line removes its mapper and takes the person out of its group;
   the next login gives no MEHO group.
6. With ``autoRedirect`` off, the Keycloak login form shows again, also
   when the request for the discovery document times out.
7. A realm from before the approval sign-in flow gets the flow from the
   next run of the stage, bound to ``meho-cli-approve``.
8. With the company login as the default, the plain login goes straight to
   the company login, and the approval sign-in shows Keycloak's own
   password form.
9. A person with a one-time code signs in for an approval with the password
   and the code, never through the company login, and the token carries the
   approval level ``meho-approve`` and is the proof of an approve. A
   sign-in without ``acr_values`` (a CLI of an earlier release) gets the
   level too.
10. A sign-in through the company login that starts on the approval page
    comes back without the approval level (#6281). MEHO asks for no level
    at an approve, so that token is the proof of an approve too.
11. The console's second sign-in client ``meho-web-approve`` signs in
    through the same approval flow: with the password and the code its
    token carries ``meho-approve``; through the company login it comes
    back without the level. Both are tokens of the console's second
    sign-in (#6282).

Set ``MEHO_TEST_CORE_KEYCLOAK_IMAGE`` to use a mirror of the subchart's
image. Skips when Docker is missing or the container cannot start.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import struct
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx
import pytest
import yaml

from meho_backplane.auth.approval_sign_in import approval_sign_in_auth
from meho_backplane.auth.jwt import clear_jwks_cache, verify_jwt_for_audience
from meho_backplane.auth.operator import TenantRole
from meho_backplane.auth.web_approval_sign_in import is_web_approval_sign_in
from meho_backplane.core.company_login import (
    CLEANUP_CONFIG_KEY,
    MAPPER_PREFIX,
    ROLES,
    SECRET_ENV,
)
from meho_backplane.core.keycloak import (
    ADMIN_SECRET_ENV,
    HttpAdmin,
    Plan,
    RealmStageError,
    finish_realm,
)
from meho_backplane.settings import get_settings
from tests._container_ready import start_test_container
from tests.integration.conftest import DOCKER_AVAILABLE, SKIP_REASON

_SUBCHART = (
    Path(__file__).resolve().parents[3] / "deploy" / "charts" / "meho" / "charts" / "keycloak"
)
_PUBLIC_URL = "https://meho.example.test"
_TENANT_ID = "6b0d7c55-41a8-4b52-9a8e-2f3c1d0e9a77"
# How Keycloak reaches itself inside the container.
_INSIDE = "http://localhost:8080/auth"
_DISCOVERY = f"{_INSIDE}/realms/company/.well-known/openid-configuration"
_BROKER_CLIENT = "meho-broker"
_CALLBACK = "http://127.0.0.1:43123/callback"
_PERSON = "jane"
_APPROVAL_CLIENT = "meho-cli-approve"
_APPROVAL_FLOW = "meho approval sign-in level"


@dataclass(frozen=True)
class _ApprovalClient:
    """An approval sign-in client: its id, its callback, and the env name of its secret."""

    client_id: str
    callback: str
    secret_env: str | None = None


_CLI_APPROVAL = _ApprovalClient(_APPROVAL_CLIENT, _CALLBACK)
_CONSOLE_APPROVAL = _ApprovalClient(
    "meho-web-approve", f"{_PUBLIC_URL}/ui/auth/approval-callback", "MEHO_REALM_WEB_CLIENT_SECRET"
)


@dataclass
class _Keycloak:
    base_url: str
    env: dict[str, str]
    bootstrap: tuple[str, str]
    password: str
    logs: Callable[[], str]
    output: str = ""


class _FakeStore:
    def __init__(self) -> None:
        self.secrets: dict[str, dict[str, str]] = {}

    async def read_data(self, name: str) -> dict[str, str] | None:
        data = self.secrets.get(name)
        return None if data is None else dict(data)

    async def create(self, name: str, data: Mapping[str, str], secret_type: str) -> bool:
        if name in self.secrets:
            return False
        self.secrets[name] = dict(data)
        return True


def _subchart_image() -> str:
    image = yaml.safe_load((_SUBCHART / "values.yaml").read_text())["image"]
    return f"{image['repository']}@{image['digest']}"


def _wait_for_realm(base_url: str, logs: Callable[[], str], timeout: float = 120.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        with contextlib.suppress(httpx.TransportError):
            if httpx.get(f"{base_url}/realms/meho/.well-known/openid-configuration").is_success:
                return
        if time.monotonic() > deadline:
            pytest.fail(f"Keycloak did not serve realm meho in time. Keycloak log:\n{logs()}")
        time.sleep(2)


def _master_headers(kc: _Keycloak) -> dict[str, str]:
    client_id, client_secret = kc.bootstrap
    resp = httpx.post(
        f"{kc.base_url}/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )
    resp.raise_for_status()
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _company_realm(password: str, broker_secret: str) -> dict[str, Any]:
    return {
        "realm": "company",
        "enabled": True,
        "sslRequired": "none",
        "attributes": {"frontendUrl": _INSIDE},
        "groups": [{"name": "acme-ops"}, {"name": "acme-readers"}],
        "clients": [
            {
                "clientId": _BROKER_CLIENT,
                "enabled": True,
                "protocol": "openid-connect",
                "publicClient": False,
                "clientAuthenticatorType": "client-secret",
                "secret": broker_secret,
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "redirectUris": ["*"],
                "protocolMappers": [
                    {
                        "name": "groups",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-group-membership-mapper",
                        "config": {
                            "claim.name": "groups",
                            "full.path": "false",
                            "id.token.claim": "true",
                            "access.token.claim": "true",
                            "userinfo.token.claim": "true",
                        },
                    }
                ],
            }
        ],
        "users": [
            {
                "username": _PERSON,
                "enabled": True,
                "email": "jane@example.com",
                "emailVerified": True,
                "firstName": "Jane",
                "lastName": "Doe",
                "credentials": [{"type": "password", "value": password, "temporary": False}],
                "groups": ["/acme-ops"],
            }
        ],
    }


def _give_meho_admin_the_company_login_roles(kc: _Keycloak) -> None:
    """What the chart's realm ConfigMap does with the company login on.

    The realm file here is the one of an install without the company login,
    so the two roles are given after the import, with the first-start
    account, which the Job's account cannot do for itself.
    """
    headers = _master_headers(kc)
    admin = f"{kc.base_url}/admin/realms/meho"

    def client_uuid(client_id: str) -> str:
        found = httpx.get(f"{admin}/clients", headers=headers, params={"clientId": client_id})
        found.raise_for_status()
        (client,) = found.json()
        return str(client["id"])

    management = client_uuid("realm-management")
    roles = []
    for role in ROLES:
        rep = httpx.get(f"{admin}/clients/{management}/roles/{role}", headers=headers)
        rep.raise_for_status()
        roles.append(rep.json())
    account = httpx.get(
        f"{admin}/clients/{client_uuid('meho-admin')}/service-account-user", headers=headers
    )
    account.raise_for_status()
    httpx.post(
        f"{admin}/users/{account.json()['id']}/role-mappings/clients/{management}",
        headers=headers,
        json=roles,
    ).raise_for_status()


@pytest.fixture(scope="module")
def keycloak() -> Iterator[_Keycloak]:
    """Keycloak with realm ``meho`` imported and realm ``company`` added."""
    if not DOCKER_AVAILABLE:
        pytest.skip(SKIP_REASON)

    from testcontainers.core.container import DockerContainer

    from tests._strategies import wait_for_log_message

    bootstrap = ("meho-bootstrap", secrets.token_hex(16))
    env = {
        "MEHO_REALM_PUBLIC_URL": _PUBLIC_URL,
        "MEHO_REALM_TENANT_ID": _TENANT_ID,
        "MEHO_REALM_TENANT_NAME": "main",
        ADMIN_SECRET_ENV: secrets.token_hex(16),
        "MEHO_REALM_WEB_CLIENT_SECRET": secrets.token_hex(16),
        "MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET": secrets.token_hex(16),
        SECRET_ENV: secrets.token_hex(16),
    }
    image = os.environ.get("MEHO_TEST_CORE_KEYCLOAK_IMAGE") or _subchart_image()

    def make() -> DockerContainer:
        container = (
            DockerContainer(image)
            .with_command("start-dev --import-realm")
            .with_env("KC_HTTP_RELATIVE_PATH", "/auth")
            .with_env("KC_BOOTSTRAP_ADMIN_CLIENT_ID", bootstrap[0])
            .with_env("KC_BOOTSTRAP_ADMIN_CLIENT_SECRET", bootstrap[1])
            .with_volume_mapping(str(_SUBCHART / "files"), "/opt/keycloak/data/import", "ro")
            .with_exposed_ports(8080)
        )
        for name in (
            "MEHO_REALM_PUBLIC_URL",
            "MEHO_REALM_TENANT_ID",
            "MEHO_REALM_TENANT_NAME",
            ADMIN_SECRET_ENV,
            "MEHO_REALM_WEB_CLIENT_SECRET",
            "MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET",
        ):
            container = container.with_env(name, env[name])
        return container

    container = start_test_container(
        make,
        image=image,
        what="Keycloak",
        probe=lambda c: wait_for_log_message(c, "Listening on:", timeout=240),
        timeout=240,
        second_timeout=240,
    )
    try:

        def logs() -> str:
            out, err = container.get_logs()
            lines = (out + err).decode(errors="replace").splitlines()
            return "\n".join(line for line in lines if "WARN" in line or "ERROR" in line)[-4000:]

        host = container.get_container_host_ip()
        base_url = f"http://{host}:{container.get_exposed_port(8080)}/auth"
        _wait_for_realm(base_url, logs)

        kc = _Keycloak(
            base_url=base_url,
            env=env,
            bootstrap=bootstrap,
            password=secrets.token_hex(12),
            logs=logs,
        )
        _give_meho_admin_the_company_login_roles(kc)
        httpx.post(
            f"{base_url}/admin/realms",
            headers=_master_headers(kc),
            json=_company_realm(kc.password, env[SECRET_ENV]),
        ).raise_for_status()
        yield kc
    finally:
        container.stop()


@pytest.fixture(scope="module")
def store() -> _FakeStore:
    return _FakeStore()


def _plan(**company: Any) -> Plan:
    return Plan.model_validate(
        {
            "keycloak_url": "unused-here",
            "realm_file": str(_SUBCHART / "files" / "meho-realm.json"),
            "first_login_secret": "rel-core-first-login",
            "admin_username": "admin",
            "console_admin_secret": "rel-core-console-admin",
            "console_admin_username": "console-admin",
            "company_login": {
                "enabled": True,
                "discovery_url": _DISCOVERY,
                "client_id": _BROKER_CLIENT,
                "group_map": {"acme-ops": "MEHO-Operators", "acme-readers": "MEHO-Readers"},
                **company,
            },
        }
    )


async def _run_stage(kc: _Keycloak, store: _FakeStore, **company: Any) -> None:
    # No first-start account in the env: the stage logs in as meho-admin, as
    # every run after the first one does.
    async with httpx.AsyncClient(base_url=kc.base_url, timeout=30) as http:
        await finish_realm(_plan(**company), kc.env, HttpAdmin(http), store)


class _Browser:
    """Just enough browser for Keycloak's login pages.

    It keeps its own cookies by name and path: Keycloak marks its cookies
    ``Secure`` when the host is ``localhost``, and httpx would then not send
    them over plain HTTP.
    """

    def __init__(self, kc: _Keycloak) -> None:
        self.kc = kc
        self.http = httpx.Client(timeout=30)
        self.cookies: dict[tuple[str, str], str] = {}

    def close(self) -> None:
        self.http.close()

    def send(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        url = url.replace(_INSIDE, self.kc.base_url)
        path = urlsplit(url).path
        cookie = "; ".join(f"{n}={v}" for (n, p), v in self.cookies.items() if path.startswith(p))
        headers = {"Cookie": cookie} if cookie else {}
        response = self.http.request(method, url, headers=headers, **kwargs)
        self.http.cookies.clear()
        for raw in response.headers.get_list("set-cookie"):
            parsed: SimpleCookie = SimpleCookie()
            parsed.load(raw)
            for name, morsel in parsed.items():
                key = (name, morsel["path"] or "/")
                gone = morsel["max-age"] == "0" or "1970" in morsel["expires"]
                if gone or not morsel.value:
                    self.cookies.pop(key, None)
                else:
                    self.cookies[key] = morsel.value
        return response


def _page_text(page: str) -> str:
    title = re.search(r"<title>(.*?)</title>", page, re.S)
    text = " ".join(re.sub(r"<[^>]+>", " ", page).split())
    return f"{title.group(1).strip() if title else '?'}: {text[:1500]}"


def _form(page: str, form_id: str) -> str:
    tag = re.search(rf'<form\b[^>]*\bid="{form_id}"[^>]*>', page)
    action = re.search(r'\baction="([^"]+)"', tag.group(0)) if tag else None
    if action is None:
        pytest.fail(f"no form {form_id} on the page {_page_text(page)}")
    return html.unescape(action.group(1))


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _start_login(browser: _Browser, challenge: str) -> httpx.Response:
    return browser.send(
        "GET",
        f"{browser.kc.base_url}/realms/meho/protocol/openid-connect/auth",
        params={
            "client_id": "meho-mcp",
            "response_type": "code",
            "redirect_uri": _CALLBACK,
            "scope": "openid",
            "state": secrets.token_hex(8),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )


def _company_login(kc: _Keycloak) -> dict[str, Any]:
    """A browser login through the company login; returns the MEHO token's claims."""
    verifier, challenge = _pkce()
    browser = _Browser(kc)
    seen: list[str] = []
    try:
        response = _start_login(browser, challenge)
        code = ""
        for _ in range(25):
            if response.is_redirect:
                location = urljoin(str(response.url), response.headers["location"])
                seen.append(urlsplit(location).path)
                if location.startswith(_CALLBACK):
                    query = parse_qs(urlsplit(location).query)
                    assert "code" in query, location
                    code = query["code"][0]
                    break
                response = browser.send("GET", location)
                continue
            if response.status_code != 200 or "/realms/company/" not in str(response.url):
                # Only the company login may show a page: its password form.
                pytest.fail(
                    f"{response.status_code} after {seen}: {_page_text(response.text)}\n"
                    f"Keycloak log:\n{kc.logs()}"
                )
            response = browser.send(
                "POST",
                _form(response.text, "kc-form-login"),
                data={"username": _PERSON, "password": kc.password, "credentialId": ""},
            )
        assert code, seen
        assert any("/realms/meho/broker/company/" in path for path in seen), seen
    finally:
        browser.close()
    token = httpx.post(
        f"{kc.base_url}/realms/meho/protocol/openid-connect/token",
        data={
            "grant_type": "authorization_code",
            "client_id": "meho-mcp",
            "code": code,
            "redirect_uri": _CALLBACK,
            "code_verifier": verifier,
        },
    )
    assert token.status_code == 200, token.text
    access = token.json()["access_token"]
    payload = access.split(".")[1]
    claims: dict[str, Any] = json.loads(
        base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    )
    claims["_raw"] = access
    return claims


def _company_groups(kc: _Keycloak, names: list[str]) -> None:
    """Put the person into exactly these groups of realm ``company``."""
    headers = _master_headers(kc)
    company = f"{kc.base_url}/admin/realms/company"
    (person,) = httpx.get(
        f"{company}/users", headers=headers, params={"username": _PERSON, "exact": "true"}
    ).json()
    for group in httpx.get(f"{company}/users/{person['id']}/groups", headers=headers).json():
        httpx.delete(
            f"{company}/users/{person['id']}/groups/{group['id']}", headers=headers
        ).raise_for_status()
    groups = {g["name"]: g["id"] for g in httpx.get(f"{company}/groups", headers=headers).json()}
    for name in names:
        httpx.put(
            f"{company}/users/{person['id']}/groups/{groups[name]}", headers=headers
        ).raise_for_status()


def _meho_admin_headers(kc: _Keycloak) -> dict[str, str]:
    resp = httpx.post(
        f"{kc.base_url}/realms/meho/protocol/openid-connect/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "meho-admin",
            "client_secret": kc.env[ADMIN_SECRET_ENV],
        },
    )
    resp.raise_for_status()
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _meho_groups(kc: _Keycloak) -> list[str]:
    """The person's groups in realm ``meho``, read with the Job's account."""
    headers = _meho_admin_headers(kc)
    admin = f"{kc.base_url}/admin/realms/meho"
    (person,) = httpx.get(
        f"{admin}/users", headers=headers, params={"username": _PERSON, "exact": "true"}
    ).json()
    groups = httpx.get(f"{admin}/users/{person['id']}/groups", headers=headers)
    groups.raise_for_status()
    return sorted(g["name"] for g in groups.json())


def _mappers(kc: _Keycloak) -> dict[str, dict[str, Any]]:
    resp = httpx.get(
        f"{kc.base_url}/admin/realms/meho/identity-provider/instances/company/mappers",
        headers=_meho_admin_headers(kc),
    )
    resp.raise_for_status()
    return {m["name"]: m for m in resp.json()}


def _snapshot(kc: _Keycloak) -> dict[str, Any]:
    headers = _meho_admin_headers(kc)
    admin = f"{kc.base_url}/admin/realms/meho"
    executions = httpx.get(f"{admin}/authentication/flows/browser/executions", headers=headers)
    executions.raise_for_status()
    redirector = next(
        e for e in executions.json() if e["providerId"] == "identity-provider-redirector"
    )
    config = None
    if redirector.get("authenticationConfig"):
        config = httpx.get(
            f"{admin}/authentication/config/{redirector['authenticationConfig']}",
            headers=headers,
        ).json()
    provider = httpx.get(f"{admin}/identity-provider/instances/company", headers=headers)
    provider.raise_for_status()
    return {"provider": provider.json(), "mappers": _mappers(kc), "redirect": config}


async def test_first_run_sets_up_the_company_login(
    keycloak: _Keycloak, store: _FakeStore, capfd: pytest.CaptureFixture[str]
) -> None:
    await _run_stage(keycloak, store)
    keycloak.output = capfd.readouterr().out

    assert "login: meho-admin" in keycloak.output
    assert "identity provider company: created" in keycloak.output
    assert "auto-redirect: set to company" in keycloak.output
    state = _snapshot(keycloak)
    config = state["provider"]["config"]
    assert config["issuer"] == f"{_INSIDE}/realms/company"
    assert (config["pkceEnabled"], config["pkceMethod"]) == ("true", "S256")
    assert (config["validateSignature"], config["useJwksUrl"]) == ("true", "true")
    assert config["syncMode"] == "FORCE"
    assert state["provider"]["trustEmail"] is False
    assert set(state["mappers"]) == {f"{MAPPER_PREFIX}acme-ops", f"{MAPPER_PREFIX}acme-readers"}
    assert state["redirect"]["config"]["defaultProvider"] == "company"


async def test_a_person_in_a_mapped_group_gets_the_meho_group(
    keycloak: _Keycloak, monkeypatch: pytest.MonkeyPatch
) -> None:
    claims = _company_login(keycloak)

    assert claims["tenant_id"] == _TENANT_ID
    assert claims["tenant_role"] == "operator"
    assert claims["groups"] == ["MEHO-Operators"]
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", f"{keycloak.base_url}/realms/meho")
    get_settings.cache_clear()
    clear_jwks_cache()
    operator = await verify_jwt_for_audience(
        f"Bearer {claims['_raw']}", expected_audience="meho-backplane"
    )
    assert str(operator.tenant_id) == _TENANT_ID
    assert operator.tenant_role is TenantRole.OPERATOR


def test_after_leaving_the_company_group_the_fields_are_gone(keycloak: _Keycloak) -> None:
    _company_groups(keycloak, [])

    claims = _company_login(keycloak)

    assert "tenant_id" not in claims
    assert "tenant_role" not in claims
    assert not claims.get("groups")


async def test_second_run_changes_nothing_and_prints_no_secret(
    keycloak: _Keycloak, store: _FakeStore, capfd: pytest.CaptureFixture[str]
) -> None:
    before = _snapshot(keycloak)
    secrets_before = {k: dict(v) for k, v in store.secrets.items()}
    capfd.readouterr()

    await _run_stage(keycloak, store)

    output = capfd.readouterr().out
    for word in ("created", "updated", "removed", "set to"):
        assert word not in output, output
    assert "identity provider company: kept (secret set)" in output
    assert _snapshot(keycloak) == before
    assert store.secrets == secrets_before
    for value in [*keycloak.env.values(), keycloak.password]:
        assert value not in output + keycloak.output
    # The company login's client secret still works from Keycloak's side.
    introspect = f"{keycloak.base_url}/realms/meho/protocol/openid-connect/token/introspect"
    for client_id, key in (
        ("meho-admin", ADMIN_SECRET_ENV),
        ("meho-web", "MEHO_REALM_WEB_CLIENT_SECRET"),
        ("meho-check-runner", "MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET"),
    ):
        status = httpx.post(
            introspect,
            data={"token": "x", "client_id": client_id, "client_secret": keycloak.env[key]},
        ).status_code
        assert status == 200, client_id


async def test_a_changed_line_changes_its_mapper_and_takes_the_old_group_away(
    keycloak: _Keycloak, store: _FakeStore, capfd: pytest.CaptureFixture[str]
) -> None:
    _company_groups(keycloak, ["acme-ops"])
    assert _company_login(keycloak)["groups"] == ["MEHO-Operators"]
    ops_id = _mappers(keycloak)[f"{MAPPER_PREFIX}acme-ops"]["id"]
    capfd.readouterr()

    await _run_stage(
        keycloak, store, group_map={"acme-ops": "MEHO-Admins", "acme-readers": "MEHO-Readers"}
    )

    output = capfd.readouterr().out
    assert f"mapper {MAPPER_PREFIX}acme-ops: updated" in output
    assert "group /MEHO-Operators: 1 company login member(s) removed" in output
    mappers = _mappers(keycloak)
    assert mappers[f"{MAPPER_PREFIX}acme-ops"]["id"] == ops_id
    assert mappers[f"{MAPPER_PREFIX}acme-ops"]["config"]["group"] == "/MEHO-Admins"
    assert _meho_groups(keycloak) == []
    claims = _company_login(keycloak)
    assert claims["groups"] == ["MEHO-Admins"]
    assert claims["tenant_role"] == "tenant_admin"


async def test_a_removed_line_removes_its_mapper_and_takes_its_group_away(
    keycloak: _Keycloak, store: _FakeStore, capfd: pytest.CaptureFixture[str]
) -> None:
    _company_groups(keycloak, ["acme-readers"])
    assert _company_login(keycloak)["groups"] == ["MEHO-Readers"]
    capfd.readouterr()

    await _run_stage(keycloak, store, group_map={"acme-ops": "MEHO-Admins"})

    output = capfd.readouterr().out
    assert f"mapper {MAPPER_PREFIX}acme-readers: removed" in output
    assert "group /MEHO-Readers: 1 company login member(s) removed" in output
    assert set(_mappers(keycloak)) == {f"{MAPPER_PREFIX}acme-ops"}
    assert _meho_groups(keycloak) == []
    claims = _company_login(keycloak)
    assert "tenant_id" not in claims
    assert "tenant_role" not in claims
    assert not claims.get("groups")


class _LeavingGroupsTimesOut(httpx.AsyncHTTPTransport):
    """Keycloak answers, except that the requests that take a person out of
    a group time out: the Job stops in the middle of the group cleanup."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "DELETE" and "/users/" in path and "/groups/" in path:
            raise httpx.ReadTimeout("Keycloak does not answer", request=request)
        return await super().handle_async_request(request)


async def test_a_cleanup_that_times_out_is_finished_at_the_next_run(
    keycloak: _Keycloak, store: _FakeStore, capfd: pytest.CaptureFixture[str]
) -> None:
    _company_groups(keycloak, ["acme-ops"])
    assert _company_login(keycloak)["groups"] == ["MEHO-Admins"]
    capfd.readouterr()

    async with httpx.AsyncClient(
        base_url=keycloak.base_url, timeout=30, transport=_LeavingGroupsTimesOut()
    ) as http:
        with pytest.raises(RealmStageError, match="ReadTimeout"):
            await finish_realm(
                _plan(group_map={"acme-ops": "MEHO-Operators"}),
                keycloak.env,
                HttpAdmin(http),
                store,
            )

    # The mapper already points at the new group, so it no longer says which
    # group it granted; the note on the provider does.
    assert _mappers(keycloak)[f"{MAPPER_PREFIX}acme-ops"]["config"]["group"] == "/MEHO-Operators"
    assert _meho_groups(keycloak) == ["MEHO-Admins"]
    note = _snapshot(keycloak)["provider"]["config"][CLEANUP_CONFIG_KEY]
    assert json.loads(note) == ["/MEHO-Admins"]
    capfd.readouterr()

    await _run_stage(keycloak, store, group_map={"acme-ops": "MEHO-Operators"})

    output = capfd.readouterr().out
    assert "identity provider company: finishing the group cleanup of an earlier run" in output
    assert "group /MEHO-Admins: 1 company login member(s) removed" in output
    assert _meho_groups(keycloak) == []
    assert CLEANUP_CONFIG_KEY not in _snapshot(keycloak)["provider"]["config"]
    claims = _company_login(keycloak)
    assert claims["groups"] == ["MEHO-Operators"]
    assert claims["tenant_role"] == "operator"


def _login_form_shows(kc: _Keycloak) -> None:
    browser = _Browser(kc)
    try:
        response = _start_login(browser, _pkce()[1])
    finally:
        browser.close()
    assert response.status_code == 200, response.headers.get("location")
    assert "/realms/meho/" in _form(response.text, "kc-form-login")


async def test_auto_redirect_off_shows_the_keycloak_login_form_again(
    keycloak: _Keycloak, store: _FakeStore, capfd: pytest.CaptureFixture[str]
) -> None:
    await _run_stage(keycloak, store, group_map={"acme-ops": "MEHO-Admins"}, auto_redirect=False)
    assert "auto-redirect: removed" in capfd.readouterr().out
    _login_form_shows(keycloak)


class _DiscoveryTimesOut(httpx.AsyncHTTPTransport):
    """Keycloak answers, except that the request for the discovery document
    times out, as it does when Keycloak waits for a company login that is
    down longer than the Job waits for Keycloak."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/identity-provider/import-config"):
            raise httpx.ReadTimeout("the company login does not answer", request=request)
        return await super().handle_async_request(request)


async def test_auto_redirect_off_works_while_the_company_login_does_not_answer(
    keycloak: _Keycloak, store: _FakeStore, capfd: pytest.CaptureFixture[str]
) -> None:
    await _run_stage(keycloak, store, group_map={"acme-ops": "MEHO-Admins"})
    assert "auto-redirect: set to company" in capfd.readouterr().out
    before = _snapshot(keycloak)

    async with httpx.AsyncClient(
        base_url=keycloak.base_url, timeout=30, transport=_DiscoveryTimesOut()
    ) as http:
        await finish_realm(
            _plan(group_map={"acme-ops": "MEHO-Admins"}, auto_redirect=False),
            keycloak.env,
            HttpAdmin(http),
            store,
        )

    output = capfd.readouterr().out
    assert "discovery document not readable, kept the saved addresses" in output
    assert "auto-redirect: removed" in output
    after = _snapshot(keycloak)
    assert after["provider"] == before["provider"]
    assert after["redirect"] is None
    _login_form_shows(keycloak)


def _start_approval_sign_in(
    browser: _Browser,
    challenge: str,
    *,
    acr_values: bool = True,
    client: _ApprovalClient = _CLI_APPROVAL,
    **extra: str,
) -> httpx.Response:
    """The request ``meho approvals approve`` sends: the approval client, PKCE,
    ``prompt=login``, ``max_age=0`` and ``acr_values=meho-approve``. Without
    *acr_values* it is the request of a CLI of an earlier release. *extra*
    adds query parameters, such as ``kc_idp_hint``."""
    if acr_values:
        extra = {"acr_values": "meho-approve", **extra}
    return browser.send(
        "GET",
        f"{browser.kc.base_url}/realms/meho/protocol/openid-connect/auth",
        params={
            "client_id": client.client_id,
            "response_type": "code",
            "redirect_uri": client.callback,
            "scope": "openid",
            "state": secrets.token_hex(8),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "login",
            "max_age": "0",
            **extra,
        },
    )


def _follow_inside_the_realm(
    browser: _Browser, response: httpx.Response, callback: str = _CALLBACK
) -> tuple[httpx.Response, list[str]]:
    """Follow redirects until a page, the company login or the callback; return the paths seen."""
    seen: list[str] = []
    for _ in range(5):
        if not response.is_redirect:
            break
        location = urljoin(str(response.url), response.headers["location"])
        seen.append(urlsplit(location).path)
        if "/realms/meho/broker/" in location or location.startswith(callback):
            break
        response = browser.send("GET", location)
    return response, seen


def _approval_token(
    kc: _Keycloak, client: _ApprovalClient, code: str, verifier: str
) -> dict[str, Any]:
    """Exchange the approval sign-in's *code*; return the access token's claims (and ``_raw``)."""
    data = {
        "grant_type": "authorization_code",
        "client_id": client.client_id,
        "code": code,
        "redirect_uri": client.callback,
        "code_verifier": verifier,
    }
    if client.secret_env:
        data["client_secret"] = kc.env[client.secret_env]
    token = httpx.post(f"{kc.base_url}/realms/meho/protocol/openid-connect/token", data=data)
    assert token.status_code == 200, token.text
    access = token.json()["access_token"]
    payload = access.split(".")[1]
    claims: dict[str, Any] = json.loads(
        base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    )
    claims["_raw"] = access
    return claims


def _approval_client(kc: _Keycloak, client_id: str = _APPROVAL_CLIENT) -> dict[str, Any]:
    admin = f"{kc.base_url}/admin/realms/meho"
    headers = _master_headers(kc)
    (found,) = httpx.get(f"{admin}/clients", headers=headers, params={"clientId": client_id}).json()
    client = httpx.get(f"{admin}/clients/{found['id']}", headers=headers)
    client.raise_for_status()
    return dict(client.json())


def _flow_ids(kc: _Keycloak) -> dict[str, str]:
    flows = httpx.get(
        f"{kc.base_url}/admin/realms/meho/authentication/flows", headers=_master_headers(kc)
    )
    flows.raise_for_status()
    return {flow["alias"]: flow["id"] for flow in flows.json()}


def _take_the_approval_flow_out(kc: _Keycloak) -> None:
    """Make the realm look like one from before the approval sign-in flow.

    The client loses its flow binding first: Keycloak does not delete a flow
    that a client uses. An empty value removes a binding; an empty map
    changes nothing. Then the flow goes, with its sub-flow.
    """
    admin = f"{kc.base_url}/admin/realms/meho"
    headers = _master_headers(kc)
    # The console's approval client is bound to the same flow (#6282).
    for client_id in (_APPROVAL_CLIENT, _CONSOLE_APPROVAL.client_id):
        client = _approval_client(kc, client_id)
        client["authenticationFlowBindingOverrides"] = {"browser": ""}
        httpx.put(
            f"{admin}/clients/{client['id']}", headers=headers, json=client
        ).raise_for_status()
        assert _approval_client(kc, client_id).get("authenticationFlowBindingOverrides", {}) == {}
    for alias in (
        _APPROVAL_FLOW,
        f"{_APPROVAL_FLOW} - level 2",
        f"{_APPROVAL_FLOW} - one-time code",
    ):
        flow_id = _flow_ids(kc).get(alias)
        if flow_id is not None:
            gone = httpx.delete(f"{admin}/authentication/flows/{flow_id}", headers=headers)
            gone.raise_for_status()
    assert not {alias for alias in _flow_ids(kc) if alias.startswith(_APPROVAL_FLOW)}


async def test_the_stage_gives_an_older_realm_the_approval_flow(
    keycloak: _Keycloak, store: _FakeStore, capfd: pytest.CaptureFixture[str]
) -> None:
    """A realm from before the approval sign-in flow gets it from the next run of the
    stage, and the approval client signs in with it from then on."""
    _take_the_approval_flow_out(keycloak)
    capfd.readouterr()

    await _run_stage(keycloak, store)

    output = capfd.readouterr().out
    assert f"login flow {_APPROVAL_FLOW}: created" in output
    assert f"client {_APPROVAL_CLIENT}: kept (login flow set" in output
    assert _approval_client(keycloak)["authenticationFlowBindingOverrides"] == {
        "browser": _flow_ids(keycloak)[_APPROVAL_FLOW]
    }
    assert _snapshot(keycloak)["redirect"]["config"]["defaultProvider"] == "company"


def test_approval_sign_in_shows_the_password_form_while_the_login_goes_to_the_company_login(
    keycloak: _Keycloak,
) -> None:
    """With the company login as the default, the plain login goes straight to it,
    and the approval sign-in still shows Keycloak's own password form."""
    browser = _Browser(keycloak)
    try:
        login, login_seen = _follow_inside_the_realm(browser, _start_login(browser, _pkce()[1]))
        approval, approval_seen = _follow_inside_the_realm(
            browser, _start_approval_sign_in(browser, _pkce()[1])
        )
    finally:
        browser.close()

    assert any("/realms/meho/broker/company/" in path for path in login_seen), (
        login_seen,
        _page_text(login.text),
    )
    assert not any("/broker/" in path for path in approval_seen), approval_seen
    assert approval.status_code == 200, approval.headers.get("location")
    assert "/realms/meho/" in _form(approval.text, "kc-form-login")


def _one_time_code(secret: str) -> str:
    """The code an authenticator app shows now for *secret* (TOTP, SHA-1, 6 digits,
    30 seconds; Keycloak takes the secret's bytes as the key)."""
    counter = int(time.time()) // 30
    digest = hmac.new(secret.encode(), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def _person_with_a_code(kc: _Keycloak, username: str) -> tuple[str, str]:
    """A person in realm ``meho`` with a password and a one-time code set up.

    Returns the password and the code's secret. Both are made up here.
    """
    password = secrets.token_urlsafe(18)
    code_secret = secrets.token_urlsafe(20)
    httpx.post(
        f"{kc.base_url}/admin/realms/meho/users",
        headers=_master_headers(kc),
        json={
            "username": username,
            "enabled": True,
            "email": f"{username}@example.com",
            "emailVerified": True,
            "firstName": "Test",
            "lastName": username,
            "credentials": [
                {"type": "password", "value": password, "temporary": False},
                {
                    "type": "otp",
                    "userLabel": "authenticator app",
                    "secretData": json.dumps({"value": code_secret}),
                    "credentialData": json.dumps(
                        {
                            "subType": "totp",
                            "digits": 6,
                            "counter": 0,
                            "period": 30,
                            "algorithm": "HmacSHA1",
                        }
                    ),
                },
            ],
            "groups": ["/MEHO-Operators"],
        },
    ).raise_for_status()
    return password, code_secret


def _approval_sign_in(
    kc: _Keycloak,
    username: str,
    password: str,
    code_secret: str,
    *,
    acr_values: bool = True,
    client: _ApprovalClient = _CLI_APPROVAL,
) -> dict[str, Any]:
    """The browser sign-in of ``meho approvals approve``; returns the token's claims.

    Without *acr_values* it is the sign-in of a CLI of an earlier release.
    Fails when a page other than the password form or the code form shows,
    or when the sign-in passes through the company login.
    """
    verifier, challenge = _pkce()
    browser = _Browser(kc)
    seen: list[str] = []
    pages: list[str] = []
    code = ""
    try:
        response = _start_approval_sign_in(browser, challenge, acr_values=acr_values, client=client)
        for _ in range(10):
            if response.is_redirect:
                location = urljoin(str(response.url), response.headers["location"])
                seen.append(urlsplit(location).path)
                if location.startswith(client.callback):
                    query = parse_qs(urlsplit(location).query)
                    assert "code" in query, location
                    code = query["code"][0]
                    break
                response = browser.send("GET", location)
                continue
            if response.status_code != 200:
                pytest.fail(
                    f"{response.status_code} after {seen}: {_page_text(response.text)}\n"
                    f"Keycloak log:\n{kc.logs()}"
                )
            if 'id="kc-form-login"' in response.text:
                pages.append("password")
                response = browser.send(
                    "POST",
                    _form(response.text, "kc-form-login"),
                    data={"username": username, "password": password, "credentialId": ""},
                )
            elif 'id="kc-otp-login-form"' in response.text:
                pages.append("code")
                response = browser.send(
                    "POST",
                    _form(response.text, "kc-otp-login-form"),
                    data={"otp": _one_time_code(code_secret)},
                )
            else:
                pytest.fail(f"unexpected page after {pages}: {_page_text(response.text)}")
    finally:
        browser.close()
    assert code, (seen, pages)
    assert pages == ["password", "code"]
    assert not any("/broker/" in path for path in seen), seen
    return _approval_token(kc, client, code, verifier)


async def test_approval_sign_in_asks_for_the_password_and_the_code_and_passes_the_check(
    keycloak: _Keycloak, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A person with a one-time code signs in for an approval with the password and
    the code, not through the company login, and MEHO accepts the token as the proof
    of an approve."""
    password, code_secret = _person_with_a_code(keycloak, "code-person")

    claims = _approval_sign_in(keycloak, "code-person", password, code_secret)

    assert claims["azp"] == _APPROVAL_CLIENT
    assert claims["acr"] == "meho-approve"
    assert isinstance(claims["auth_time"], int)
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", f"{keycloak.base_url}/realms/meho")
    get_settings.cache_clear()
    clear_jwks_cache()
    operator = await verify_jwt_for_audience(
        f"Bearer {claims['_raw']}", expected_audience="meho-backplane"
    )
    proof = approval_sign_in_auth(operator, get_settings())
    assert proof.channel == "rest"
    assert proof.method == "approval_sign_in"
    assert proof.auth_time == claims["auth_time"]
    assert proof.acr == "meho-approve"


async def test_an_approval_sign_in_without_acr_values_gets_the_approval_level(
    keycloak: _Keycloak, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A CLI of an earlier release sends no ``acr_values`` (#6281).

    The approval client's own flow still runs its level step, so the token
    carries ``acr`` ``meho-approve``, and MEHO accepts it.
    """
    password, code_secret = _person_with_a_code(keycloak, "older-cli-person")

    claims = _approval_sign_in(
        keycloak, "older-cli-person", password, code_secret, acr_values=False
    )

    assert claims["azp"] == _APPROVAL_CLIENT
    assert claims["acr"] == "meho-approve"
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", f"{keycloak.base_url}/realms/meho")
    get_settings.cache_clear()
    clear_jwks_cache()
    operator = await verify_jwt_for_audience(
        f"Bearer {claims['_raw']}", expected_audience="meho-backplane"
    )
    proof = approval_sign_in_auth(operator, get_settings())
    assert proof.acr == "meho-approve"


def _company_link(page: str) -> str | None:
    """The address of the company login's button on a Keycloak page, or ``None``."""
    link = re.search(r'href="([^"]*/broker/company/login[^"]*)"', page)
    return html.unescape(link.group(1)) if link else None


def _approval_sign_in_through_the_company_login(
    kc: _Keycloak, client: _ApprovalClient = _CLI_APPROVAL, **extra: str
) -> dict[str, Any]:
    """Start on the approval page and sign in through the company login.

    Takes the company login's button on the approval page; the test fails
    when the page has no such button. With ``kc_idp_hint`` in *extra*, a
    redirect straight to the company login is followed too. Returns the
    claims of the approval client's token.
    """
    verifier, challenge = _pkce()
    browser = _Browser(kc)
    seen: list[str] = []
    code = ""
    try:
        page, seen = _follow_inside_the_realm(
            browser,
            _start_approval_sign_in(browser, challenge, client=client, **extra),
            client.callback,
        )
        if page.is_redirect:
            # Keycloak sent the person on to the company login at once.
            response = page
        else:
            assert page.status_code == 200, page.headers.get("location")
            link = _company_link(page.text)
            if link is None:
                pytest.fail(
                    f"the approval page offers no company login button: {_page_text(page.text)}"
                )
            response = browser.send("GET", urljoin(str(page.url), link))
        for _ in range(25):
            if response.is_redirect:
                location = urljoin(str(response.url), response.headers["location"])
                seen.append(urlsplit(location).path)
                if location.startswith(client.callback):
                    query = parse_qs(urlsplit(location).query)
                    assert "code" in query, location
                    code = query["code"][0]
                    break
                response = browser.send("GET", location)
                continue
            if response.status_code != 200 or "/realms/company/" not in str(response.url):
                pytest.fail(
                    f"{response.status_code} after {seen}: {_page_text(response.text)}\n"
                    f"Keycloak log:\n{kc.logs()}"
                )
            response = browser.send(
                "POST",
                _form(response.text, "kc-form-login"),
                data={"username": _PERSON, "password": kc.password, "credentialId": ""},
            )
    finally:
        browser.close()
    assert code, seen
    assert any("/realms/meho/broker/company/" in path for path in seen), seen
    return _approval_token(kc, client, code, verifier)


@pytest.mark.parametrize("extra", [{}, {"kc_idp_hint": "company"}], ids=["button", "kc_idp_hint"])
async def test_a_company_login_from_the_approval_page_gets_no_approval_level_and_approves(
    keycloak: _Keycloak, monkeypatch: pytest.MonkeyPatch, extra: dict[str, str]
) -> None:
    """The approval level comes only from the approval flow's own steps (#6281).

    A person who uses the company login's button on the approval page signs
    in, and the token has no approval level. MEHO asks for no level at an
    approve, so the token is the proof of an approve. The same holds when
    the approval link asks for the company login with ``kc_idp_hint``. A
    normal login keeps ``acr`` ``"1"``.
    """
    normal = _company_login(keycloak)
    assert normal["acr"] == "1"

    claims = _approval_sign_in_through_the_company_login(keycloak, **extra)
    assert claims["azp"] == _APPROVAL_CLIENT
    assert claims["acr"] not in {"meho-approve", "meho-touch"}
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", f"{keycloak.base_url}/realms/meho")
    get_settings.cache_clear()
    clear_jwks_cache()
    operator = await verify_jwt_for_audience(
        f"Bearer {claims['_raw']}", expected_audience="meho-backplane"
    )
    proof = approval_sign_in_auth(operator, get_settings())
    assert (proof.channel, proof.method) == ("rest", "approval_sign_in")
    assert proof.acr == claims["acr"]


async def _console_operator(
    claims: Mapping[str, Any], monkeypatch: pytest.MonkeyPatch, kc: _Keycloak
) -> Any:
    """The checked person of a console approval sign-in token."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", f"{kc.base_url}/realms/meho")
    get_settings.cache_clear()
    clear_jwks_cache()
    return await verify_jwt_for_audience(
        f"Bearer {claims['_raw']}", expected_audience="meho-backplane"
    )


async def test_the_console_approval_sign_in_gets_the_level(
    keycloak: _Keycloak, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The console's approval client signs in with the password and the code, never
    through the company login, and its token is a console second sign-in (#6282)."""
    password, code_secret = _person_with_a_code(keycloak, "console-person")

    claims = _approval_sign_in(
        keycloak, "console-person", password, code_secret, client=_CONSOLE_APPROVAL
    )

    assert claims["azp"] == "meho-web-approve"
    assert claims["acr"] == "meho-approve"
    approval = await _console_operator(claims, monkeypatch, keycloak)
    assert is_web_approval_sign_in(approval, get_settings())
    assert approval.acr == "meho-approve"
    assert approval.auth_time == claims["auth_time"]


@pytest.mark.parametrize("extra", [{}, {"kc_idp_hint": "company"}], ids=["button", "kc_idp_hint"])
async def test_a_company_login_from_the_console_approval_page_gets_no_approval_level(
    keycloak: _Keycloak, monkeypatch: pytest.MonkeyPatch, extra: dict[str, str]
) -> None:
    """With the company login connected, a console approval sign-in through it comes
    back without the approval level. It is still a token of the console's second
    sign-in (#6282)."""
    claims = _approval_sign_in_through_the_company_login(keycloak, _CONSOLE_APPROVAL, **extra)

    assert claims["azp"] == "meho-web-approve"
    assert claims["acr"] not in {"meho-approve", "meho-touch"}
    approval = await _console_operator(claims, monkeypatch, keycloak)
    assert is_web_approval_sign_in(approval, get_settings())
    assert approval.acr == claims["acr"]
