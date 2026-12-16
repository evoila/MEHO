# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The Vault client follows no redirect.

Two plain HTTP servers on the local host stand in for Vault and for a second
host. Vault answers one request with a redirect: to the second host, or to
another path on its own host. The call ends with a fixed sentence, and the
redirect address gets no request. This holds for a read, a write and the
login, for a person and for an agent, through ``dispatch()``. The unwrap
client of the satellite runner, the scheduler's token client and the health
probe follow no redirect either. Each caller answers the redirect as a
failed Vault call; the scheduler's token check names the redirect as its own
reason. Both clients keep the CA file of hvac.
"""

from __future__ import annotations

import io
import json
import re
import secrets
import subprocess
import sys
import threading
import uuid
from collections.abc import AsyncIterator, Iterator, MutableMapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import hvac.v1
import pytest
import requests
from sqlalchemy import select
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.store_errors import STORE_REDIRECT_TEXT
from meho_backplane.auth.vault import (
    VaultRedirectError,
    _build_client,
    _end_at_redirect,
    vault_readiness_probe,
)
from meho_backplane.connectors._shared.log_host import UNPARSEABLE_ADDRESS
from meho_backplane.connectors._shared.wrapped_creds import (
    WrappedCredentialBackend,
    WrappedCredentialError,
    _build_unwrap_client,
)
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.connectors.vault import VaultConnector, register_vault_typed_operations
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.scheduler.credentials import (
    agent_client_id_from_identity_ref,
    resolve_agent_credentials,
)
from meho_backplane.scheduler.vault_credentials import (
    SchedulerVaultBrokerError,
    renew_scheduler_token,
    vault_path_for_client_id,
    verify_scheduler_token,
    write_agent_secret,
)
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything

pytestmark = pytest.mark.asyncio

_TENANT = uuid.UUID("00000000-0000-0000-0000-00000000f301")
_ITEM = f"tenants/{_TENANT}/app"
_DATA = f"/v1/secret/data/{_ITEM}"
_OTHER_ITEM = "/v1/secret/data/other/app"
_LOGIN = "/v1/auth/jwt/login"
_OTHER_LOGIN = "/v1/auth/other/login"
_CODES = [301, 302, 303, 307, 308]
_REVOKE = "/v1/auth/token/revoke-self"
_AGENT_REF = "agent:made-up-reporter"


def _made_up(name: str) -> str:
    return "-".join(("made", "up", name, secrets.token_hex(6)))


@dataclass
class _Server:
    """What one stand-in server answers, and the paths it received."""

    redirect_from: str = ""
    redirect_status: int = 0
    redirect_to: str = ""
    fail_read: bool = False
    refuse_path: str = ""
    url: str = ""
    paths: list[str] = field(default_factory=list)
    login_reply: str = field(default_factory=lambda: _made_up("login"))


def _handler(state: _Server) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            return

        def _reply(self, status: int, payload: Any = None, location: str = "") -> None:
            data = b"" if payload is None else json.dumps(payload).encode()
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            path = self.path.split("?", 1)[0]
            state.paths.append(path)
            if state.redirect_status and path == state.redirect_from:
                self._reply(state.redirect_status, location=state.redirect_to)
            elif path == state.refuse_path:
                self._reply(403, {"errors": ["permission denied"]})
            elif path.endswith("/login"):
                auth = {"client_token": state.login_reply, "accessor": "a", "policies": []}
                self._reply(200, {"auth": {**auth, "lease_duration": 60}})
            elif path == _REVOKE:
                self._reply(204)
            elif path == "/v1/auth/token/lookup-self":
                self._reply(200, {"data": {"ttl": 60, "renewable": True}})
            elif path == "/v1/auth/token/renew-self":
                self._reply(200, {"auth": {"lease_duration": 60}})
            elif path == "/v1/sys/health":
                self._reply(200, {"initialized": True, "sealed": False})
            elif path == "/v1/sys/wrapping/unwrap":
                self._reply(200, {"data": {"user": "made-up-user"}})
            elif path.startswith("/v1/secret/data/") and self.command == "POST":
                self._reply(200, {"data": {"version": 2, "deletion_time": "", "destroyed": False}})
            elif path.startswith("/v1/secret/data/") and state.fail_read:
                self._reply(500, {"errors": ["made-up failure"]})
            elif path.startswith("/v1/secret/data/"):
                meta = {"version": 1, "deletion_time": "", "destroyed": False}
                self._reply(200, {"data": {"data": {"user": "made-up-user"}, "metadata": meta}})
            else:
                self._reply(404, {"errors": []})

        def do_GET(self) -> None:
            self._handle()

        def do_POST(self) -> None:
            self._handle()

    return Handler


@dataclass
class _Servers:
    vault: _Server
    second: _Server


@pytest.fixture
def servers(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Servers]:
    vault, second = _Server(), _Server()
    running = []
    for state, host in ((vault, "127.0.0.1"), (second, "localhost")):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
        state.url = f"http://{host}:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        running.append(server)
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", vault.url)
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.setenv("MEHO_RUNNER_VAULT_ADDR", vault.url)
    monkeypatch.setenv("VAULT_SCHEDULER_TOKEN", _made_up("scheduler"))
    monkeypatch.delenv("VAULT_SCHEDULER_TOKEN_FILE", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.delenv("VAULT_KV_TENANT_SCOPE_PREFIX", raising=False)
    get_settings.cache_clear()
    try:
        yield _Servers(vault, second)
    finally:
        for server in running:
            server.shutdown()
            server.server_close()
        get_settings.cache_clear()


@pytest.fixture
async def registered() -> AsyncIterator[None]:
    clear_registry()
    register_connector_v2(product="vault", version="1.x", impl_id="vault", cls=VaultConnector)
    reset_dispatcher_caches()
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_vault_typed_operations(embedding_service=embedding)
    # The agent caller has a grant: an agent with no grant is refused.
    await give_read_everything(_TENANT, _caller("agent").sub)
    yield
    reset_dispatcher_caches()
    clear_registry()


def _caller(kind: str) -> Operator:
    agent: dict[str, Any] = {}
    if kind == "agent":
        agent = {"principal_kind": PrincipalKind.AGENT, "client_id": "made-up-agent"}
    return Operator(
        sub=f"made-up-{kind}",
        raw_jwt=_made_up("jwt"),
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        token_checked=True,
        **agent,
    )


async def _read(kind: str) -> OperationResult:
    # ``vault.kv.read`` is ``dangerous`` and waits for a person, so this is
    # the run after the approval.
    return await dispatch(
        operator=_caller(kind),
        connector_id="vault-1.x",
        op_id="vault.kv.read",
        target=None,
        params={"path": _ITEM},
        _approved=True,
    )


async def _put(kind: str) -> OperationResult:
    # A credential write always waits for a person, so this is the run after
    # the approval.
    return await dispatch(
        operator=_caller(kind),
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=None,
        params={"path": _ITEM, "data": {"user": "made-up-user"}},
        _approved=True,
    )


async def _audit_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = await session.execute(
            select(AuditLog).where(AuditLog.path == "vault.kv.read").order_by(AuditLog.occurred_at)
        )
        return list(rows.scalars())


def _assert_ended_at_redirect(result: OperationResult, servers: _Servers) -> None:
    assert result.status == "error", (result.status, result.error)
    assert STORE_REDIRECT_TEXT in (result.error or "")
    for shown in (servers.vault.url, servers.second.url, "127.0.0.1", "localhost", "other"):
        assert shown not in (result.error or "")


def _redirect_events(
    events: list[MutableMapping[str, Any]],
) -> list[MutableMapping[str, Any]]:
    return [event for event in events if event["event"] == "vault_redirect_not_followed"]


# ---------------------------------------------------------------------------
# A redirect to a second host
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["person", "agent"])
@pytest.mark.parametrize("code", _CODES)
async def test_read_redirect_to_a_second_host_is_not_followed(
    servers: _Servers, registered: None, kind: str, code: int
) -> None:
    servers.vault.redirect_from = _DATA
    servers.vault.redirect_status = code
    servers.vault.redirect_to = f"{servers.second.url}{_DATA}?part=1"

    with capture_logs() as events:
        result = await _read(kind)

    _assert_ended_at_redirect(result, servers)
    assert servers.second.paths == []
    assert servers.vault.paths.count(_DATA) == 1
    logged = _redirect_events(events)
    assert [(e["store_status"], e["redirect_host"]) for e in logged] == [(code, "localhost")]
    assert "part" not in json.dumps(logged)
    assert _DATA not in json.dumps(logged)


@pytest.mark.parametrize("kind", ["person", "agent"])
@pytest.mark.parametrize("code", _CODES)
async def test_login_redirect_to_a_second_host_is_not_followed(
    servers: _Servers, registered: None, kind: str, code: int
) -> None:
    servers.vault.redirect_from = _LOGIN
    servers.vault.redirect_status = code
    servers.vault.redirect_to = f"{servers.second.url}{_LOGIN}"

    with capture_logs() as events:
        result = await _read(kind)

    _assert_ended_at_redirect(result, servers)
    assert servers.second.paths == []
    assert _DATA not in servers.vault.paths
    logged = _redirect_events(events)
    assert [(e["store_status"], e["redirect_host"]) for e in logged] == [(code, "localhost")]


# ---------------------------------------------------------------------------
# A redirect to another path on the same host
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["person", "agent"])
@pytest.mark.parametrize("code", _CODES)
async def test_read_redirect_to_another_path_is_not_followed(
    servers: _Servers, registered: None, kind: str, code: int
) -> None:
    servers.vault.redirect_from = _DATA
    servers.vault.redirect_status = code
    servers.vault.redirect_to = _OTHER_ITEM

    with capture_logs() as events:
        result = await _read(kind)

    _assert_ended_at_redirect(result, servers)
    assert _OTHER_ITEM not in servers.vault.paths
    logged = _redirect_events(events)
    assert [(e["store_status"], e["redirect_host"]) for e in logged] == [(code, "127.0.0.1")]


@pytest.mark.parametrize("kind", ["person", "agent"])
@pytest.mark.parametrize("code", _CODES)
async def test_login_redirect_to_another_path_is_not_followed(
    servers: _Servers, registered: None, kind: str, code: int
) -> None:
    servers.vault.redirect_from = _LOGIN
    servers.vault.redirect_status = code
    servers.vault.redirect_to = _OTHER_LOGIN

    result = await _read(kind)

    _assert_ended_at_redirect(result, servers)
    assert _OTHER_LOGIN not in servers.vault.paths
    assert _DATA not in servers.vault.paths


# ---------------------------------------------------------------------------
# The audit row, and the unwrap client of the satellite runner
# ---------------------------------------------------------------------------


async def test_audit_row_is_the_row_of_a_failed_vault_call(
    servers: _Servers, registered: None
) -> None:
    servers.vault.fail_read = True
    failed = await _read("person")
    servers.vault.fail_read = False
    servers.vault.redirect_from = _DATA
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = f"{servers.second.url}{_DATA}"
    redirected = await _read("person")

    assert failed.status == redirected.status == "error"
    rows = await _audit_rows()
    assert len(rows) == 2
    assert rows[0].status_code == rows[1].status_code
    failed_reason, redirect_reason = (row.payload["error"] for row in rows)
    assert isinstance(failed_reason, dict)
    assert isinstance(redirect_reason, dict)
    assert redirect_reason["error_code"] == failed_reason["error_code"]
    assert redirect_reason["exception_class"] == "VaultRedirectError"
    stored = json.dumps(rows[1].payload)
    for shown in (servers.vault.url, servers.second.url, "localhost", _DATA):
        assert shown not in stored


@pytest.mark.parametrize("code", _CODES)
async def test_runner_unwrap_redirect_is_not_followed(servers: _Servers, code: int) -> None:
    servers.vault.redirect_from = "/v1/sys/wrapping/unwrap"
    servers.vault.redirect_status = code
    servers.vault.redirect_to = f"{servers.second.url}/v1/sys/wrapping/unwrap"

    with pytest.raises(WrappedCredentialError, match=re.escape(STORE_REDIRECT_TEXT)) as caught:
        await WrappedCredentialBackend().load_secret_data(
            _made_up("wrap"), _caller("person"), target_name="made-up-target"
        )

    assert "invalid" not in str(caught.value)
    assert servers.second.paths == []


# ---------------------------------------------------------------------------
# A write, and the token clean-up after a write
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["person", "agent"])
async def test_write_redirect_is_not_followed(
    servers: _Servers, registered: None, kind: str
) -> None:
    servers.vault.redirect_from = _DATA
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = f"{servers.second.url}{_DATA}"

    result = await _put(kind)

    _assert_ended_at_redirect(result, servers)
    assert servers.second.paths == []


@pytest.mark.parametrize("kind", ["person", "agent"])
async def test_redirect_on_token_clean_up_keeps_the_write_result(
    servers: _Servers, registered: None, kind: str
) -> None:
    servers.vault.redirect_from = _REVOKE
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = f"{servers.second.url}{_REVOKE}"

    with capture_logs() as events:
        result = await _put(kind)

    assert result.status == "ok", (result.status, result.error)
    assert result.result == {"version": 2}
    assert "uncertain" not in json.dumps(result.model_dump(mode="json"))
    assert servers.vault.paths.count(_DATA) == 1
    assert servers.second.paths == []
    logged = _redirect_events(events)
    assert [(e["store_status"], e["redirect_host"]) for e in logged] == [(307, "localhost")]


# ---------------------------------------------------------------------------
# A redirect address that cannot be read
# ---------------------------------------------------------------------------


async def test_unreadable_redirect_address_gives_the_same_answer(
    servers: _Servers, registered: None
) -> None:
    servers.vault.redirect_from = _DATA
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = "//["

    with capture_logs() as events:
        result = await _read("person")

    _assert_ended_at_redirect(result, servers)
    logged = _redirect_events(events)
    assert [(e["store_status"], e["redirect_host"]) for e in logged] == [(307, UNPARSEABLE_ADDRESS)]


async def test_unreadable_redirect_address_closes_the_answer() -> None:
    response = requests.Response()
    response.status_code = 307
    response.url = "http://127.0.0.1/v1/secret/data/app"
    response.headers["Location"] = "//["
    response.raw = io.BytesIO(b"")

    with pytest.raises(VaultRedirectError, match=re.escape(STORE_REDIRECT_TEXT)):
        _end_at_redirect(response)

    assert response.raw.closed


# ---------------------------------------------------------------------------
# The scheduler's token client
# ---------------------------------------------------------------------------


def _scheduler_data_path() -> str:
    return "/v1/" + vault_path_for_client_id(_AGENT_REF, tenant_id=_TENANT)


def _token_dead_events(
    events: list[MutableMapping[str, Any]],
) -> list[MutableMapping[str, Any]]:
    return [event for event in events if event["event"] == "scheduler_vault_token_dead"]


async def test_scheduler_token_check_names_the_redirect(servers: _Servers) -> None:
    lookup = "/v1/auth/token/lookup-self"
    servers.vault.refuse_path = lookup
    with capture_logs() as refused_events:
        refused = await verify_scheduler_token(reason="made-up-check")
    servers.vault.refuse_path = ""
    servers.vault.redirect_from = lookup
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = f"{servers.second.url}{lookup}"

    with capture_logs() as events:
        status = await verify_scheduler_token(reason="made-up-check")

    assert (refused.ok, refused.detail) == (False, "denied:Forbidden")
    assert [e["reason"] for e in _token_dead_events(refused_events)] == ["Forbidden"]
    assert (status.configured, status.ok) == (True, False)
    assert status.detail == "redirect_not_followed"
    assert _token_dead_events(events) == []
    assert [e["store_status"] for e in _redirect_events(events)] == [307]
    assert servers.second.paths == []


async def test_scheduler_read_falls_back_to_the_environment(
    servers: _Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _scheduler_data_path()
    servers.vault.redirect_from = path
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = f"{servers.second.url}{path}"
    pattern = get_settings().scheduler_agent_secret_env_pattern
    env_name = pattern.format(
        tenant_id=_TENANT.hex, client_id=agent_client_id_from_identity_ref(_AGENT_REF)
    ).upper()
    env_value = _made_up("env")
    monkeypatch.setenv(env_name, env_value)

    assert await resolve_agent_credentials(_AGENT_REF, tenant_id=_TENANT) == (
        _AGENT_REF,
        env_value,
    )
    assert servers.second.paths == []


async def test_scheduler_write_gives_the_broker_error(servers: _Servers) -> None:
    path = _scheduler_data_path()
    servers.vault.redirect_from = path
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = f"{servers.second.url}{path}"

    with pytest.raises(SchedulerVaultBrokerError, match="VaultRedirectError"):
        await write_agent_secret(_AGENT_REF, _made_up("secret"), tenant_id=_TENANT)

    assert servers.second.paths == []


async def test_scheduler_renew_does_not_raise(servers: _Servers) -> None:
    servers.vault.redirect_from = "/v1/auth/token/renew-self"
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = f"{servers.second.url}/v1/auth/token/renew-self"

    with capture_logs() as events:
        await renew_scheduler_token(reason="made-up-check")

    failed = [e for e in events if e["event"] == "scheduler_vault_token_renew_failed"]
    assert [e["reason"] for e in failed] == ["VaultRedirectError"]
    assert servers.second.paths == []


# ---------------------------------------------------------------------------
# The health probe
# ---------------------------------------------------------------------------


async def test_health_probe_answers_not_ok(servers: _Servers) -> None:
    servers.vault.redirect_from = "/v1/sys/health"
    servers.vault.redirect_status = 307
    servers.vault.redirect_to = f"{servers.second.url}/v1/sys/health"

    result = await vault_readiness_probe()

    assert result.ok is False
    assert result.detail == "vault_error: VaultRedirectError"
    assert servers.second.paths == []


# ---------------------------------------------------------------------------
# Both clients keep the CA file of hvac
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("builder", ["backplane", "runner"])
async def test_client_verifies_with_the_configured_ca_file(
    servers: _Servers, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, builder: str
) -> None:
    ca_file = tmp_path / "made-up-ca.pem"
    ca_file.write_text("made-up\n")
    monkeypatch.setattr(hvac.v1, "VAULT_CACERT", str(ca_file))
    seen: list[object] = []
    send = requests.Session.request

    def _spy(self: requests.Session, method: str, url: str, **kwargs: Any) -> requests.Response:
        seen.append(kwargs.get("verify"))
        return send(self, method, url, **kwargs)

    monkeypatch.setattr(requests.Session, "request", _spy)
    if builder == "backplane":
        client = _build_client(get_settings())
    else:
        client = _build_unwrap_client(_made_up("wrap"))

    client.sys.read_health_status(method="GET")

    assert seen == [str(ca_file)]


# ---------------------------------------------------------------------------
# Import order
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("first", ["meho_backplane.connectors", "meho_backplane.auth"])
async def test_package_imports_first_in_a_fresh_process(first: str) -> None:
    done = subprocess.run(
        [sys.executable, "-c", f"import {first}"],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )

    assert done.returncode == 0, done.stderr[-2000:]
