# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Whole-path tests: no secret value comes back on REST, MCP or the command line.

Decision 13 of ``docs/decisions/2026-11-29-policy-model.md``: MEHO shows a
secret value only on a page of the web console, to a person with a fresh
sign-in. These tests send real requests to the running backplane over a
real socket, with the real sign-in check (signed tokens), the real
dispatcher and policy gate, PostgreSQL, and the Vault connector reading a
dev Vault. Only how the connector gets its Vault token is swapped: it
uses the dev root token, as ``test_connectors_vault_dev_e2e.py`` does.

The test puts one made-up value into Vault at the start. After each test
the value must be in no answer body, no answer header, no command line
output, no log line and no row of any table: not the audit rows, not the
stored approval requests, not the stored results. Only the console value
page may show it, once, to the person who asked.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import socket
import subprocess
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import httpx
import hvac
import pytest
import respx
import uvicorn
from cryptography.fernet import Fernet
from sqlalchemy import text

import meho_backplane.auth.vault as _auth_vault
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.vault import VaultConnector, register_vault_typed_operations
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.main import app
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._secret_values import SECRET_VALUE_PLACEHOLDER
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.operations.reveal_console_only import (
    AGENT_REVEAL_REFUSED_TEXT,
    reveal_refusal_text,
)
from meho_backplane.settings import get_settings
from meho_backplane.tenancy.ensure import ensure_tenant
from meho_backplane.ui.auth import SESSION_COOKIE_NAME
from meho_backplane.ui.auth.approval_token_store import store_approval_token
from meho_backplane.ui.auth.session_store import create_session, reset_fernet_cache_for_testing
from meho_backplane.ui.csrf import CSRF_COOKIE_NAME, mint_csrf_token
from tests._agent_grants import give_read_everything
from tests._container_ready import start_test_container
from tests._oidc_jwt_helpers import make_rsa_keypair, mint_token, public_jwks
from tests._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from tests._secret_value_sign_in import second_sign_in_token, sign_in_clock_stopped
from tests.integration.conftest import DOCKER_AVAILABLE, SKIP_REASON

# The stopped clock of the console's second sign-in runs for every test here (autouse).
__all__ = ["sign_in_clock_stopped"]

_REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[3]
_CONNECTOR_ID: Final[str] = "vault-1.x"
_READ_OP: Final[str] = "vault.kv.read"
_MCP_RESOURCE: Final[str] = "https://meho.test/mcp"
_TENANT_A: Final[uuid.UUID] = uuid.UUID("76220000-0000-0000-0000-00000000000a")
_TENANT_B: Final[uuid.UUID] = uuid.UUID("76220000-0000-0000-0000-00000000000b")
_PERSON: Final[str] = "person-7622"
_APPROVER: Final[str] = "approver-7622"
_AGENT: Final[str] = "agent-7622"
_SERVICE: Final[str] = "service-7622"
_OTHER_PERSON: Final[str] = "person-b-7622"

#: The made-up secret value. Made at run time, so no source file holds it.
CANARY: Final[str] = f"canary-{secrets.token_hex(12)}"
#: Where the value lives: in tenant A's part of the KV mount, so the
#: connector's default tenant check lets tenant A read it.
_SECRET_PATH: Final[str] = f"tenants/{_TENANT_A}/whole-path"
_READ: Final[dict[str, Any]] = {"path": _SECRET_PATH}
_REVEAL: Final[dict[str, Any]] = {"path": _SECRET_PATH, "reveal_secret": True}
#: The params of the Vault page's read, without ``reveal_secret``.
_CONSOLE_READ: Final[dict[str, Any]] = {"path": _SECRET_PATH, "mount": "secret"}


@pytest.fixture(scope="module")
def vault_root() -> Iterator[Callable[[], hvac.Client]]:
    """Start a dev-mode Vault; yield a maker of root-token clients for it."""
    if not DOCKER_AVAILABLE:
        pytest.skip(SKIP_REASON)
    from testcontainers.core.container import DockerContainer

    from tests._strategies import wait_for_log_message

    image = os.environ.get("MEHO_TEST_VAULT_IMAGE", "hashicorp/vault:1.18")
    root_token = secrets.token_hex(16)

    def make() -> DockerContainer:
        return (
            DockerContainer(image)
            .with_exposed_ports(8200)
            .with_env("VAULT_DEV_ROOT_TOKEN_ID", root_token)
            .with_env("VAULT_DEV_LISTEN_ADDRESS", "0.0.0.0:8200")
            .with_kwargs(cap_add=["IPC_LOCK"])
        )

    container = start_test_container(
        make,
        image=image,
        what="vault",
        probe=lambda c: wait_for_log_message(c, "server started!", timeout=60),
    )
    try:
        addr = f"http://{container.get_container_host_ip()}:{container.get_exposed_port(8200)}"
        yield lambda: hvac.Client(url=addr, token=root_token)
    finally:
        container.stop()


class WholePath:
    """The running backplane, its callers, and every answer that came back."""

    def __init__(self, base_url: str, keypair: Any, version: int) -> None:
        self.base_url = base_url
        self.keypair = keypair
        #: The KV version that holds the value. One Vault serves the module.
        self.version = version
        #: Every answer of the test: status, headers and body, as text.
        self.answers: list[str] = []
        #: The one answer that may hold the value: the console value page.
        self.allowed: list[str] = []
        self.client = httpx.AsyncClient(
            base_url=base_url, timeout=60.0, event_hooks={"response": [self._keep]}
        )

    async def _keep(self, response: httpx.Response) -> None:
        await response.aread()
        headers = "\n".join(f"{name}: {value}" for name, value in response.headers.items())
        self.answers.append(f"{response.status_code}\n{headers}\n\n{response.text}")

    def token(
        self,
        sub: str,
        *,
        kind: str | None = None,
        tenant_id: uuid.UUID = _TENANT_A,
        role: str = "operator",
        mcp: bool = False,
        fresh_sign_in: bool = False,
    ) -> dict[str, str]:
        """The ``Authorization`` header of a signed login of *sub*."""
        token = mint_token(
            self.keypair,
            sub=sub,
            tenant_id=str(tenant_id),
            tenant_role=role,
            principal_kind=kind,
            audience=_MCP_RESOURCE if mcp else None,
            scopes=["mcp:read", "mcp:execute"] if mcp else None,
            fresh_sign_in=fresh_sign_in,
        )
        return {"Authorization": f"Bearer {token}"}

    async def rest_call(self, headers: dict[str, str], **body: Any) -> dict[str, Any]:
        """``POST /api/v1/operations/call`` of ``vault.kv.read``; the JSON answer."""
        response = await self.client.post(
            "/api/v1/operations/call",
            json={"connector_id": _CONNECTOR_ID, "op_id": _READ_OP, **body},
            headers=headers,
        )
        assert response.status_code == 200, response.text
        answer: dict[str, Any] = response.json()
        return answer

    async def mcp_call(self, headers: dict[str, str], **arguments: Any) -> dict[str, Any]:
        """``call_operation`` of ``vault.kv.read`` on ``/mcp``; the JSON-RPC answer."""
        response = await self.client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "call_operation",
                    "arguments": {"connector_id": _CONNECTOR_ID, "op_id": _READ_OP, **arguments},
                },
            },
            headers=headers,
        )
        assert response.status_code == 200, response.text
        answer: dict[str, Any] = response.json()
        return answer

    async def waiting_read(self) -> str:
        """A person of tenant A reads the secret over REST; the read waits. Its request id."""
        waiting = await self.rest_call(self.token(_PERSON), params=_READ)
        assert waiting["status"] == "awaiting_approval", waiting
        return str(waiting["extras"]["approval_request_id"])

    async def approve(self, request_id: str, params: dict[str, Any] = _READ) -> httpx.Response:
        """An admin of tenant A looks at *request_id* and approves it over REST.

        *params* are the params of the call without ``reveal_secret``: the
        approval is bound to their hash.
        """
        headers = self.token(_APPROVER, role="tenant_admin", fresh_sign_in=True)
        shown = await self.client.get(f"/api/v1/approvals/{request_id}", headers=headers)
        assert shown.status_code == 200, shown.text
        approved = await self.client.post(
            f"/api/v1/approvals/{request_id}/approve",
            json={"params": params, "reason": "Checked the request."},
            headers=headers,
        )
        assert approved.status_code == 200, approved.text
        return approved

    async def assert_value_nowhere(self, *outputs: str) -> None:
        """The value is in no answer, none of *outputs*, and no row of any table."""
        for answer in self.answers:
            if answer not in self.allowed:
                assert CANARY not in answer, answer[:500]
        for output in outputs:
            assert CANARY not in output, output[:500]
        async with get_sessionmaker()() as session:
            tables = await session.scalars(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            )
            for table in tables.all():
                found = await session.scalar(
                    text(f'SELECT count(*) FROM "{table}" AS t WHERE t::text LIKE :value'),
                    {"value": f"%{CANARY}%"},
                )
                assert found == 0, f"the secret value is stored in the table {table}"


@asynccontextmanager
async def _serve() -> AsyncIterator[str]:
    """Run the production app under uvicorn on ``127.0.0.1``; yield its address."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    config = uvicorn.Config(app, log_config=None, lifespan="off", timeout_graceful_shutdown=5)
    server = uvicorn.Server(config)
    serving = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        while not server.started:
            if serving.done():
                serving.result()
            await asyncio.sleep(0.01)
        yield f"http://127.0.0.1:{sock.getsockname()[1]}"
    finally:
        server.should_exit = True
        await serving
        sock.close()


@pytest.fixture
async def whole_path(
    pg_engine: None,
    vault_root: Callable[[], hvac.Client],
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[WholePath]:
    """The running backplane with the Vault connector, two tenants, and the value in Vault."""
    monkeypatch.setenv("MCP_RESOURCE_URI", _MCP_RESOURCE)
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", secrets.token_hex(8))
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_fernet_cache_for_testing()
    reset_dispatcher_caches()
    set_default_reducer(PassThroughReducer())
    clear_registry()
    register_connector_v2(product="vault", version="1.x", impl_id="vault", cls=VaultConnector)
    await register_vault_typed_operations()

    @asynccontextmanager
    async def _root_client(_operator: Any, **_kwargs: Any) -> AsyncIterator[hvac.Client]:
        yield vault_root()

    monkeypatch.setattr(_auth_vault, "vault_client_for_operator", _root_client)
    written = vault_root().secrets.kv.v2.create_or_update_secret(
        path=_SECRET_PATH, secret={"password": CANARY, "username": "app"}, mount_point="secret"
    )
    async with get_sessionmaker()() as session:
        for tenant_id in (_TENANT_A, _TENANT_B):
            await ensure_tenant(tenant_id, session)
        await session.commit()
    await give_read_everything(_TENANT_A, _AGENT)

    keypair = make_rsa_keypair(f"whole-path-{uuid.uuid4().hex[:8]}")
    try:
        with respx.mock(assert_all_called=False) as mock:
            _mock_discovery_and_jwks(mock, public_jwks(keypair))
            mock.route(host="127.0.0.1").pass_through()
            async with _serve() as base_url:
                path = WholePath(base_url, keypair, written["data"]["version"])
                async with path.client:
                    yield path
    finally:
        clear_registry()
        reset_dispatcher_caches()
        get_settings.cache_clear()


async def _approval_requests() -> int:
    async with get_sessionmaker()() as session:
        return int(await session.scalar(text("SELECT count(*) FROM approval_request")) or 0)


# ---------------------------------------------------------------------------
# REST
# ---------------------------------------------------------------------------


async def test_rest_read_without_reveal_gives_the_version_and_the_placeholder(
    whole_path: WholePath, meho_logs: Any
) -> None:
    """REST: a person's approved read returns the names, the version and no value, to both."""
    request_id = await whole_path.waiting_read()

    approved = (await whole_path.approve(request_id)).json()
    stored = await whole_path.client.get(
        f"/api/v1/approvals/{request_id}/result", headers=whole_path.token(_PERSON)
    )

    hidden = {
        "data": {"password": SECRET_VALUE_PLACEHOLDER, "username": SECRET_VALUE_PLACEHOLDER},
        "version": whole_path.version,
    }
    assert approved["dispatch_status"] == "ok", approved
    assert approved["dispatch_result"] == hidden
    assert stored.status_code == 200, stored.text
    assert stored.json()["result"]["result"] == hidden
    assert "/ui/" not in stored.text
    await whole_path.assert_value_nowhere(meho_logs.text())


@pytest.mark.parametrize(
    ("kind", "sub"),
    [(None, _PERSON), ("agent", _AGENT), ("service", _SERVICE)],
    ids=["person", "agent", "service"],
)
async def test_rest_reveal_is_refused_with_the_sentence_and_the_link(
    whole_path: WholePath, meho_logs: Any, kind: str | None, sub: str
) -> None:
    """REST: ``reveal_secret: true`` does not run, asks for no approval, and returns no value."""
    requests_before = await _approval_requests()

    answer = await whole_path.rest_call(whole_path.token(sub, kind=kind), params=_REVEAL)

    assert answer["status"] == "denied", answer
    assert answer.get("result") is None
    expected = AGENT_REVEAL_REFUSED_TEXT if kind == "agent" else reveal_refusal_text()
    assert answer["extras"]["reason"] == expected
    assert await _approval_requests() == requests_before
    await whole_path.assert_value_nowhere(meho_logs.text())


async def test_rest_has_no_route_that_fetches_an_approved_value(
    whole_path: WholePath, meho_logs: Any
) -> None:
    """REST: ``POST /api/v1/approvals/{id}/reveal`` answers 404 or 405."""
    request_id = await whole_path.waiting_read()
    await whole_path.approve(request_id)

    response = await whole_path.client.post(
        f"/api/v1/approvals/{request_id}/reveal", headers=whole_path.token(_PERSON)
    )

    assert response.status_code in {404, 405}, response.text
    await whole_path.assert_value_nowhere(meho_logs.text())


async def test_rest_read_by_a_person_of_another_tenant_gives_no_value(
    whole_path: WholePath, meho_logs: Any
) -> None:
    """REST: a person of tenant B gets no value of tenant A's secret."""
    other = whole_path.token(_OTHER_PERSON, tenant_id=_TENANT_B)

    for params in (_READ, _REVEAL):
        answer = await whole_path.rest_call(other, params=params)
        assert answer["status"] != "ok", answer
        assert answer.get("result") is None
    await whole_path.assert_value_nowhere(meho_logs.text())


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "sub"), [(None, _PERSON), ("agent", _AGENT)], ids=["person", "agent"]
)
async def test_mcp_call_operation_gives_no_value(
    whole_path: WholePath, meho_logs: Any, kind: str | None, sub: str
) -> None:
    """MCP: ``call_operation`` with and without ``reveal_secret`` returns no value."""
    headers = whole_path.token(sub, kind=kind, mcp=True)

    plain = await whole_path.mcp_call(headers, params=_READ)
    revealed = await whole_path.mcp_call(headers, params=_REVEAL)

    assert plain["result"]["structuredContent"]["status"] == "awaiting_approval", plain
    refusal = revealed["result"]["structuredContent"]
    assert refusal["status"] == "denied", refusal
    expected = AGENT_REVEAL_REFUSED_TEXT if kind == "agent" else reveal_refusal_text()
    assert refusal["extras"]["reason"] == expected
    await whole_path.assert_value_nowhere(meho_logs.text())


async def test_mcp_call_operation_with_an_approved_request_is_refused(
    whole_path: WholePath, meho_logs: Any
) -> None:
    """MCP: ``call_operation`` with ``approval_request_id`` of an approved read is refused."""
    request_id = await whole_path.waiting_read()
    await whole_path.approve(request_id)

    answer = await whole_path.mcp_call(
        whole_path.token(_PERSON, mcp=True), approval_request_id=request_id
    )

    assert answer["error"]["code"] == -32602, answer
    await whole_path.assert_value_nowhere(meho_logs.text())


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def meho_cli(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build the ``meho`` command line from this checkout, once per module."""
    if shutil.which("go") is None:
        pytest.skip("Go toolchain not on PATH; needed to build the meho CLI.")
    binary = tmp_path_factory.mktemp("meho-cli") / "meho"
    subprocess.run(
        ["go", "build", "-o", str(binary), "./cmd/meho"], cwd=_REPO_ROOT / "cli", check=True
    )
    return binary


def _signed_in_cli(home: Path, base_url: str, access_token: str) -> dict[str, str]:
    """The environment of a ``meho`` that is signed in to *base_url* with *access_token*."""
    folder = home / "meho"
    folder.mkdir(parents=True)
    (folder / "config.json").write_text(json.dumps({"backplane_url": base_url}))
    stored = {
        "backplane_url": base_url,
        "issuer": "https://keycloak.test/realms/meho",
        "client_id": "meho-cli",
        "access_token": access_token,
        "token_type": "Bearer",
        "expiry": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    }
    credentials = folder / "credentials.json"
    credentials.write_text(json.dumps({"entries": {f"meho\x00{base_url}": stored}}))
    credentials.chmod(0o600)
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home),
        "MEHO_KEYRING_DISABLE": "1",
    }


async def _run_cli(binary: Path, env: dict[str, str], *args: str) -> tuple[int, str]:
    """Run ``meho`` with *args*; its exit code and its standard output and error."""
    process = await asyncio.create_subprocess_exec(
        str(binary),
        *args,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(process.communicate(), timeout=60)
    return process.returncode or 0, f"{out.decode()}\n{err.decode()}"


async def test_cli_operation_call_gives_no_value(
    whole_path: WholePath, meho_cli: Path, meho_logs: Any, tmp_path: Path
) -> None:
    """Command line: ``meho operation call`` with and without ``reveal_secret`` prints no value."""
    access = whole_path.token(_PERSON)["Authorization"].removeprefix("Bearer ")
    env = _signed_in_cli(tmp_path, whole_path.base_url, access)
    call = ("operation", "call", _CONNECTOR_ID, _READ_OP, "--json", "--params")

    _, plain = await _run_cli(meho_cli, env, *call, json.dumps(_READ))
    _, revealed = await _run_cli(meho_cli, env, *call, json.dumps(_REVEAL))

    assert "awaiting_approval" in plain, plain
    assert "reveal_console_only" in revealed, revealed
    await whole_path.assert_value_nowhere(plain, revealed, meho_logs.text())


async def test_cli_has_no_secret_read_command(
    whole_path: WholePath, meho_cli: Path, tmp_path: Path
) -> None:
    """Command line: ``meho secret read`` is an unknown command."""
    access = whole_path.token(_PERSON)["Authorization"].removeprefix("Bearer ")
    env = _signed_in_cli(tmp_path, whole_path.base_url, access)

    code, output = await _run_cli(meho_cli, env, "secret", "read", _SECRET_PATH)

    assert code != 0
    assert "unknown command" in output, output
    await whole_path.assert_value_nowhere(output)


# ---------------------------------------------------------------------------
# Web console
# ---------------------------------------------------------------------------


class _Console:
    """A console session of one person, over the real socket."""

    def __init__(self, path: WholePath, sub: str, tenant_id: uuid.UUID) -> None:
        self.path = path
        self.sub = sub
        self.tenant_id = tenant_id
        self.session_id = uuid.uuid4()
        self.csrf = ""

    async def open(self) -> _Console:
        access = mint_token(
            self.path.keypair, sub=self.sub, tenant_id=str(self.tenant_id), tenant_role="operator"
        )
        async with get_sessionmaker()() as session, session.begin():
            row = await create_session(
                session,
                operator_sub=self.sub,
                tenant_id=self.tenant_id,
                access_token=access,
                refresh_token=secrets.token_hex(8),
                lifetime=timedelta(hours=1),
            )
        self.session_id = row.id
        self.csrf = mint_csrf_token(str(self.session_id))
        return self

    async def sign_in_again(self, age_seconds: int) -> None:
        """The person does the console's second sign-in, *age_seconds* ago."""
        token = second_sign_in_token(
            self.path.keypair,
            sub=self.sub,
            tenant_id=self.tenant_id,
            tenant_role="operator",
            age_seconds=age_seconds,
        )
        async with get_sessionmaker()() as session, session.begin():
            assert await store_approval_token(session, self.session_id, token)

    def _headers(self) -> dict[str, str]:
        return {
            "Cookie": f"{SESSION_COOKIE_NAME}={self.session_id}; {CSRF_COOKIE_NAME}={self.csrf}",
            "HX-Request": "true",
        }

    async def read(self) -> httpx.Response:
        """The Vault page's value read of the secret."""
        return await self.path.client.get(
            "/ui/vault/read",
            params={"mount": "secret", "path": _SECRET_PATH},
            headers=self._headers(),
        )

    async def show(self, request_id: str) -> httpx.Response:
        """The button of the value page: show the approved value."""
        return await self.path.client.post(
            f"/ui/secret-values/{request_id}",
            headers={**self._headers(), "X-CSRF-Token": self.csrf},
        )


async def _console_request(console: _Console) -> str:
    """*console* reads the secret on the Vault page; the read waits. Its request id."""
    await console.sign_in_again(0)
    page = await console.read()
    assert page.status_code == 200, page.text
    async with get_sessionmaker()() as session:
        request_id = await session.scalar(
            text("SELECT id::text FROM approval_request WHERE principal_sub = :sub"),
            {"sub": console.sub},
        )
    assert request_id is not None, page.text
    return str(request_id)


async def _console_rows() -> list[dict[str, Any]]:
    """The payloads of the ``secret_value.web_console`` audit rows, oldest first."""
    async with get_sessionmaker()() as session:
        rows = await session.scalars(
            text(
                "SELECT payload FROM audit_log WHERE path = 'secret_value.web_console' "
                "ORDER BY occurred_at"
            )
        )
        return [dict(row) for row in rows.all()]


async def test_console_shows_the_value_once_and_only_after_a_fresh_sign_in(
    whole_path: WholePath, meho_logs: Any
) -> None:
    """Console: the approver sees no value; the asker sees it once, with a fresh sign-in only."""
    console = await _Console(whole_path, _PERSON, _TENANT_A).open()
    request_id = await _console_request(console)
    rows_before = len(await _console_rows())

    approved = await whole_path.approve(request_id, _CONSOLE_READ)
    assert CANARY not in approved.text
    await console.sign_in_again(301)
    too_old = await console.show(request_id)
    assert CANARY not in too_old.text
    assert "/ui/auth/approval-sign-in" in too_old.text
    await console.sign_in_again(0)
    shown = await console.show(request_id)
    whole_path.allowed.append(whole_path.answers[-1])
    again = await console.show(request_id)

    assert CANARY in shown.text
    assert shown.headers["cache-control"] == "no-store"
    assert CANARY not in again.text
    rows = (await _console_rows())[rows_before:]
    released = [row for row in rows if row.get("outcome") == "released"]
    assert len(released) == 1, rows
    assert released[0]["shown_in"] == "web_console"
    await whole_path.assert_value_nowhere(meho_logs.text())


async def test_console_value_page_refuses_a_person_of_another_tenant(
    whole_path: WholePath, meho_logs: Any
) -> None:
    """Console: a person of tenant B with a fresh sign-in gets no value of tenant A's request."""
    console = await _Console(whole_path, _PERSON, _TENANT_A).open()
    request_id = await _console_request(console)
    await whole_path.approve(request_id, _CONSOLE_READ)
    other = await _Console(whole_path, _OTHER_PERSON, _TENANT_B).open()
    await other.sign_in_again(0)

    refused = await other.show(request_id)

    assert CANARY not in refused.text
    await whole_path.assert_value_nowhere(meho_logs.text())


# ---------------------------------------------------------------------------
# The check itself
# ---------------------------------------------------------------------------


async def test_the_check_finds_the_value_in_an_answer_header_and_in_an_audit_row(
    whole_path: WholePath,
) -> None:
    """The check fails when the value is in an answer header or in an audit row."""
    whole_path.answers.append(f"200\nx-debug: {CANARY}\n\n{{}}")
    with pytest.raises(AssertionError):
        await whole_path.assert_value_nowhere()
    whole_path.answers.clear()

    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            text(
                "INSERT INTO audit_log (id, occurred_at, operator_sub, tenant_id, method, path, "
                "status_code, payload) VALUES (:id, now(), 'check', :tenant, 'DISPATCH', 'check', "
                "200, CAST(:payload AS jsonb))"
            ),
            {"id": uuid.uuid4(), "tenant": _TENANT_A, "payload": json.dumps({"note": CANARY})},
        )
    with pytest.raises(AssertionError, match="audit_log"):
        await whole_path.assert_value_nowhere()
