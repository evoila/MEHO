# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""ProxmoxConnector recorded-fixture tests (#2238).

Covers the read/write Proxmox VE connector end to end against a respx-mocked
``/api2/json`` surface (no running Proxmox, no live Vault):

* Registration: dual v2 registry entries + the read/write op set + the write
  op's ``requires_approval=True`` / ``safety_level="dangerous"``.
* Auth: API-token header (``PVEAPIToken=<id>=<secret>``, CSRF-exempt) and the
  ticket fallback (``PVEAuthCookie`` cookie + ``CSRFPreventionToken`` on
  writes).
* Passthrough allowlist: the two-layer path guard (schema pattern + handler).
* Approval routing: a USER dispatch of ``proxmox.api.write`` parks in the
  approval queue rather than hard-denying or reaching the cluster.
* Async writes: a UPID-returning write + ``proxmox.task.status`` polling.
* ``fingerprint()`` against a recorded version/nodes fixture.

Fake credential values only (obviously non-real) so the per-commit secret
scanner has nothing to flag.
"""

from __future__ import annotations

import gzip
import json
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Any, cast

import httpx
import pytest
import respx
from sqlalchemy import select
from structlog.testing import capture_logs

import meho_backplane.connectors.proxmox  # noqa: F401 -- registry side-effects
import meho_backplane.flight_recorder.agent_read as agent_read_mod
import meho_backplane.operations.result_query as result_query_core
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors._shared.gsm_creds import GcpSecretManagerReadError
from meho_backplane.connectors._shared.vault_creds import VaultCredentialsReadError
from meho_backplane.connectors.adapters import http as http_adapter
from meho_backplane.connectors.adapters.http import ResponseTooLargeError
from meho_backplane.connectors.proxmox import ProxmoxConnector
from meho_backplane.connectors.proxmox.ops import (
    PROXMOX_READ_OPS,
    ProxmoxMethodError,
    ProxmoxPathError,
    check_api_get_path,
    state_changing_read,
    validate_api_path,
    validate_method,
)
from meho_backplane.connectors.proxmox.ops_write import PROXMOX_WRITE_OPS, parse_upid
from meho_backplane.connectors.proxmox.session import (
    ProxmoxCredentials,
    build_ticket_username,
    load_credentials_from_vault,
)
from meho_backplane.connectors.registry import all_connectors_v2
from meho_backplane.connectors.result_handle_store import ResultHandleStore
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, DispatchTrace, DispatchTraceSpan, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.flight_recorder.config import reset_flight_recorder_config_cache_for_testing
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.redaction.flight_recorder import SECRET_FAMILY_OMITTED_MARKER
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.resolver import resolve_target
from tests._agent_grants import give_read_everything
from tests.conftest import MehoLogs

# --- Fake, obviously-non-real credential values ---------------------------
_TOKEN_ID = "root@pam!mehotest"
_TOKEN_SECRET = "00000000-0000-0000-0000-000000000000"  # zero UUID, not real
_TICKET_USER = "root@pam"
_TICKET_PASSWORD = "fake-proxmox-password-DO-NOT-LEAK"
_TICKET_VALUE = "PVE:fake-ticket-DO-NOT-LEAK"
_CSRF_TOKEN = "fake:csrf:token"

_CONNECTOR_ID = "proxmox-api-8.x"
_TARGET_NAME = "proxmox-e2e"
_PVE_HOST = "proxmox-e2e.test.invalid"
_PVE_PORT = 8006
_PVE_BASE_URL = f"https://{_PVE_HOST}:{_PVE_PORT}"

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000000bb")
_OPERATOR = Operator(
    sub="proxmox-e2e-test",
    name="Proxmox E2E Operator",
    email=None,
    raw_jwt="<proxmox-e2e-raw-jwt>",
    tenant_id=_TENANT_ID,
    tenant_role=TenantRole.OPERATOR,
)


# --- Lightweight target double for the non-dispatch unit tests ------------
@dataclass(frozen=True)
class _FakeTarget:
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    host: str
    port: int | None
    secret_ref: str | None
    auth_model: str | None
    verify_tls: bool = False
    tls_ca_pin: str | None = None
    tls_server_name: str | None = None


def _fake_target() -> _FakeTarget:
    return _FakeTarget(
        id=uuid.uuid4(),
        tenant_id=_TENANT_ID,
        name=_TARGET_NAME,
        host=_PVE_HOST,
        port=_PVE_PORT,
        secret_ref="site/proxmox/token",
        auth_model="shared_service_account",
    )


def _token_loader(_target: Any, _operator: Operator) -> Any:
    async def _load() -> ProxmoxCredentials:
        return ProxmoxCredentials(mode="token", token_id=_TOKEN_ID, token_secret=_TOKEN_SECRET)

    return _load()


def _gsm_failing_loader(_target: Any, _operator: Operator) -> Any:
    async def _load() -> ProxmoxCredentials:
        raise GcpSecretManagerReadError("gsm read failed")

    return _load()


def _ticket_loader(_target: Any, _operator: Operator) -> Any:
    async def _load() -> ProxmoxCredentials:
        return ProxmoxCredentials(mode="ticket", username=_TICKET_USER, password=_TICKET_PASSWORD)

    return _load()


# ---------------------------------------------------------------------------
# Registration contract
# ---------------------------------------------------------------------------


def test_dual_registration_versioned_and_wildcard() -> None:
    registry = all_connectors_v2()
    assert registry[("proxmox", "8.x", "proxmox-api")] is ProxmoxConnector
    assert registry[("proxmox", "", "")] is ProxmoxConnector


def test_op_set_and_write_approval() -> None:
    read_ids = {op.op_id for op in PROXMOX_READ_OPS}
    assert read_ids == {"proxmox.about", "proxmox.api.get", "proxmox.task.status"}
    for op in PROXMOX_READ_OPS:
        assert op.safety_level == "safe"
        assert op.requires_approval is False

    assert {op.op_id for op in PROXMOX_WRITE_OPS} == {"proxmox.api.write"}
    write = PROXMOX_WRITE_OPS[0]
    assert write.safety_level == "dangerous"
    assert write.requires_approval is True
    assert "write" in write.tags


# ---------------------------------------------------------------------------
# Passthrough allowlist (schema pattern + handler)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    ["", "/etc/passwd", "a/../b", "nodes//x", "a b", "a?b=1", "http://evil", "x%2e%2e"],
)
def test_path_allowlist_rejects(bad: str) -> None:
    with pytest.raises(ProxmoxPathError):
        validate_api_path(bad)


@pytest.mark.parametrize(
    "good",
    [
        "version",
        "cluster/status",
        "cluster/resources",
        "nodes/pve/qemu/100/status/start",
        "nodes/pve/tasks/UPID:pve:00001:type:root@pam:/status",
        "access/users/root@pam",
    ],
)
def test_path_allowlist_accepts(good: str) -> None:
    assert validate_api_path(good) == good


def test_method_allowlist_enforces_read_write_split() -> None:
    assert validate_method("get", frozenset({"GET", "HEAD"})) == "GET"
    with pytest.raises(ProxmoxMethodError):
        validate_method("POST", frozenset({"GET", "HEAD"}))
    with pytest.raises(ProxmoxMethodError):
        validate_method("GET", frozenset({"POST", "PUT", "DELETE"}))


def test_parse_upid() -> None:
    upid = "UPID:pve:0001A:0002B:64000000:qmclone:100:root@pam:"
    assert parse_upid(upid) == {"upid": upid, "node": "pve"}
    assert parse_upid(None) == {"upid": None, "node": None}
    assert parse_upid({"already": "object"}) == {"upid": None, "node": None}


def test_build_ticket_username() -> None:
    assert build_ticket_username("root", None) == "root@pam"
    assert build_ticket_username("alice", "ldap") == "alice@ldap"
    assert build_ticket_username("bob@pve", "pam") == "bob@pve"


# ---------------------------------------------------------------------------
# Auth: token header (CSRF-exempt) + ticket fallback (cookie + CSRF on writes)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_token_auth_header_is_pveapitoken() -> None:
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    try:
        headers = await connector.auth_headers(_fake_target(), _OPERATOR)
    finally:
        await connector.aclose()
    assert headers == {"Authorization": f"PVEAPIToken={_TOKEN_ID}={_TOKEN_SECRET}"}


@pytest.mark.asyncio
async def test_ticket_auth_mints_cookie_and_writes_carry_csrf() -> None:
    connector = ProxmoxConnector(credentials_loader=_ticket_loader)
    target = _fake_target()
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        ticket_route = mock.post("/api2/json/access/ticket").respond(
            200,
            json={"data": {"ticket": _TICKET_VALUE, "CSRFPreventionToken": _CSRF_TOKEN}},
        )
        write_route = mock.post("/api2/json/nodes/pve/qemu/100/status/stop").respond(
            200, json={"data": "UPID:pve:0001:qmstop:100:root@pam:"}
        )
        try:
            # A GET-style read carries only the cookie, no CSRF header.
            read_headers = await connector.auth_headers(target, _OPERATOR)
            assert read_headers == {"Cookie": f"PVEAuthCookie={_TICKET_VALUE}"}

            # A write attaches the CSRFPreventionToken.
            await connector._write_json(
                target,
                "POST",
                "/api2/json/nodes/pve/qemu/100/status/stop",
                operator=_OPERATOR,
            )
        finally:
            await connector.aclose()

    assert ticket_route.called
    sent = write_route.calls.last.request
    assert sent.headers.get("CSRFPreventionToken") == _CSRF_TOKEN
    assert sent.headers.get("Cookie") == f"PVEAuthCookie={_TICKET_VALUE}"


@pytest.mark.asyncio
async def test_ticket_login_refuses_an_answer_over_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An over-cap login answer raises, and no ticket is kept from it."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 128)
    connector = ProxmoxConnector(credentials_loader=_ticket_loader)
    target = _fake_target()
    padding = "x" * 512
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.post("/api2/json/access/ticket").respond(
            200,
            json={
                "data": {"ticket": _TICKET_VALUE, "CSRFPreventionToken": _CSRF_TOKEN},
                "p": padding,
            },
        )
        try:
            with pytest.raises(ResponseTooLargeError):
                await connector.auth_headers(target, _OPERATOR)
            assert connector._ticket_cache == {}
        finally:
            await connector.aclose()


@pytest.mark.asyncio
async def test_ticket_login_refuses_stacked_content_codings() -> None:
    connector = ProxmoxConnector(credentials_loader=_ticket_loader)
    body = gzip.compress(gzip.compress(b'{"data": {}}'))
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.post("/api2/json/access/ticket").respond(
            200, content=body, headers={"content-encoding": "gzip, gzip"}
        )
        try:
            with pytest.raises(ResponseTooLargeError, match="content codings"):
                await connector.auth_headers(_fake_target(), _OPERATOR)
        finally:
            await connector.aclose()


@pytest.mark.asyncio
async def test_write_refuses_a_gzip_answer_that_decodes_over_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A small gzip write answer that expands past the cap raises, not a partial body."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    bomb = gzip.compress(b'{"data": "' + b"0" * 100_000 + b'"}')
    assert len(bomb) < 1024
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.post("/api2/json/nodes/pve/qemu/100/status/stop").respond(
            200, content=bomb, headers={"content-encoding": "gzip"}
        )
        try:
            with pytest.raises(ResponseTooLargeError, match="decoded bytes"):
                await connector._write_json(
                    _fake_target(),
                    "POST",
                    "/api2/json/nodes/pve/qemu/100/status/stop",
                    operator=_OPERATOR,
                )
        finally:
            await connector.aclose()


@pytest.mark.asyncio
async def test_fingerprint_over_the_cap_is_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 64)
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.get("/api2/json/version").respond(200, json={"data": {"version": "8" * 200}})
        try:
            fp = await connector.fingerprint(_fake_target(), _OPERATOR)
        finally:
            await connector.aclose()
    assert fp.reachable is False
    assert fp.version is None


@pytest.mark.asyncio
async def test_rejects_unsupported_auth_model() -> None:
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    target = _FakeTarget(
        id=uuid.uuid4(),
        tenant_id=_TENANT_ID,
        name=_TARGET_NAME,
        host=_PVE_HOST,
        port=_PVE_PORT,
        secret_ref="site/proxmox/token",
        auth_model="per_user",
    )
    try:
        with pytest.raises(NotImplementedError):
            await connector.auth_headers(target, _OPERATOR)
    finally:
        await connector.aclose()


# ---------------------------------------------------------------------------
# Credential discriminator
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_loader_discriminates_token_over_ticket(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_secret(_target: Any, _operator: Operator) -> dict[str, object]:
        return {
            "token_id": _TOKEN_ID,
            "token_secret": _TOKEN_SECRET,
            "username": _TICKET_USER,
            "password": _TICKET_PASSWORD,
        }

    monkeypatch.setattr(
        "meho_backplane.connectors.proxmox.session.load_vault_secret_data", _fake_secret
    )
    creds = await load_credentials_from_vault(_fake_target(), _OPERATOR)
    assert creds.mode == "token"


@pytest.mark.asyncio
async def test_loader_falls_back_to_ticket(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_secret(_target: Any, _operator: Operator) -> dict[str, object]:
        return {"username": "alice", "password": _TICKET_PASSWORD, "realm": "ldap"}

    monkeypatch.setattr(
        "meho_backplane.connectors.proxmox.session.load_vault_secret_data", _fake_secret
    )
    creds = await load_credentials_from_vault(_fake_target(), _OPERATOR)
    assert creds.mode == "ticket"
    assert creds.username == "alice@ldap"


@pytest.mark.asyncio
async def test_loader_fails_closed_on_incomplete_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_secret(_target: Any, _operator: Operator) -> dict[str, object]:
        return {"token_id": _TOKEN_ID}  # secret missing

    monkeypatch.setattr(
        "meho_backplane.connectors.proxmox.session.load_vault_secret_data", _fake_secret
    )
    with pytest.raises(VaultCredentialsReadError):
        await load_credentials_from_vault(_fake_target(), _OPERATOR)


# ---------------------------------------------------------------------------
# Fingerprint against a recorded fixture
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fingerprint_parses_version_repoid_and_nodes() -> None:
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.get("/api2/json/version").respond(
            200, json={"data": {"version": "8.2.4", "release": "8.2", "repoid": "abc123def456"}}
        )
        mock.get("/api2/json/nodes").respond(
            200,
            json={
                "data": [
                    {"node": "pve1", "status": "online"},
                    {"node": "pve2", "status": "offline"},
                ]
            },
        )
        try:
            fp = await connector.fingerprint(_fake_target(), _OPERATOR)
        finally:
            await connector.aclose()

    assert fp.reachable is True
    assert fp.vendor == "proxmox"
    assert fp.version == "8.2.4"
    assert fp.extras["release"] == "8.2"
    assert fp.extras["repoid"] == "abc123def456"
    assert fp.extras["nodes"] == [
        {"node": "pve1", "status": "online"},
        {"node": "pve2", "status": "offline"},
    ]


@pytest.mark.asyncio
async def test_fingerprint_unreachable_on_transport_error() -> None:
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.get("/api2/json/version").mock(side_effect=httpx.ConnectError("boom"))
        try:
            fp = await connector.fingerprint(_fake_target(), _OPERATOR)
        finally:
            await connector.aclose()
    assert fp.reachable is False
    assert "error" in fp.extras


@pytest.mark.asyncio
async def test_fingerprint_degrades_on_gsm_credential_read_error() -> None:
    """A ``gsm:`` credential-read failure degrades, it does not escape (#2642)."""
    connector = ProxmoxConnector(credentials_loader=_gsm_failing_loader)
    try:
        fp = await connector.fingerprint(_fake_target(), _OPERATOR)
    finally:
        await connector.aclose()
    assert fp.reachable is False
    assert "GcpSecretManagerReadError" in fp.extras["error"]


# ---------------------------------------------------------------------------
# Dispatch-level: approval routing + approved write + task poll
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    from meho_backplane.settings import get_settings

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()


async def _seed_target() -> None:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        session.add(
            TargetORM(
                tenant_id=_TENANT_ID,
                name=_TARGET_NAME,
                aliases=[],
                product="proxmox",
                host=_PVE_HOST,
                port=_PVE_PORT,
                fqdn=None,
                secret_ref="site/proxmox/token",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                fingerprint={"version": "8.x"},
                preferred_impl_id="proxmox-api",
                notes="seeded by test_connectors_proxmox",
            )
        )
        await session.commit()


@pytest.fixture
async def proxmox_dispatch() -> AsyncIterator[ProxmoxConnector]:
    set_default_reducer(PassThroughReducer())
    await ProxmoxConnector.register_operations()
    await _seed_target()
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    _CONNECTOR_INSTANCE_CACHE[ProxmoxConnector] = connector
    yield connector
    await connector.aclose()


async def _dispatch(op_id: str, params: dict[str, Any], *, approved: bool = True) -> dict[str, Any]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _TENANT_ID, _TARGET_NAME)
    result = await dispatch(
        operator=_OPERATOR,
        connector_id=_CONNECTOR_ID,
        op_id=op_id,
        target=target,
        params=params,
        _approved=approved,
    )
    dumped: dict[str, Any] = result.model_dump(mode="json")
    return dumped


@pytest.mark.asyncio
async def test_write_parks_in_approval_queue_not_hard_deny(
    proxmox_dispatch: ProxmoxConnector,
) -> None:
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        write_route = mock.post("/api2/json/nodes/pve/qemu/100/status/stop").respond(
            200, json={"data": "UPID:pve:0001:qmstop:100:root@pam:"}
        )
        result = await _dispatch(
            "proxmox.api.write",
            {"path": "nodes/pve/qemu/100/status/stop", "method": "POST"},
            approved=False,
        )
    assert result["status"] == "awaiting_approval", result
    assert not write_route.called, "a parked write must not reach the cluster"


@pytest.mark.asyncio
async def test_approved_write_returns_upid(proxmox_dispatch: ProxmoxConnector) -> None:
    upid = "UPID:pve:0001:0002:64000000:qmstop:100:root@pam:"
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.post("/api2/json/nodes/pve/qemu/100/status/stop").respond(
            200, json={"data": upid}
        )
        result = await _dispatch(
            "proxmox.api.write",
            {"path": "nodes/pve/qemu/100/status/stop", "method": "POST"},
            approved=True,
        )
    assert route.called
    assert result["status"] == "ok", result
    assert result["result"]["upid"] == upid
    assert result["result"]["node"] == "pve"


@pytest.mark.asyncio
async def test_api_get_returns_data_payload(proxmox_dispatch: ProxmoxConnector) -> None:
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.get("/api2/json/cluster/resources").respond(
            200, json={"data": [{"type": "node", "node": "pve"}]}
        )
        result = await _dispatch("proxmox.api.get", {"path": "cluster/resources"})
    assert result["status"] == "ok", result
    assert result["result"]["data"] == [{"type": "node", "node": "pve"}]


@pytest.mark.asyncio
async def test_api_get_rejects_bad_path_at_validator(proxmox_dispatch: ProxmoxConnector) -> None:
    result = await _dispatch("proxmox.api.get", {"path": "../../etc/passwd"})
    assert result["status"] != "ok"


@pytest.mark.asyncio
async def test_task_status_polls_to_terminal(
    proxmox_dispatch: ProxmoxConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Shrink the inter-poll sleep so the two-read poll returns near-instantly.
    monkeypatch.setattr("meho_backplane.connectors.proxmox.connector._TASK_POLL_INTERVAL", 0.01)
    upid = "UPID:pve:0001:qmstop:100:root@pam:"
    path = f"/api2/json/nodes/pve/tasks/{upid}/status"
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.get(path).mock(
            side_effect=[
                httpx.Response(200, json={"data": {"upid": upid, "status": "running"}}),
                httpx.Response(
                    200,
                    json={"data": {"upid": upid, "status": "stopped", "exitstatus": "OK"}},
                ),
            ]
        )
        result = await _dispatch(
            "proxmox.task.status",
            {"node": "pve", "upid": upid, "wait": True, "poll_timeout_seconds": 30},
        )
    assert result["status"] == "ok", result
    assert result["result"]["status"] == "stopped"
    assert result["result"]["exitstatus"] == "OK"
    assert result["result"]["timed_out"] is False


@pytest.fixture
async def proxmox_ticket_dispatch() -> AsyncIterator[ProxmoxConnector]:
    set_default_reducer(PassThroughReducer())
    await ProxmoxConnector.register_operations()
    await _seed_target()
    connector = ProxmoxConnector(credentials_loader=_ticket_loader)
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    _CONNECTOR_INSTANCE_CACHE[ProxmoxConnector] = connector
    yield connector
    await connector.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("switch_on", [False, True], ids=["switch-off", "switch-on"])
async def test_ticket_login_redirect_before_a_write_is_not_an_uncertain_change(
    proxmox_ticket_dispatch: ProxmoxConnector,
    monkeypatch: pytest.MonkeyPatch,
    switch_on: bool,
) -> None:
    # The ticket login gets a redirect to another host, so the write is never
    # sent. The audit row does not say that the write may have run.
    from meho_backplane.settings import get_settings

    monkeypatch.setenv("REDIRECT_ON_CHANGE_RESULT", "true" if switch_on else "false")
    get_settings.cache_clear()
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        login = mock.post("/api2/json/access/ticket").respond(
            302, headers={"Location": "https://other.example.test/login"}
        )
        write = mock.post("/api2/json/nodes/pve/qemu/100/status/stop").respond(
            200, json={"data": "UPID:pve:0001:qmstop:100:root@pam:"}
        )
        result = await _dispatch(
            "proxmox.api.write",
            {"path": "nodes/pve/qemu/100/status/stop", "method": "POST"},
        )
    assert result["status"] == "error", result
    assert login.call_count == 1
    assert not write.called
    assert "execution_outcome" not in result["extras"]
    async with get_sessionmaker()() as session:
        rows = [
            row
            for row in (await session.execute(select(AuditLog))).scalars()
            if row.payload.get("result_status") == "error"
        ]
    assert len(rows) == 1
    assert "execution_outcome" not in (rows[0].payload.get("error") or {})


# ---------------------------------------------------------------------------
# The stored trace of an approved write holds no body
# ---------------------------------------------------------------------------

_MADE_UP_ANSWER_VALUE = "made-up-proxmox-answer-value-0123456789abcdef"


class _FakeRedis:
    """In-memory async Valkey stand-in for the result handle store."""

    def __init__(self) -> None:
        self.store: dict[str, bytes] = {}

    async def set(self, name: str, value: Any, ex: int | None = None) -> None:
        self.store[name] = value if isinstance(value, bytes) else str(value).encode()

    async def get(self, name: str) -> bytes | None:
        return self.store.get(name)


@pytest.mark.asyncio
async def test_approved_write_trace_and_agent_copy_hold_no_body(
    proxmox_dispatch: ProxmoxConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = ResultHandleStore(_FakeRedis())  # type: ignore[arg-type]
    monkeypatch.setattr(agent_read_mod, "get_result_handle_store", lambda: store)
    monkeypatch.setattr(result_query_core, "get_result_handle_store", lambda: store)
    reset_flight_recorder_config_cache_for_testing()
    async with get_sessionmaker()() as session:
        session.add(
            Tenant(
                id=_TENANT_ID,
                slug=f"pve-trace-{_TENANT_ID.hex[:8]}",
                name="Proxmox write trace",
                flight_recorder_enabled=True,
            )
        )
        await session.commit()

    answer = {"data": {"value": _MADE_UP_ANSWER_VALUE, "full-tokenid": "root@pam!made-up"}}
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.post("/api2/json/nodes/pve/qemu/100/status/stop").respond(200, json=answer)
        result = await _dispatch(
            "proxmox.api.write",
            {"path": "nodes/pve/qemu/100/status/stop", "method": "POST"},
            approved=True,
        )
    reset_flight_recorder_config_cache_for_testing()
    assert route.called
    assert result["status"] == "ok", result

    async with get_sessionmaker()() as session:
        trace_query = select(DispatchTrace).where(DispatchTrace.tenant_id == _TENANT_ID)
        header = (await session.execute(trace_query)).scalar_one()
        spans = list(
            (
                await session.execute(
                    select(DispatchTraceSpan)
                    .where(DispatchTraceSpan.trace_id == header.id)
                    .order_by(DispatchTraceSpan.seq.asc())
                )
            )
            .scalars()
            .all()
        )
    vendor_calls = [span for span in spans if span.span_kind == "vendor_call"]
    assert len(vendor_calls) == 1
    attributes = vendor_calls[0].attributes
    assert attributes["body_recorded"] is False
    assert attributes["request_body"] == SECRET_FAMILY_OMITTED_MARKER
    assert attributes["response_body"] == SECRET_FAMILY_OMITTED_MARKER
    assert _MADE_UP_ANSWER_VALUE not in json.dumps([span.attributes for span in spans])

    handle_json = result["extras"][agent_read_mod.AGENT_TRACE_HANDLE_EXTRA_KEY]
    window = await result_query_core.read_result_window(
        _OPERATOR, uuid.UUID(handle_json["handle_id"]), limit=50
    )
    rows = [row for row in window["rows"] if row.get("span_kind") == "vendor_call"]
    assert len(rows) == 1
    assert rows[0]["attributes"]["body_recorded"] is False
    assert rows[0]["attributes"]["request_body"] == SECRET_FAMILY_OMITTED_MARKER
    assert rows[0]["attributes"]["response_body"] == SECRET_FAMILY_OMITTED_MARKER
    assert _MADE_UP_ANSWER_VALUE not in json.dumps(window)
    assert _MADE_UP_ANSWER_VALUE not in json.dumps(handle_json)


@pytest.mark.asyncio
async def test_api_get_refuses_exec_status_before_any_request(
    proxmox_dispatch: ProxmoxConnector,
) -> None:
    """Reading exec-status removes a finished command's output, so it is refused."""
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.route().respond(200, json={"data": {}})
        result = await _dispatch(
            "proxmox.api.get",
            {"path": "nodes/pve/qemu/100/agent/exec-status", "query": {"pid": 42}},
        )
    assert result["status"] != "ok", result
    assert result["extras"]["error_code"] == "invalid_params", result
    assert route.call_count == 0


@pytest.mark.parametrize(
    "path",
    [
        "nodes/pve/qemu/100/agent/exec-status",
        "nodes/pve/qemu/100/agent/./exec-status/",
        "NODES/pve/QEMU/100/AGENT/EXEC-STATUS",
    ],
)
def test_state_changing_read_names_exec_status(path: str) -> None:
    assert state_changing_read(path) is not None
    assert check_api_get_path({"path": path}) is not None


@pytest.mark.parametrize(
    "path",
    ["cluster/resources", "nodes/pve/qemu/100/agent/info", "nodes/pve/qemu/100/status/current"],
)
def test_state_changing_read_lets_plain_reads_pass(path: str) -> None:
    assert state_changing_read(path) is None
    assert check_api_get_path({"path": path}) is None


@pytest.mark.asyncio
async def test_api_get_handler_refuses_exec_status_too() -> None:
    """The handler checks the path again, so a direct call sends nothing either."""
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.route().respond(200, json={"data": {}})
        with pytest.raises(ProxmoxPathError):
            # The path check runs before the target is used.
            await connector.api_get(
                _OPERATOR, cast(Any, None), {"path": "nodes/pve/qemu/100/agent/exec-status"}
            )
    assert route.call_count == 0
    await connector.aclose()


def test_api_get_declares_a_read() -> None:
    op = next(o for o in PROXMOX_READ_OPS if o.op_id == "proxmox.api.get")
    assert (op.effect, op.deletes, op.cannot_be_undone) == ("read", False, False)


@pytest.mark.asyncio
@pytest.mark.parametrize("leaf", ["list", "download"])
async def test_api_get_refuses_file_restore_before_any_request(
    proxmox_dispatch: ProxmoxConnector, leaf: str
) -> None:
    """Reading files from a backup can start a restore VM, so it is refused."""
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        route = mock.route().respond(200, json={"data": []})
        result = await _dispatch(
            "proxmox.api.get",
            {"path": f"nodes/pve/storage/backup/file-restore/{leaf}", "query": {"filepath": "/"}},
        )
    assert result["status"] != "ok", result
    assert result["extras"]["error_code"] == "invalid_params", result
    assert route.call_count == 0


# ---------------------------------------------------------------------------
# proxmox.api.get answers a redirect with an error
# ---------------------------------------------------------------------------

_REDIRECT_CODES = [301, 302, 303, 307, 308]
_FIRST_PATH = "/api2/json/cluster/resources"
_OTHER_PATH = "/api2/json/nodes/pve/qemu/100/status/current"

_AGENT_OPERATOR = Operator(
    sub=str(uuid.uuid5(uuid.NAMESPACE_URL, "agent:proxmox-e2e")),
    raw_jwt="<proxmox-e2e-raw-jwt>",
    tenant_id=_TENANT_ID,
    tenant_role=TenantRole.OPERATOR,
    principal_kind=PrincipalKind.AGENT,
    client_id="agent:proxmox-e2e",
)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("status", _REDIRECT_CODES)
async def test_api_get_answers_a_redirect_with_an_error(status: int, method: str) -> None:
    """proxmox.api.get sends one request and ends on a redirect answer."""
    connector = ProxmoxConnector(credentials_loader=_token_loader)
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        first = mock.route(path=_FIRST_PATH).respond(status, headers={"Location": _OTHER_PATH})
        other = mock.route(path=_OTHER_PATH).respond(200, json={"data": {}})
        with pytest.raises(httpx.HTTPStatusError) as raised:
            await connector.api_get(
                _OPERATOR,
                cast(Any, _fake_target()),
                {"path": "cluster/resources", "method": method},
            )
    assert raised.value.response.status_code == status
    assert first.call_count == 1
    assert other.call_count == 0
    await connector.aclose()


def _marked_location(*, absolute: bool) -> tuple[str, list[str]]:
    """A redirect address with made-up marks in its path and query, and the marks."""
    path_mark, query_mark = ("zq" + secrets.token_hex(12) for _ in range(2))
    location = f"{_OTHER_PATH}/{path_mark}?mark={query_mark}"
    return (f"{_PVE_BASE_URL}{location}" if absolute else location), [path_mark, query_mark]


async def _audit_text() -> str:
    """Every column of every audit row, as one text."""
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    return json.dumps(
        [{c.name: getattr(row, c.name) for c in AuditLog.__table__.columns} for row in rows],
        default=str,
    )


class _FailingBody(httpx.AsyncByteStream):
    """An answer body whose read fails."""

    async def __aiter__(self) -> AsyncIterator[bytes]:
        raise httpx.ReadError("the body read failed")
        yield b""  # makes this an async generator


@pytest.mark.asyncio
@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("who", ["agent", "person"])
@pytest.mark.parametrize("status", _REDIRECT_CODES)
async def test_api_get_dispatch_answers_a_redirect_with_an_error(
    proxmox_dispatch: ProxmoxConnector,
    meho_logs: MehoLogs,
    status: int,
    who: str,
    method: str,
    absolute: bool,
) -> None:
    """Through dispatch the error names the status and host names only."""
    operator = _AGENT_OPERATOR if who == "agent" else _OPERATOR
    if who == "agent":
        await give_read_everything(_TENANT_ID, operator.sub)
    location, marks = _marked_location(absolute=absolute)
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _TENANT_ID, _TARGET_NAME)
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        first = mock.route(path=_FIRST_PATH).respond(status, headers={"Location": location})
        other = mock.route(path__startswith=_OTHER_PATH).respond(200, json={"data": {}})
        result = await dispatch(
            operator=operator,
            connector_id=_CONNECTOR_ID,
            op_id="proxmox.api.get",
            target=target,
            params={"path": "cluster/resources", "method": method},
        )
    dumped = result.model_dump(mode="json")
    assert first.call_count == 1
    assert first.calls[0].request.method == method
    assert other.call_count == 0
    assert dumped["status"] == "error", dumped
    assert dumped["extras"]["error_code"] == "connector_error", dumped
    assert dumped["extras"]["exception_message"] == (
        f"Redirect response {status} from {_PVE_HOST} to {_PVE_HOST}, not followed."
    )
    places = {"answer": json.dumps(dumped), "audit": await _audit_text(), "log": meho_logs.text()}
    for place, text in places.items():
        for mark in marks:
            assert mark not in text, f"a mark of the address is in the {place}"


@pytest.mark.asyncio
async def test_api_get_reads_no_body_of_a_redirect_answer(
    proxmox_dispatch: ProxmoxConnector,
) -> None:
    """A redirect answer whose body read would fail still gives one request."""
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        first = mock.route(path=_FIRST_PATH).mock(
            side_effect=lambda _request: httpx.Response(
                302, headers={"Location": _OTHER_PATH}, stream=_FailingBody()
            )
        )
        other = mock.route(path=_OTHER_PATH).respond(200, json={"data": {}})
        result = await _dispatch("proxmox.api.get", {"path": "cluster/resources"})
    assert first.call_count == 1
    assert other.call_count == 0
    assert result["status"] == "error", result
    assert result["extras"]["exception_message"] == (
        f"Redirect response 302 from {_PVE_HOST} to {_PVE_HOST}, not followed."
    )


@pytest.mark.asyncio
async def test_redirect_log_line_names_host_names_only(
    proxmox_dispatch: ProxmoxConnector,
) -> None:
    location, marks = _marked_location(absolute=False)
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.route(path=_FIRST_PATH).respond(302, headers={"Location": location})
        with capture_logs() as logs:
            await _dispatch("proxmox.api.get", {"path": "cluster/resources"})
    lines = [e for e in logs if e["event"] == "connector_redirect_not_followed_by_operation"]
    assert len(lines) == 1
    line = lines[0]
    assert line["method"] == "GET"
    assert line["status_code"] == 302
    assert line["from_url"] == _PVE_HOST
    assert line["location"] == _PVE_HOST
    for mark in marks:
        assert mark not in json.dumps(logs, default=str)


@pytest.mark.asyncio
async def test_ticket_login_inside_api_get_follows_a_redirect_on_the_same_host(
    proxmox_ticket_dispatch: ProxmoxConnector,
) -> None:
    """The ticket login follows a redirect on the same host; the read follows none."""
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        login = mock.post("/api2/json/access/ticket").respond(
            307, headers={"Location": "/api2/json/access/ticket/"}
        )
        login_next = mock.post("/api2/json/access/ticket/").respond(
            200,
            json={"data": {"ticket": _TICKET_VALUE, "CSRFPreventionToken": _CSRF_TOKEN}},
        )
        first = mock.get(_FIRST_PATH).respond(302, headers={"Location": _OTHER_PATH})
        other = mock.route(path=_OTHER_PATH).respond(200, json={"data": {}})
        result = await _dispatch("proxmox.api.get", {"path": "cluster/resources"})
    assert login.call_count == 1
    assert login_next.call_count == 1
    assert first.call_count == 1
    assert first.calls[0].request.headers.get("Cookie") == f"PVEAuthCookie={_TICKET_VALUE}"
    assert other.call_count == 0
    assert result["status"] == "error", result
    assert result["extras"]["exception_message"] == (
        f"Redirect response 302 from {_PVE_HOST} to {_PVE_HOST}, not followed."
    )


@pytest.mark.asyncio
async def test_other_proxmox_reads_follow_a_redirect_on_the_same_host(
    proxmox_dispatch: ProxmoxConnector,
) -> None:
    """proxmox.about keeps the shared rule: a redirect on the same host is followed."""
    with respx.mock(base_url=_PVE_BASE_URL, assert_all_called=False) as mock:
        mock.get("/api2/json/version").respond(301, headers={"Location": "/api2/json/version/"})
        followed = mock.get("/api2/json/version/").respond(
            200, json={"data": {"version": "8.4.1", "release": "8.4", "repoid": "abc"}}
        )
        mock.get("/api2/json/nodes").respond(200, json={"data": []})
        result = await _dispatch("proxmox.about", {})
    assert followed.call_count == 1
    assert result["status"] == "ok", result


_OTHER_PVE_HOST = "other-pve.test.invalid"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("location", "text"),
    [
        (
            f"https://{_OTHER_PVE_HOST}:{_PVE_PORT}{_OTHER_PATH}",
            f"Redirect response 302 from {_PVE_HOST} to {_OTHER_PVE_HOST}, not followed.",
        ),
        (
            f"https://{_PVE_HOST}:{_PVE_PORT + 1}{_OTHER_PATH}",
            f"Redirect response 302 from {_PVE_HOST} to {_PVE_HOST}, not followed.",
        ),
        (None, f"Redirect response 302 from {_PVE_HOST}, with no Location header."),
    ],
    ids=["other-host", "other-port", "no-location"],
)
async def test_api_get_reads_no_body_of_any_redirect_answer(
    proxmox_dispatch: ProxmoxConnector, location: str | None, text: str
) -> None:
    """Every redirect answer that proxmox.api.get does not follow gives one request."""
    headers = {} if location is None else {"Location": location}
    with respx.mock(assert_all_called=False) as mock:
        first = mock.get(f"{_PVE_BASE_URL}{_FIRST_PATH}").mock(
            side_effect=lambda _request: httpx.Response(302, headers=headers, stream=_FailingBody())
        )
        rest = mock.route().respond(200, json={"data": {}})
        result = await _dispatch("proxmox.api.get", {"path": "cluster/resources"})
    assert first.call_count == 1
    assert rest.call_count == 0
    assert result["status"] == "error", result
    assert result["extras"]["error_code"] == "connector_error", result
    assert result["extras"]["http_status"] == 302, result
    assert result["extras"]["exception_message"] == text


@pytest.mark.asyncio
async def test_api_get_keeps_the_refusal_of_a_location_that_is_not_plain_ascii(
    proxmox_dispatch: ProxmoxConnector, meho_logs: MehoLogs
) -> None:
    """A Location with UTF-8 bytes in its path gives the status and the host-only text."""
    word = "zq" + secrets.token_hex(12)
    location = f"{_OTHER_PATH}/{word}é".encode()
    with respx.mock(assert_all_called=False) as mock:
        first = mock.get(f"{_PVE_BASE_URL}{_FIRST_PATH}").mock(
            side_effect=lambda _request: httpx.Response(302, headers=[(b"Location", location)])
        )
        rest = mock.route().respond(200, json={"data": {}})
        result = await _dispatch("proxmox.api.get", {"path": "cluster/resources"})
    assert first.call_count == 1
    assert rest.call_count == 0
    assert result["status"] == "error", result
    assert result["extras"]["error_code"] == "connector_error", result
    assert result["extras"]["http_status"] == 302, result
    assert result["extras"]["exception_message"] == (
        f"Redirect response 302 from {_PVE_HOST} to {_PVE_HOST}, not followed."
    )
    places = {"answer": json.dumps(result), "audit": await _audit_text(), "log": meho_logs.text()}
    for place, text in places.items():
        assert word not in text, f"the made-up path is in the {place}"
