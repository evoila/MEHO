# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The HTTP and SSH connection pools close the sessions no call will use again.

HTTP: a pooled client of a target whose TLS trust or address changed is
closed when the new client is built, and a client unused for longer than
``_CLIENT_IDLE_TTL_S`` is closed on a later call for any target. SSH: a
connection unused for longer than ``_POOL_TTL_S`` is closed on a later call
of any caller, and the per-caller connect locks are forgotten once no call
uses them. Before this, both stayed open until the process stopped.
"""

from __future__ import annotations

import asyncio
import types
import uuid
from typing import Any

import pytest

from meho_backplane.connectors.adapters import http as http_adapter
from meho_backplane.connectors.adapters import ssh as ssh_adapter
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.adapters.ssh import _pool_key
from meho_backplane.connectors.linux.connector import LinuxSshConnector
from tests._ssh_fakes import FakeSshConnection

_TENANT_A = "00000000-0000-0000-0000-00000000000a"
_TENANT_B = "00000000-0000-0000-0000-00000000000b"
_TARGET_ID = "11111111-1111-1111-1111-111111111111"


class _Clock:
    """A stand-in for ``time.monotonic`` the test moves by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class _Connector(HttpConnector):
    product = "test-http"

    async def auth_headers(self, target: Any, operator: Any) -> dict[str, str]:
        return {}

    async def fingerprint(self, target: Any, operator: Any = None) -> Any:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> Any:  # type: ignore[override]
        raise NotImplementedError


def _http_target(
    *,
    tenant_id: str = _TENANT_A,
    target_id: str = _TARGET_ID,
    host: str = "app.example.com",
    verify_tls: bool = True,
) -> Any:
    return types.SimpleNamespace(
        name="app",
        host=host,
        port=443,
        id=target_id,
        tenant_id=tenant_id,
        auth_model="impersonation",
        verify_tls=verify_tls,
        tls_ca_pin=None,
        tls_server_name=None,
        extras={},
    )


def _track_close(client: Any, closed: list[Any]) -> None:
    original = client.aclose

    async def _close() -> None:
        closed.append(client)
        await original()

    client.aclose = _close


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(http_adapter.time, "monotonic", fake)
    return fake


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_changed_target_closes_the_old_http_client(clock: _Clock) -> None:
    """A target whose TLS trust changed gets a new client, and the old one is closed."""
    conn = _Connector()
    closed: list[Any] = []
    old = await conn._http_client(_http_target(verify_tls=True))
    _track_close(old, closed)

    new = await conn._http_client(_http_target(verify_tls=False))

    assert new is not old
    assert closed == [old]
    assert list(conn._clients.values()) == [new]
    await conn.aclose()


@pytest.mark.asyncio
async def test_changed_address_closes_the_old_http_client(clock: _Clock) -> None:
    """A target moved to another host gets a new client, and the old one is closed."""
    conn = _Connector()
    closed: list[Any] = []
    old = await conn._http_client(_http_target(host="old.example.com"))
    _track_close(old, closed)

    await conn._http_client(_http_target(host="new.example.com"))

    assert closed == [old]
    await conn.aclose()


@pytest.mark.asyncio
async def test_other_tenant_same_target_id_keeps_its_client(clock: _Clock) -> None:
    """A change in one tenant never closes another tenant's client."""
    conn = _Connector()
    closed: list[Any] = []
    other_tenant = await conn._http_client(_http_target(tenant_id=_TENANT_B))
    _track_close(other_tenant, closed)

    await conn._http_client(_http_target(verify_tls=True))
    await conn._http_client(_http_target(verify_tls=False))

    assert closed == []
    assert other_tenant in conn._clients.values()
    await conn.aclose()


@pytest.mark.asyncio
async def test_idle_http_client_is_closed_on_a_later_call(clock: _Clock) -> None:
    """A client unused past the idle window is closed when any other target is called."""
    conn = _Connector()
    closed: list[Any] = []
    idle = await conn._http_client(_http_target(target_id="idle-target"))
    _track_close(idle, closed)

    clock.now += http_adapter._CLIENT_IDLE_TTL_S + 1
    await conn._http_client(_http_target(target_id="busy-target"))

    assert closed == [idle]
    assert idle not in conn._clients.values()
    await conn.aclose()


@pytest.mark.asyncio
async def test_recently_used_http_client_stays_open(clock: _Clock) -> None:
    """A client used inside the idle window is kept and handed out again."""
    conn = _Connector()
    closed: list[Any] = []
    target = _http_target(target_id="recent-target")
    recent = await conn._http_client(target)
    _track_close(recent, closed)

    clock.now += http_adapter._CLIENT_IDLE_TTL_S - 1
    await conn._http_client(_http_target(target_id="other-target"))

    assert closed == []
    assert await conn._http_client(target) is recent
    await conn.aclose()


@pytest.mark.asyncio
async def test_idle_client_comes_back_fresh_for_its_own_target(clock: _Clock) -> None:
    """A target's own client is reused after a long pause, not closed under it."""
    conn = _Connector()
    target = _http_target()
    first = await conn._http_client(target)

    clock.now += http_adapter._CLIENT_IDLE_TTL_S * 3
    assert await conn._http_client(target) is first
    await conn.aclose()


@pytest.mark.asyncio
async def test_failed_close_of_old_client_does_not_fail_the_call(clock: _Clock) -> None:
    """When closing an old client raises, the call still gets its new client."""
    conn = _Connector()
    old = await conn._http_client(_http_target(verify_tls=True))
    real_close = old.aclose

    async def _broken_close() -> None:
        raise RuntimeError("made-up close failure")

    old.aclose = _broken_close  # type: ignore[method-assign]

    new = await conn._http_client(_http_target(verify_tls=False))

    assert new is not old
    assert list(conn._clients.values()) == [new]
    await real_close()
    await conn.aclose()


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------


def _ssh_target(tenant_id: str = _TENANT_A, target_id: str = _TARGET_ID) -> Any:
    return types.SimpleNamespace(
        name="linux-host",
        host="host.example.invalid",
        port=22,
        secret_ref="tenants/test/linux-host",
        auth_model="shared_service_account",
        extras={},
        id=uuid.UUID(target_id),
        tenant_id=uuid.UUID(tenant_id),
        updated_at=None,
    )


def _operator(sub: str) -> Any:
    from meho_backplane.auth.operator import Operator, TenantRole

    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt=f"{sub}.test.jwt",
        tenant_id=uuid.UUID(_TENANT_A),
        tenant_role=TenantRole.OPERATOR,
    )


@pytest.fixture
def ssh_clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(ssh_adapter.time, "monotonic", fake)
    return fake


@pytest.mark.asyncio
async def test_idle_ssh_connection_of_another_caller_is_closed(ssh_clock: _Clock) -> None:
    """A connection idle past the TTL is closed on another caller's call."""
    conn = LinuxSshConnector()
    target = _ssh_target()
    idle_key = _pool_key(target, _operator("alice"))
    busy_key = _pool_key(target, _operator("bob"))
    idle_conn, busy_conn = FakeSshConnection(), FakeSshConnection()
    conn._connections[idle_key] = (idle_conn, ssh_clock.now)
    conn._read_as[idle_key] = "alice-login"

    ssh_clock.now += ssh_adapter._POOL_TTL_S + 1
    conn._connections[busy_key] = (busy_conn, ssh_clock.now)

    assert await conn._connect(target, _operator("bob")) is busy_conn

    assert idle_conn.is_closed()
    assert idle_key not in conn._connections
    assert idle_key not in conn._read_as
    assert not busy_conn.is_closed()


@pytest.mark.asyncio
async def test_fresh_ssh_connections_are_kept(ssh_clock: _Clock) -> None:
    """Connections used inside the TTL stay open and pooled."""
    conn = LinuxSshConnector()
    target = _ssh_target()
    other_key = _pool_key(target, _operator("alice"))
    own_key = _pool_key(target, _operator("bob"))
    other_conn, own_conn = FakeSshConnection(), FakeSshConnection()
    conn._connections[other_key] = (other_conn, ssh_clock.now)
    conn._connections[own_key] = (own_conn, ssh_clock.now)

    ssh_clock.now += ssh_adapter._POOL_TTL_S - 1
    await conn._connect(target, _operator("bob"))

    assert not other_conn.is_closed()
    assert other_key in conn._connections


@pytest.mark.asyncio
async def test_failed_close_of_idle_ssh_connection_does_not_fail_the_call(
    ssh_clock: _Clock,
) -> None:
    """When closing an idle connection raises, the caller still gets its own."""
    conn = LinuxSshConnector()
    target = _ssh_target()
    idle_key = _pool_key(target, _operator("alice"))
    own_key = _pool_key(target, _operator("bob"))
    broken, own_conn = FakeSshConnection(), FakeSshConnection()

    def _broken_close() -> None:
        raise OSError("made-up close failure")

    broken.close = _broken_close  # type: ignore[method-assign]
    conn._connections[idle_key] = (broken, ssh_clock.now)
    ssh_clock.now += ssh_adapter._POOL_TTL_S + 1
    conn._connections[own_key] = (own_conn, ssh_clock.now)

    assert await conn._connect(target, _operator("bob")) is own_conn
    assert idle_key not in conn._connections


@pytest.mark.asyncio
async def test_connect_lock_is_forgotten_when_no_call_uses_it(
    ssh_clock: _Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed login leaves no connect lock behind."""
    conn = LinuxSshConnector()

    async def _no_vault(*_: Any, **__: Any) -> dict[str, Any]:
        raise RuntimeError("made-up vault outage")

    monkeypatch.setattr(conn, "_auth_config", _no_vault)

    with pytest.raises(RuntimeError):
        await conn._connect(_ssh_target(), _operator("alice"))

    assert conn._connect_locks == {}
    assert conn._connect_lock_users == {}


@pytest.mark.asyncio
async def test_connect_lock_held_by_a_running_login_is_kept(
    ssh_clock: _Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While one login runs, a second call of the same caller waits on the same lock."""
    conn = LinuxSshConnector()
    target = _ssh_target()
    key = _pool_key(target, _operator("alice"))
    started, release = asyncio.Event(), asyncio.Event()
    calls = 0

    async def _slow_vault(*_: Any, **__: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        raise RuntimeError("made-up vault outage")

    monkeypatch.setattr(conn, "_auth_config", _slow_vault)

    first = asyncio.create_task(conn._connect(target, _operator("alice")))
    await started.wait()
    second = asyncio.create_task(conn._connect(target, _operator("alice")))
    await asyncio.sleep(0)
    # A third caller's call sweeps the pool while the login runs.
    other = asyncio.create_task(conn._connect(target, _operator("bob")))
    await asyncio.sleep(0)

    assert conn._connect_locks[key].locked()
    assert conn._connect_lock_users[key] == 2

    release.set()
    for task in (first, second, other):
        with pytest.raises(RuntimeError):
            await task
    assert calls == 3
    assert conn._connect_locks == {}
    assert conn._connect_lock_users == {}


@pytest.mark.asyncio
async def test_connection_running_a_long_command_is_not_swept(
    ssh_clock: _Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A connection still running a command is kept, however long ago it was taken."""
    conn = LinuxSshConnector()
    target = _ssh_target()
    long_key = _pool_key(target, _operator("alice"))
    own_key = _pool_key(target, _operator("bob"))
    long_conn, own_conn = FakeSshConnection(), FakeSshConnection()
    conn._connections[long_key] = (long_conn, ssh_clock.now)
    started, release = asyncio.Event(), asyncio.Event()

    async def _slow_run(*_: Any, **__: Any) -> Any:
        started.set()
        await release.wait()
        return types.SimpleNamespace(exit_status=0, stdout="", stderr="")

    monkeypatch.setattr(ssh_adapter, "run_capped", _slow_run)
    command = asyncio.create_task(conn._run_command(target, "true", operator=_operator("alice")))
    await started.wait()

    ssh_clock.now += ssh_adapter._POOL_TTL_S * 3
    conn._connections[own_key] = (own_conn, ssh_clock.now)
    await conn._connect(target, _operator("bob"))
    assert not long_conn.is_closed()

    release.set()
    await command
    # The finished command counts as the last use of its connection.
    assert conn._connections[long_key] == (long_conn, ssh_clock.now)
    assert conn._in_use == {}
