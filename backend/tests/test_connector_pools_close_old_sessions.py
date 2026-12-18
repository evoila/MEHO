# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The HTTP and SSH connection pools close what is never used again.

HTTP: a change of a target's TLS trust or URL gives it a new pool key. The
client built under the old key is closed and leaves the pool, so a target
keeps one client. Before the fix the old client stayed open for the life of
the process.

SSH: a connection idle past the pool's time limit is closed at the next
login of any caller, not only when the same caller comes back. A connect
lock no call holds is dropped with it. Before the fix both stayed for the
life of the process.

Only the SSH login (``asyncssh.connect``) and the Vault read are replaced.
"""

from __future__ import annotations

import asyncio
import time
import types
import uuid
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import patch

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.adapters import HttpConnector
from meho_backplane.connectors.adapters.ssh import _POOL_TTL_S, _pool_key
from meho_backplane.connectors.linux.connector import LinuxSshConnector
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from tests._ssh_fakes import FakeSshProcess

_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")
_SECRET = {"username": "svc", "password": "made-up-password", "known_hosts_insecure": True}


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


class _Http(HttpConnector):
    product = "test-http-pool"

    async def auth_headers(self, target: Any, operator: Operator) -> dict[str, str]:
        return {}

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


def _http_target(
    *,
    target_id: str = "id-1",
    tenant_id: str = "tenant-a",
    host: str = "a.example.com",
    verify_tls: bool = True,
) -> Any:
    return types.SimpleNamespace(
        name="t",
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


@pytest.mark.asyncio
async def test_target_change_closes_the_client_built_before() -> None:
    conn = _Http()
    before = await conn._http_client(_http_target())
    after = await conn._http_client(_http_target(host="b.example.com"))

    assert before.is_closed
    assert not after.is_closed
    assert list(conn._clients.values()) == [after]
    await conn.aclose()


@pytest.mark.asyncio
async def test_many_changes_leave_one_client_per_target() -> None:
    conn = _Http()
    clients = [
        await conn._http_client(_http_target(host=f"h{i}.example.com", verify_tls=i % 2 == 0))
        for i in range(5)
    ]

    assert len(conn._clients) == 1
    assert all(client.is_closed for client in clients[:-1])
    assert not clients[-1].is_closed
    await conn.aclose()


@pytest.mark.asyncio
async def test_same_values_reuse_the_client_and_close_nothing() -> None:
    conn = _Http()
    first = await conn._http_client(_http_target())
    again = await conn._http_client(_http_target())

    assert again is first
    assert not first.is_closed
    await conn.aclose()


@pytest.mark.asyncio
async def test_second_tenant_with_the_same_target_id_keeps_the_first_tenants_client() -> None:
    """Tenant B's target has the same id; its client must not close tenant A's."""
    conn = _Http()
    client_a = await conn._http_client(_http_target(tenant_id="tenant-a"))
    client_b = await conn._http_client(_http_target(tenant_id="tenant-b", host="b.example.com"))

    assert not client_a.is_closed
    assert not client_b.is_closed
    assert len(conn._clients) == 2
    await conn.aclose()


@pytest.mark.asyncio
async def test_other_target_of_the_same_tenant_keeps_its_client() -> None:
    conn = _Http()
    one = await conn._http_client(_http_target(target_id="id-1"))
    two = await conn._http_client(_http_target(target_id="id-2", host="b.example.com"))

    assert not one.is_closed
    assert not two.is_closed
    await conn.aclose()


@pytest.mark.asyncio
async def test_refused_change_keeps_the_working_client() -> None:
    """A change to a bad value fails before the pool, so nothing is closed."""
    conn = _Http()
    good = await conn._http_client(_http_target())
    bad = _http_target()
    bad.extras = {"scheme": "htp"}

    with pytest.raises(ValueError, match=r"extras\.scheme"):
        await conn._http_client(bad)

    assert not good.is_closed
    assert list(conn._clients.values()) == [good]
    await conn.aclose()


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _SshTarget:
    name: str = "linux-host"
    host: str = "host.example.invalid"
    port: int | None = 22
    secret_ref: str | None = "tenants/test/linux-host"
    auth_model: str | None = "shared_service_account"
    extras: dict[str, Any] = field(default_factory=dict)
    id: uuid.UUID = field(default_factory=uuid.uuid4)
    tenant_id: uuid.UUID = _TENANT_A


def _person(sub: str, tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt=f"{sub}.test.jwt",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
    )


class _FakeLogin:
    def __init__(self) -> None:
        self.closed = False

    def is_closed(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None

    def create_process(self, cmd: str, **_kwargs: Any) -> FakeSshProcess:
        return FakeSshProcess(command=cmd, stdout="ok\n")


class _Logins:
    def __init__(self) -> None:
        self.opened: list[_FakeLogin] = []

    async def read_secret(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return dict(_SECRET)

    async def connect(self, *_args: Any, **_kwargs: Any) -> _FakeLogin:
        login = _FakeLogin()
        self.opened.append(login)
        return login


@pytest.fixture
def logins() -> Any:
    fake = _Logins()
    with (
        patch("meho_backplane.connectors.adapters.ssh.load_vault_secret_data", fake.read_secret),
        patch("asyncssh.connect", fake.connect),
    ):
        yield fake


async def _run(conn: LinuxSshConnector, target: _SshTarget, operator: Operator) -> None:
    await conn._run_command(target, "true", operator=operator)  # type: ignore[arg-type]


def _make_idle(conn: LinuxSshConnector, key: Any) -> None:
    login, _ = conn._connections[key]
    conn._connections[key] = (login, time.monotonic() - _POOL_TTL_S - 1)


@pytest.mark.asyncio
async def test_idle_connection_of_a_caller_who_never_returns_is_closed(logins: Any) -> None:
    conn = LinuxSshConnector()
    target = _SshTarget()
    alice, bob = _person("alice"), _person("bob")
    await _run(conn, target, alice)
    alice_key = _pool_key(target, alice)
    _make_idle(conn, alice_key)

    other = _SshTarget()
    await _run(conn, other, bob)

    assert logins.opened[0].closed
    assert alice_key not in conn._connections
    assert alice_key not in conn._connect_locks
    assert alice_key not in conn._read_as
    assert list(conn._connections) == [_pool_key(other, bob)]
    await conn.aclose()


@pytest.mark.asyncio
async def test_connection_in_use_within_the_time_limit_stays_open(logins: Any) -> None:
    conn = LinuxSshConnector()
    alice, bob = _person("alice"), _person("bob")
    target = _SshTarget()
    await _run(conn, target, alice)

    await _run(conn, target, bob)

    assert not logins.opened[0].closed
    assert _pool_key(target, alice) in conn._connections
    assert _pool_key(target, alice) in conn._connect_locks
    await conn.aclose()


@pytest.mark.asyncio
async def test_connection_closed_by_the_far_end_is_dropped(logins: Any) -> None:
    conn = LinuxSshConnector()
    alice, bob = _person("alice"), _person("bob")
    await _run(conn, _SshTarget(), alice)
    logins.opened[0].closed = True

    await _run(conn, _SshTarget(), bob)

    assert len(conn._connections) == 1
    assert len(conn._connect_locks) == 1
    await conn.aclose()


@pytest.mark.asyncio
async def test_connect_lock_held_by_a_running_login_is_kept(logins: Any) -> None:
    conn = LinuxSshConnector()
    target = _SshTarget()
    carol = _person("carol")
    held_key = _pool_key(target, carol)
    held = conn._connect_locks[held_key] = asyncio.Lock()
    await held.acquire()
    try:
        await _run(conn, _SshTarget(), _person("bob"))
        assert conn._connect_locks[held_key] is held
    finally:
        held.release()
    await conn.aclose()


@pytest.mark.asyncio
async def test_unused_connect_locks_do_not_grow_with_callers(logins: Any) -> None:
    conn = LinuxSshConnector()
    target = _SshTarget()
    for index in range(20):
        caller = _person(f"user-{index}")
        await _run(conn, target, caller)
        _make_idle(conn, _pool_key(target, caller))

    assert len(conn._connections) == 1
    assert len(conn._connect_locks) == 1
    assert sum(not login.closed for login in logins.opened) == 1
    await conn.aclose()


@pytest.mark.asyncio
async def test_second_login_for_one_key_closes_the_first(logins: Any) -> None:
    """Two logins for one key (a dropped lock race) leave no connection open outside the pool."""
    conn = LinuxSshConnector()
    target = _SshTarget()
    alice = _person("alice")
    key = _pool_key(target, alice)
    first, second = _FakeLogin(), _FakeLogin()

    await conn._keep(key, first)  # type: ignore[arg-type]
    await conn._keep(key, second)  # type: ignore[arg-type]

    assert first.closed
    assert not second.closed
    assert conn._connections[key][0] is second
    await conn.aclose()


@pytest.mark.asyncio
async def test_second_tenant_login_closes_only_idle_connections(logins: Any) -> None:
    """A login in tenant B closes tenant A's idle connection and keeps its live one."""
    conn = LinuxSshConnector()
    live_target, idle_target = _SshTarget(), _SshTarget()
    alice = _person("alice")
    await _run(conn, live_target, alice)
    await _run(conn, idle_target, alice)
    _make_idle(conn, _pool_key(idle_target, alice))

    other_tenant = _SshTarget(id=live_target.id, tenant_id=_TENANT_B)
    await _run(conn, other_tenant, _person("alice", _TENANT_B))

    live, idle, _other = logins.opened
    assert not live.closed
    assert idle.closed
    assert _pool_key(live_target, alice) in conn._connections
    assert len(conn._connections) == 2
    await conn.aclose()
