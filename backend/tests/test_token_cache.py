# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for :class:`BaseTokenCache`, the login token cache every connector shares.

* A probe (the system operator) never gets a caller's token, and its own
  token is never kept for a caller.
* A second caller gets the kept token only after their own secret read;
  a refused read raises and gives nothing.
* A read counts for ``reader_ttl_seconds``; after that the caller reads
  again before the kept token is handed out.
* One token per target and secret reference: a second tenant's target with
  the same id, or a new secret reference, logs in again.
* A failed login keeps nothing, not even the caller's read.
* A caller without a token of their own is refused, cold or warm cache.
* The check runner is its own caller, also under a person's ``sub``.
* ``forget`` waits for a login in progress and drops every secret
  reference of the target.
* A time limit that is not a finite number more than ``0`` is refused.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.vault import VaultRoleDeniedError
from meho_backplane.connectors._shared.system_operator import synthesise_system_operator
from meho_backplane.connectors._shared.token_cache import BaseTokenCache
from meho_backplane.connectors._shared.vault_creds import OperatorTokenRequiredError

_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")
_SECRET = "made-up-secret-7Qx9"


@dataclass(frozen=True)
class _Target:
    id: uuid.UUID = field(default_factory=uuid.uuid4)
    tenant_id: uuid.UUID = _TENANT_A
    secret_ref: str = "vault:kv/data/targets/one"


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _person(sub: str, tenant_id: uuid.UUID = _TENANT_A) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt=f"{sub}.test.jwt",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
    )


class _Vendor:
    """Counts secret reads per caller and logins; each login gives a new token."""

    def __init__(self) -> None:
        self.reads: list[str] = []
        self.logins = 0
        self.refuse: set[str] = set()

    def reader(self, operator: Operator) -> Callable[[], Awaitable[str]]:
        async def _read() -> str:
            self.reads.append(operator.sub)
            if operator.sub in self.refuse:
                raise VaultRoleDeniedError("permission denied")
            return _SECRET

        return _read

    async def login(self, secret: str) -> str:
        assert secret == _SECRET
        self.logins += 1
        return f"token-{self.logins}"


async def _get(
    cache: BaseTokenCache[str, str], vendor: _Vendor, target: _Target, operator: Operator
) -> str:
    return await cache.get(
        target, operator, read_secret=vendor.reader(operator), login=vendor.login
    )


@pytest.mark.asyncio
async def test_a_kept_token_is_reused_by_the_same_caller() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, alice = _Vendor(), _Target(), _person("alice")

    assert await _get(cache, vendor, target, alice) == "token-1"
    assert await _get(cache, vendor, target, alice) == "token-1"
    assert vendor.reads == ["alice"]
    assert vendor.logins == 1


@pytest.mark.asyncio
async def test_a_second_caller_reads_the_secret_once_then_shares_the_token() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target = _Vendor(), _Target()

    await _get(cache, vendor, target, _person("alice"))
    assert await _get(cache, vendor, target, _person("bob")) == "token-1"
    assert await _get(cache, vendor, target, _person("bob")) == "token-1"

    assert vendor.reads == ["alice", "bob"]
    assert vendor.logins == 1


@pytest.mark.asyncio
async def test_a_refused_read_gives_no_kept_token() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target = _Vendor(), _Target()
    await _get(cache, vendor, target, _person("alice"))
    vendor.refuse.add("mallory")

    with pytest.raises(VaultRoleDeniedError):
        await _get(cache, vendor, target, _person("mallory"))
    with pytest.raises(VaultRoleDeniedError):
        await _get(cache, vendor, target, _person("mallory"))
    assert vendor.reads == ["alice", "mallory", "mallory"]


@pytest.mark.asyncio
async def test_a_probe_never_gets_a_callers_token() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, probe = _Vendor(), _Target(), synthesise_system_operator()
    await _get(cache, vendor, target, _person("alice"))

    assert await _get(cache, vendor, target, probe) == "token-2"
    assert await _get(cache, vendor, target, probe) == "token-3"
    assert vendor.logins == 3


@pytest.mark.asyncio
async def test_a_probes_token_is_never_kept_for_a_caller() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, probe = _Vendor(), _Target(), synthesise_system_operator()
    assert await _get(cache, vendor, target, probe) == "token-1"

    assert await _get(cache, vendor, target, _person("alice")) == "token-2"
    assert vendor.reads == ["system:connector-probe", "alice"]


@pytest.mark.asyncio
async def test_a_refused_probe_read_raises() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, probe = _Vendor(), _Target(), synthesise_system_operator()
    await _get(cache, vendor, target, _person("alice"))
    vendor.refuse.add(probe.sub)

    with pytest.raises(VaultRoleDeniedError):
        await _get(cache, vendor, target, probe)


@pytest.mark.asyncio
async def test_a_caller_reads_again_after_the_reader_time_limit() -> None:
    clock = _Clock()
    cache: BaseTokenCache[str, str] = BaseTokenCache(reader_ttl_seconds=60, clock=clock)
    vendor, target, alice = _Vendor(), _Target(), _person("alice")
    await _get(cache, vendor, target, alice)

    clock.now += 59
    await _get(cache, vendor, target, alice)
    assert vendor.reads == ["alice"]

    clock.now += 1
    assert await _get(cache, vendor, target, alice) == "token-1"
    assert vendor.reads == ["alice", "alice"]
    assert vendor.logins == 1


@pytest.mark.asyncio
async def test_a_right_taken_away_reaches_the_warm_cache_after_the_time_limit() -> None:
    clock = _Clock()
    cache: BaseTokenCache[str, str] = BaseTokenCache(reader_ttl_seconds=60, clock=clock)
    vendor, target, alice = _Vendor(), _Target(), _person("alice")
    await _get(cache, vendor, target, alice)
    vendor.refuse.add("alice")
    clock.now += 60

    with pytest.raises(VaultRoleDeniedError):
        await _get(cache, vendor, target, alice)


@pytest.mark.asyncio
async def test_a_second_tenants_target_with_the_same_id_logs_in_on_its_own() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, shared_id = _Vendor(), uuid.uuid4()
    in_a = _Target(id=shared_id, tenant_id=_TENANT_A)
    in_b = _Target(id=shared_id, tenant_id=_TENANT_B)

    assert await _get(cache, vendor, in_a, _person("alice")) == "token-1"
    assert await _get(cache, vendor, in_b, _person("alice", _TENANT_B)) == "token-2"
    assert await _get(cache, vendor, in_a, _person("alice")) == "token-1"


@pytest.mark.asyncio
async def test_a_new_secret_reference_logs_in_again() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, old = _Vendor(), _Target()
    new = _Target(id=old.id, secret_ref="vault:kv/data/targets/two")
    alice = _person("alice")
    await _get(cache, vendor, old, alice)

    assert await _get(cache, vendor, new, alice) == "token-2"
    assert vendor.reads == ["alice", "alice"]


@pytest.mark.asyncio
async def test_a_failed_login_keeps_nothing() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, alice = _Vendor(), _Target(), _person("alice")

    async def _broken_login(secret: str) -> str:
        raise RuntimeError("vendor answered 503")

    with pytest.raises(RuntimeError, match="503"):
        await cache.get(target, alice, read_secret=vendor.reader(alice), login=_broken_login)
    assert cache._readers.callers(target) == frozenset()
    assert await _get(cache, vendor, target, alice) == "token-1"


@pytest.mark.asyncio
async def test_a_failed_login_does_not_let_the_caller_use_a_later_token() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target = _Vendor(), _Target()
    mallory = _person("mallory")

    async def _broken_login(secret: str) -> str:
        raise RuntimeError("vendor answered 503")

    with pytest.raises(RuntimeError):
        await cache.get(target, mallory, read_secret=vendor.reader(mallory), login=_broken_login)
    await _get(cache, vendor, target, _person("alice"))
    vendor.refuse.add("mallory")

    with pytest.raises(VaultRoleDeniedError):
        await _get(cache, vendor, target, mallory)


@pytest.mark.asyncio
async def test_forget_and_clear_drop_tokens_and_reads() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, other, alice = _Vendor(), _Target(), _Target(), _person("alice")
    await _get(cache, vendor, target, alice)
    await _get(cache, vendor, other, alice)

    await cache.forget(target)
    assert await _get(cache, vendor, target, alice) == "token-3"
    assert await _get(cache, vendor, other, alice) == "token-2"

    await cache.clear()
    assert await _get(cache, vendor, other, alice) == "token-4"
    assert vendor.reads == ["alice", "alice", "alice", "alice"]


@pytest.mark.asyncio
async def test_the_secret_never_shows_in_a_refusal() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target = _Vendor(), _Target()
    await _get(cache, vendor, target, _person("alice"))
    vendor.refuse.add("mallory")

    with pytest.raises(VaultRoleDeniedError) as refused:
        await _get(cache, vendor, target, _person("mallory"))
    assert _SECRET not in repr(refused.value)
    assert _SECRET not in repr(cache.__dict__)


def _no_token(operator: Operator) -> Operator:
    return operator.model_copy(update={"raw_jwt": ""})


@pytest.mark.asyncio
async def test_a_caller_without_a_token_is_refused_on_a_cold_cache() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target = _Vendor(), _Target()

    with pytest.raises(OperatorTokenRequiredError):
        await _get(cache, vendor, target, _no_token(_person("alice")))
    assert vendor.reads == []
    assert vendor.logins == 0


@pytest.mark.asyncio
async def test_a_caller_without_a_token_is_refused_on_a_warm_cache() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, alice = _Vendor(), _Target(), _person("alice")
    await _get(cache, vendor, target, alice)

    with pytest.raises(OperatorTokenRequiredError):
        await _get(cache, vendor, target, _no_token(alice))
    assert vendor.reads == ["alice"]


@pytest.mark.asyncio
async def test_the_check_runner_reads_on_its_own_under_a_persons_sub() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, alice = _Vendor(), _Target(), _person("alice")
    runner = alice.model_copy(update={"check_runner_dispatch": True})
    await _get(cache, vendor, target, alice)

    assert await _get(cache, vendor, target, runner) == "token-1"
    assert vendor.reads == ["alice", "alice"]
    assert cache._readers.callers(target) == {("operator", "alice"), ("check-runner", "alice")}


@pytest.mark.asyncio
async def test_a_refused_check_runner_read_gives_nothing_under_a_persons_sub() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, alice = _Vendor(), _Target(), _person("alice")
    runner = alice.model_copy(update={"check_runner_dispatch": True})
    await _get(cache, vendor, target, alice)

    async def _refused() -> str:
        raise VaultRoleDeniedError("permission denied")

    with pytest.raises(VaultRoleDeniedError):
        await cache.get(target, runner, read_secret=_refused, login=vendor.login)
    assert cache._readers.callers(target) == {("operator", "alice")}


@pytest.mark.asyncio
async def test_forget_drops_the_tokens_of_every_secret_reference() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, old, alice = _Vendor(), _Target(), _person("alice")
    new = _Target(id=old.id, secret_ref="vault:kv/data/targets/two")
    await _get(cache, vendor, old, alice)
    await _get(cache, vendor, new, alice)
    assert len(cache._entries) == 2

    await cache.forget(new)

    assert cache._entries == {}
    assert cache._readers.callers(old) == frozenset()
    assert await _get(cache, vendor, old, alice) == "token-3"


@pytest.mark.asyncio
async def test_forget_waits_for_a_login_in_progress_and_then_drops_it() -> None:
    cache: BaseTokenCache[str, str] = BaseTokenCache()
    vendor, target, alice = _Vendor(), _Target(), _person("alice")
    started, release = asyncio.Event(), asyncio.Event()

    async def _slow_login(secret: str) -> str:
        started.set()
        await release.wait()
        return await vendor.login(secret)

    getting = asyncio.create_task(
        cache.get(target, alice, read_secret=vendor.reader(alice), login=_slow_login)
    )
    await started.wait()
    forgetting = asyncio.create_task(cache.forget(target))
    await asyncio.sleep(0)
    assert not forgetting.done()

    release.set()
    assert await getting == "token-1"
    await forgetting

    assert cache._entries == {}
    assert cache._readers.callers(target) == frozenset()
    assert await _get(cache, vendor, target, alice) == "token-2"


@pytest.mark.parametrize("ttl", [0, -1.0, float("nan"), float("inf"), float("-inf"), True, False])
def test_a_reader_time_limit_that_is_not_a_finite_number_more_than_zero_is_refused(
    ttl: float,
) -> None:
    with pytest.raises(ValueError, match="ttl_seconds"):
        BaseTokenCache[str, str](reader_ttl_seconds=ttl)
