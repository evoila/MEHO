# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""PostgreSQL concurrency tests for Keycloak target high-risk take-off (#7459).

On SQLite ``SELECT ... FOR UPDATE`` is a no-op, so these tests run against a
real PostgreSQL database (via ``pg_engine``) using the full preview, pending
approval request, Platform Admin approval, and ``resume_dispatch_after_approval``
flow:

1. No row lock is held during the outbound JWKS key read: a second session can
   commit an address change while the key read is in flight, and the locked
   re-read afterwards refuses the take-off without lowering.
2. When a second session holds ``FOR UPDATE`` on the target row and writes
   MEHO's permanent ``meho`` mark, the approved take-off waits on the real row
   lock until the second session commits and then refuses without lowering.

Without Docker the ``async_pg_url`` fixture skips these tests; CI runs them.
"""

from __future__ import annotations

import asyncio
import inspect
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio
import respx
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.targets.high_risk_ops import (
    TARGETS_UNMARK_HIGH_RISK_OP_ID,
    register_targets_high_risk_operations,
)
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.settings import get_settings
from meho_backplane.targets.high_risk import is_high_risk
from tests._fresh_sign_in_proof import fresh_proof
from tests._oidc_jwt_helpers import (
    AUDIENCE as _AUDIENCE,
)
from tests._oidc_jwt_helpers import (
    ISSUER as _ISSUER,
)
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._targets_helpers import _insert_target

#: One of the two tenants ``pg_engine`` seeds on entry.
_TENANT: uuid.UUID = uuid.UUID("11111111-1111-1111-1111-111111111111")
_KC_HOST = "kc-pg-lock.example.test"
_REASON = "verified separate realm in test"
_WATCH_SECONDS = 0.4

_MEHO_KEYS = public_jwks(make_rsa_keypair("meho-pg-key"))
_OTHER_KEYS = public_jwks(make_rsa_keypair("other-pg-key"))

KeyAnswer = Callable[[httpx.Request], Any]


def _serves_other(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json=_OTHER_KEYS)


def _no_realm(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(404, json={"error": "Realm does not exist"})


def _certs_url(path: str) -> str:
    return f"https://{_KC_HOST}{path}/realms/meho/protocol/openid-connect/certs"


@contextmanager
def _login_keys(root: KeyAnswer, auth: KeyAnswer = _no_realm) -> Iterator[list[httpx.Request]]:
    sent: list[httpx.Request] = []

    def keep(answer: KeyAnswer) -> Callable[[httpx.Request], Any]:
        async def side_effect(request: httpx.Request) -> Any:
            sent.append(request)
            result = answer(request)
            return await result if inspect.isawaitable(result) else result

        return side_effect

    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, _MEHO_KEYS)
        router.get(_certs_url("")).mock(side_effect=keep(root))
        router.get(_certs_url("/auth")).mock(side_effect=keep(auth))
        yield sent


@pytest_asyncio.fixture
async def _ready(pg_engine: None, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_high_risk_operations(embedding_service=service)
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


def _platform_admin(sub: str = "pa-pg-test") -> Operator:
    return Operator(
        sub=sub,
        name="Platform Admin",
        email="pa@example.test",
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        platform_admin=True,
        web_session=True,
    )


async def _seed_keycloak(name: str) -> TargetORM:
    return await _insert_target(
        tenant_id=_TENANT,
        name=name,
        product="keycloak",
        host=_KC_HOST,
        extras={"managed_realm": "apps"},
    )


async def _park_and_approve(caller: Operator, target_id: uuid.UUID) -> Any:
    args = {
        "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
        "op_id": TARGETS_UNMARK_HIGH_RISK_OP_ID,
        "params": {"target_id": str(target_id), "reason": _REASON},
    }
    preview = await preview_operation(caller, args)
    assert preview.get("status") == "ok", preview
    call = await call_operation(caller, {**args, "preview_hash": preview["preview_hash"]})
    assert call["status"] == "awaiting_approval", call
    request_id = uuid.UUID(str(call["extras"]["approval_request_id"]))
    async with get_sessionmaker()() as session:
        request = await approve_request(
            session, request_id, operator=caller, approval_auth=fresh_proof()
        )
        await session.commit()
    return request


def _error_text(result: Any) -> str:
    return str((result.extras or {}).get("exception_message") or result.error or "")


@pytest.mark.asyncio
async def test_pg_concurrent_address_change_during_key_read_refuses_takeoff(
    _ready: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A host change committed in a second session during the handler key read refuses take-off."""
    from meho_backplane.connectors.targets import high_risk_ops

    target = await _seed_keycloak(f"kc-pg-addr-{uuid.uuid4().hex[:8]}")
    caller = _platform_admin()

    with _login_keys(_serves_other):
        approved = await _park_and_approve(caller, target.id)

    in_handler_read = False
    edited = False
    real_read_login_keys = high_risk_ops._read_login_keys

    async def _wrapped_read_login_keys(*args: Any, **kwargs: Any) -> Any:
        nonlocal in_handler_read
        in_handler_read = True
        try:
            return await real_read_login_keys(*args, **kwargs)
        finally:
            in_handler_read = False

    monkeypatch.setattr(high_risk_ops, "_read_login_keys", _wrapped_read_login_keys)

    async def edit_on_handler_read(request: httpx.Request) -> httpx.Response:
        nonlocal edited
        if in_handler_read and not edited:
            edited = True
            # No lock is held during the handler key read, so this commits immediately.
            async with get_sessionmaker()() as second, second.begin():
                row = (
                    await second.execute(
                        select(TargetORM).where(TargetORM.id == target.id).with_for_update()
                    )
                ).scalar_one()
                row.host = "kc-moved.example.test"
        return _serves_other(request)

    with _login_keys(edit_on_handler_read):
        ran = await resume_dispatch_after_approval(operator=caller, request=approved)

    assert edited is True, "host edit must run during the handler's own JWKS read"
    assert ran.status == "error", ran
    assert "changed" in _error_text(ran).lower() or "run it again" in _error_text(ran).lower()
    async with get_sessionmaker()() as check:
        after = await check.get(TargetORM, target.id)
    assert after is not None
    assert (after.high_risk, after.high_risk_source) == (False, None)
    assert is_high_risk(after) is True


@pytest.mark.asyncio
async def test_pg_concurrent_meho_mark_under_for_update_blocks_takeoff(
    _ready: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An approved take-off waits on PostgreSQL FOR UPDATE and refuses when MEHO's mark commits."""
    from meho_backplane.connectors.targets import high_risk_ops

    target = await _seed_keycloak(f"kc-pg-mark-{uuid.uuid4().hex[:8]}")
    caller = _platform_admin()

    with _login_keys(_serves_other):
        approved = await _park_and_approve(caller, target.id)

    handler_read_done = asyncio.Event()
    real_read_login_keys = high_risk_ops._read_login_keys

    async def _wrapped_read_login_keys(*args: Any, **kwargs: Any) -> Any:
        result = await real_read_login_keys(*args, **kwargs)
        handler_read_done.set()
        return result

    monkeypatch.setattr(high_risk_ops, "_read_login_keys", _wrapped_read_login_keys)

    with _login_keys(_serves_other):
        async with get_sessionmaker()() as locker, locker.begin():
            locked = (
                await locker.execute(
                    select(TargetORM).where(TargetORM.id == target.id).with_for_update()
                )
            ).scalar_one()

            takeoff_task = asyncio.create_task(
                resume_dispatch_after_approval(operator=caller, request=approved)
            )
            await asyncio.wait_for(handler_read_done.wait(), timeout=5.0)
            # Handler finished its JWKS read and is now blocked on PostgreSQL FOR UPDATE.
            await asyncio.sleep(_WATCH_SECONDS)
            assert not takeoff_task.done(), "take-off must wait on PostgreSQL FOR UPDATE row lock"

            locked.high_risk = True
            locked.high_risk_source = "meho"

        # Exiting locker.begin() committed MEHO's permanent mark and released the lock.
        ran = await asyncio.wait_for(takeoff_task, timeout=10.0)

    assert ran.status == "error", ran
    async with get_sessionmaker()() as check:
        after = await check.get(TargetORM, target.id)
    assert after is not None
    assert (after.high_risk, after.high_risk_source) == (True, "meho")
    assert is_high_risk(after) is True
