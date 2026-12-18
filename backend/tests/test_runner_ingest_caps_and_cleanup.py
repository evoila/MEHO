# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The runner ingest routes cap their lists and clean what they store.

* ``POST /api/v1/checks/results`` takes at most 1,000 results in one batch
  (422 otherwise, nothing stored). With the default config
  (``RUNNER_CHECKS_ENABLED`` off) each answer and error is cleaned of secret
  values before it is stored.
* ``POST /api/v1/gateway/{runner}/result`` takes at most 1,000 effect records
  (422 otherwise; the command stays unused). The answer and the error text
  of a command are cleaned before they are stored.

A made-up secret checks that no stored row holds the value. A second tenant
checks that the cleanup keeps each tenant's rows apart.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
import respx
from fastapi import FastAPI
from httpx import ASGITransport
from sqlalchemy import select

from meho_backplane.api.v1.checks import router as checks_router
from meho_backplane.api.v1.gateway import router as gateway_router
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    GatewayCommand,
    GatewayCommandStatus,
    RunnerCheckResult,
    RunnerPrincipal,
    Tenant,
)
from meho_backplane.gateway.queue import claim_next_command, enqueue_command
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.runner.effect_audit import EFFECT_RECORDS_PER_REPORT_MAX
from meho_backplane.runner.wire import RESULTS_PER_BATCH_MAX
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2")
_RUNNER_A_ID = uuid.UUID("11111111-1111-1111-1111-1111111111a1")
_RUNNER_B_ID = uuid.UUID("22222222-2222-2222-2222-2222222222b2")
#: The same runner name in both tenants: rows must stay apart.
_RUNNER = "runner-1"

#: A made-up secret; no stored row may hold it.
_SECRET = "zq-made-up-4b8d2e6f91"

#: The made-up secret deep in a list and in free text of a plain field.
_NESTED_ANSWER: dict[str, Any] = {
    "nested": [{"api_key": _SECRET}],
    "cfg": f"password: {_SECRET}",
    "count": 3,
}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("RUNNER_CHECKS_ENABLED", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)
    app.include_router(checks_router)
    app.include_router(gateway_router)
    async with httpx.AsyncClient(
        transport=ASGITransport(app=app), base_url="https://testserver"
    ) as ac:
        yield ac


@pytest.fixture
def key() -> Iterator[Any]:
    private = make_rsa_keypair("kid-runner-ingest")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(private))
        yield private


async def _seed() -> None:
    async with get_sessionmaker()() as session:
        for tenant_id, runner_id in ((_TENANT_A, _RUNNER_A_ID), (_TENANT_B, _RUNNER_B_ID)):
            slug = f"tenant-{str(tenant_id)[:4]}"
            session.add(Tenant(id=tenant_id, slug=slug, name=slug))
            session.add(
                RunnerPrincipal(
                    id=runner_id,
                    tenant_id=tenant_id,
                    name=_RUNNER,
                    keycloak_client_id=f"runner:{_RUNNER}:{slug}",
                    keycloak_internal_id=f"kc-{slug}",
                    owner_sub="op-admin",
                    created_by_sub="op-admin",
                )
            )
        await session.commit()


def _headers(key: Any, tenant_id: uuid.UUID, runner_id: uuid.UUID) -> dict[str, str]:
    token = mint_token(
        key,
        sub="runner-sub",
        tenant_id=str(tenant_id),
        tenant_role="read_only",
        principal_kind="runner",
        runner_id=str(runner_id),
    )
    return {"Authorization": f"Bearer {token}"}


def _result(uid: str, **fields: Any) -> dict[str, Any]:
    return {
        "result_uid": uid,
        "check_ref": "chk-1",
        "op_id": "net.tcp_check",
        "status": "ok",
        "result": {"reachable": True},
        **fields,
    }


async def _stored_results() -> list[RunnerCheckResult]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(RunnerCheckResult))).scalars().all())


# ---------------------------------------------------------------------------
# POST /api/v1/checks/results
# ---------------------------------------------------------------------------


async def test_a_batch_of_one_result_too_many_is_refused_and_nothing_is_stored(
    client: httpx.AsyncClient, key: Any
) -> None:
    await _seed()
    batch = {
        "runner_id": _RUNNER,
        "results": [_result(f"u{n}") for n in range(RESULTS_PER_BATCH_MAX + 1)],
    }

    response = await client.post(
        "/api/v1/checks/results", json=batch, headers=_headers(key, _TENANT_A, _RUNNER_A_ID)
    )

    assert response.status_code == 422
    assert await _stored_results() == []


async def test_a_full_batch_and_an_empty_batch_are_taken(
    client: httpx.AsyncClient, key: Any
) -> None:
    await _seed()
    headers = _headers(key, _TENANT_A, _RUNNER_A_ID)
    full = {"runner_id": _RUNNER, "results": [_result(f"u{n}") for n in range(1000)]}

    taken = await client.post("/api/v1/checks/results", json=full, headers=headers)
    empty = await client.post(
        "/api/v1/checks/results", json={"runner_id": _RUNNER, "results": []}, headers=headers
    )

    assert taken.status_code == 200
    assert taken.json() == {"accepted": RESULTS_PER_BATCH_MAX, "duplicates": 0}
    assert empty.status_code == 200
    assert empty.json() == {"accepted": 0, "duplicates": 0}


async def test_results_that_are_not_a_list_are_refused(client: httpx.AsyncClient, key: Any) -> None:
    await _seed()

    response = await client.post(
        "/api/v1/checks/results",
        json={"runner_id": _RUNNER, "results": {"u1": _result("u1")}},
        headers=_headers(key, _TENANT_A, _RUNNER_A_ID),
    )

    assert response.status_code == 422


async def test_the_answer_is_cleaned_before_it_is_stored_in_each_tenant(
    client: httpx.AsyncClient, key: Any
) -> None:
    """Default config: an older runner sends a raw answer; MEHO stores it cleaned."""
    await _seed()
    raw = _result("same-uid", result={"password": _SECRET, "count": 3})
    nested = _result("nested-uid", result=_NESTED_ANSWER)
    failed = _result("failed-uid", status="error", result=None, error=f"RuntimeError: {_SECRET}")
    batch = {"runner_id": _RUNNER, "results": [raw, nested, failed]}

    in_a = await client.post(
        "/api/v1/checks/results", json=batch, headers=_headers(key, _TENANT_A, _RUNNER_A_ID)
    )
    # The same result ids from the runner of the same name in tenant B.
    in_b = await client.post(
        "/api/v1/checks/results", json=batch, headers=_headers(key, _TENANT_B, _RUNNER_B_ID)
    )

    assert in_a.json() == {"accepted": 3, "duplicates": 0}
    assert in_b.json() == {"accepted": 3, "duplicates": 0}
    rows = await _stored_results()
    assert sorted((row.tenant_id, row.result_uid) for row in rows) == sorted(
        (tenant, uid)
        for tenant in (_TENANT_A, _TENANT_B)
        for uid in ("same-uid", "nested-uid", "failed-uid")
    )
    for row in rows:
        assert _SECRET not in repr(row.result_payload)
        assert _SECRET not in (row.error or "")
        if row.result_uid in ("same-uid", "nested-uid"):
            assert isinstance(row.result_payload, dict) and row.result_payload["count"] == 3
        else:
            assert row.error == "RuntimeError"


# ---------------------------------------------------------------------------
# POST /api/v1/gateway/{runner}/result
# ---------------------------------------------------------------------------


async def _delivered_command(tenant_id: uuid.UUID) -> uuid.UUID:
    async with get_sessionmaker()() as session:
        command = await enqueue_command(
            session,
            tenant_id=tenant_id,
            runner_id=_RUNNER,
            op_id="net.ping",
            params={"host": "10.0.0.1"},
            enqueued_by_sub="enqueuer-sub",
        )
        await session.commit()
        command_id = command.id
    async with get_sessionmaker()() as session:
        await claim_next_command(session, tenant_id=tenant_id, runner_id=_RUNNER)
        await session.commit()
    return command_id


async def _command(command_id: uuid.UUID) -> GatewayCommand:
    async with get_sessionmaker()() as session:
        row = await session.get(GatewayCommand, command_id)
    assert row is not None
    return row


def _effect_record(seq: int) -> dict[str, Any]:
    return {
        "runner_id": _RUNNER,
        "seq": seq,
        "phase": "intent",
        "command_id": str(uuid.uuid4()),
        "op_id": "net.ping",
        "params_hash": "0" * 64,
        "target_scope": "targetless",
        "recorded_at": "2026-12-18T00:00:00+00:00",
        "prev_hash": "0" * 64,
        "record_hash": "0" * 64,
    }


async def test_a_report_with_one_effect_record_too_many_is_refused_and_not_used(
    client: httpx.AsyncClient, key: Any
) -> None:
    await _seed()
    command_id = await _delivered_command(_TENANT_A)
    body = {
        "command_id": str(command_id),
        "outcome": "succeeded",
        "result": {"reachable": True},
        "effect_records": [_effect_record(n) for n in range(EFFECT_RECORDS_PER_REPORT_MAX + 1)],
    }

    response = await client.post(
        f"/api/v1/gateway/{_RUNNER}/result",
        json=body,
        headers=_headers(key, _TENANT_A, _RUNNER_A_ID),
    )

    assert response.status_code == 422
    row = await _command(command_id)
    assert row.status == GatewayCommandStatus.DELIVERED.value
    assert row.consumed_at is None
    assert row.result is None


@pytest.mark.parametrize(
    ("outcome", "fields"),
    [
        ("succeeded", {"result": {"password": _SECRET, "reachable": True}}),
        ("succeeded", {"result": {**_NESTED_ANSWER, "reachable": True}}),
        ("failed", {"error": f'body {{"password": "{_SECRET}"}} was refused'}),
    ],
    ids=["answer", "nested-answer", "error"],
)
async def test_the_answer_and_error_of_a_command_are_cleaned_in_each_tenant(
    client: httpx.AsyncClient, key: Any, outcome: str, fields: dict[str, Any]
) -> None:
    await _seed()
    commands = {
        tenant_id: await _delivered_command(tenant_id) for tenant_id in (_TENANT_A, _TENANT_B)
    }

    for tenant_id, runner_id in ((_TENANT_A, _RUNNER_A_ID), (_TENANT_B, _RUNNER_B_ID)):
        response = await client.post(
            f"/api/v1/gateway/{_RUNNER}/result",
            json={"command_id": str(commands[tenant_id]), "outcome": outcome, **fields},
            headers=_headers(key, tenant_id, runner_id),
        )
        assert response.status_code == 200

    for tenant_id, command_id in commands.items():
        row = await _command(command_id)
        assert row.tenant_id == tenant_id
        assert row.status == outcome
        assert _SECRET not in repr(row.result)
        assert _SECRET not in (row.error or "")
        if outcome == "succeeded":
            assert row.result is not None and row.result["reachable"] is True
        else:
            assert row.error is not None and "was refused" in row.error


async def test_a_command_of_the_other_tenant_is_not_found(
    client: httpx.AsyncClient, key: Any
) -> None:
    await _seed()
    command_id = await _delivered_command(_TENANT_B)

    response = await client.post(
        f"/api/v1/gateway/{_RUNNER}/result",
        json={"command_id": str(command_id), "outcome": "succeeded", "result": {"x": _SECRET}},
        headers=_headers(key, _TENANT_A, _RUNNER_A_ID),
    )

    assert response.status_code == 404
    row = await _command(command_id)
    assert row.consumed_at is None
    assert row.result is None
