# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Stored results of the old policy evaluator's compare runs.

The old evaluator is gone, and MEHO writes no new result. The rows that an
earlier release stored stay readable. The tests store such rows directly.
``GET /api/v1/audit/policy-shadow`` answers the counts and the differences
of a time range; a machine login reads only its own, as in the audit log.
The clean-up tick removes rows older than 30 days.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.api.v1.audit_policy_shadow import router as policy_shadow_router
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.policy import shadow_results
from meho_backplane.policy.shadow_models import PolicyShadowCount, PolicyShadowDifference
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from .test_policy_shadow import _TENANT

pytestmark = pytest.mark.asyncio

_KEY = make_rsa_keypair("kid-policy-shadow")
_MADE_UP_VALUE = "made-up-value-7567-do-not-store"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    clear_jwks_cache()
    get_settings.cache_clear()


async def _differences() -> list[PolicyShadowDifference]:
    async with get_sessionmaker()() as session:
        return list((await session.scalars(select(PolicyShadowDifference))).all())


async def _counts() -> list[PolicyShadowCount]:
    async with get_sessionmaker()() as session:
        return list((await session.scalars(select(PolicyShadowCount))).all())


# ---------------------------------------------------------------------------
# The read path
# ---------------------------------------------------------------------------

_PERSON_SUB = "shadow-person"
_SERVICE_SUB = "shadow-service"


_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-000000007567")


def _login(sub: str, kind: PrincipalKind, tenant_id: uuid.UUID = _TENANT) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="<jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=kind,
    )


async def _store(*results: tuple[Operator, str, str, str | None]) -> None:
    """Store results as an earlier release did: (login, kind, outcome, op id of a difference).

    One count row per login and kind for this hour, and one difference row
    for each result with an op id.
    """
    now = datetime.now(UTC)
    counts: dict[tuple[uuid.UUID, str, str], PolicyShadowCount] = {}
    async with get_sessionmaker()() as session:
        for login, kind, outcome, op_id in results:
            count = counts.setdefault(
                (login.tenant_id, login.sub, kind),
                PolicyShadowCount(
                    tenant_id=login.tenant_id,
                    hour=shadow_results.hour_of(now),
                    kind=kind,
                    caller_sub=login.sub,
                    compared=0,
                    differed=0,
                    failed=0,
                ),
            )
            count.compared += int(outcome != "failed")
            count.differed += int(outcome == "differed")
            count.failed += int(outcome == "failed")
            if op_id is not None:
                session.add(
                    PolicyShadowDifference(
                        tenant_id=login.tenant_id,
                        occurred_at=now,
                        kind=kind,
                        caller_sub=login.sub,
                        caller_kind=login.principal_kind.value,
                        connector_id="vmware-rest-9.0",
                        op_id=op_id,
                        today_answer="wait",
                        shadow_answer="run",
                        shadow_rule="default:person.caution",
                    )
                )
        session.add_all(counts.values())
        await session.commit()


@pytest.fixture
async def stored() -> None:
    person = _login(_PERSON_SUB, PrincipalKind.USER)
    service = _login(_SERVICE_SUB, PrincipalKind.SERVICE)
    other = _login(_PERSON_SUB, PrincipalKind.USER, _OTHER_TENANT)
    await _store(
        (person, "call", "same", None),
        (person, "call", "differed", "person.op"),
        (person, "approval", "failed", None),
        (service, "call", "same", None),
        (service, "call", "differed", "service.op"),
        (other, "call", "differed", "other.op"),
    )


@pytest.fixture
def client() -> Iterator[TestClient]:
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)
    app.include_router(policy_shadow_router)
    yield TestClient(app)


def _get(client: TestClient, *, sub: str, query: str = "", **claims: Any) -> Any:
    token = mint_token(_KEY, sub=sub, tenant_role="operator", tenant_id=str(_TENANT), **claims)
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(_KEY))
        return client.get(
            f"/api/v1/audit/policy-shadow{query}",
            headers={"Authorization": f"Bearer {token}"},
        )


async def test_a_person_reads_the_counts_and_every_difference_of_the_tenant(
    client: TestClient, stored: None
) -> None:
    resp = _get(client, sub=_PERSON_SUB)

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["calls"] == {"compared": 4, "differed": 2, "failed": 0}
    assert body["approvals"] == {"compared": 0, "differed": 0, "failed": 1}
    assert {row["op_id"] for row in body["differences"]} == {"person.op", "service.op"}
    row = next(r for r in body["differences"] if r["op_id"] == "person.op")
    assert row["caller_kind"] == "user"
    assert (row["today_answer"], row["shadow_answer"]) == ("wait", "run")
    assert "caller_sub" not in row


async def test_a_service_login_reads_only_its_own(client: TestClient, stored: None) -> None:
    resp = _get(client, sub=_SERVICE_SUB, principal_kind="service")

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["calls"] == {"compared": 2, "differed": 1, "failed": 0}
    assert body["approvals"] == {"compared": 0, "differed": 0, "failed": 0}
    assert [row["op_id"] for row in body["differences"]] == ["service.op"]


async def test_a_range_before_the_run_is_empty_and_in_whole_hours(
    client: TestClient, stored: None
) -> None:
    resp = _get(client, sub=_PERSON_SUB, query="?since=30d&until=10d")

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["calls"] == {"compared": 0, "differed": 0, "failed": 0}
    assert body["differences"] == []
    since = datetime.fromisoformat(body["since"])
    assert (since.minute, since.second, since.microsecond) == (0, 0, 0)


async def test_a_bad_range_is_400(client: TestClient, stored: None) -> None:
    assert _get(client, sub=_PERSON_SUB, query="?since=soon").status_code == 400
    assert _get(client, sub=_PERSON_SUB, query="?since=1d&until=2d").status_code == 400


async def test_the_limit_caps_the_list_but_not_the_counts(client: TestClient, stored: None) -> None:
    body = _get(client, sub=_PERSON_SUB, query="?limit=1").json()

    assert len(body["differences"]) == 1
    assert body["calls"]["differed"] == 2


_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")


async def test_every_time_in_the_answer_carries_its_utc_offset(
    client: TestClient, stored: None
) -> None:
    body = _get(client, sub=_PERSON_SUB).json()

    times = [body["since"], body["until"], *(row["occurred_at"] for row in body["differences"])]
    assert len(times) == 4
    for value in times:
        assert _RFC3339.match(value), value
        assert datetime.fromisoformat(value).utcoffset() is not None


async def test_the_next_page_holds_the_rest_of_the_differences(client: TestClient) -> None:
    person = _login(_PERSON_SUB, PrincipalKind.USER)
    await _store(
        *((person, "call", "differed", name) for name in ("first.op", "second.op", "third.op"))
    )

    first = _get(client, sub=_PERSON_SUB, query="?limit=2").json()
    assert len(first["differences"]) == 2
    assert first["next_cursor"]
    cursor = quote(first["next_cursor"])
    second = _get(client, sub=_PERSON_SUB, query=f"?limit=2&cursor={cursor}").json()

    assert len(second["differences"]) == 1
    assert second["next_cursor"] is None
    assert second["calls"]["differed"] == 3
    read = [row["op_id"] for row in first["differences"] + second["differences"]]
    assert sorted(read) == ["first.op", "second.op", "third.op"]


async def test_a_bad_cursor_is_400(client: TestClient) -> None:
    assert _get(client, sub=_PERSON_SUB, query="?cursor=not-a-cursor").status_code == 400


async def test_the_clean_up_tick_removes_rows_older_than_30_days() -> None:
    from meho_backplane.flight_recorder.reaper import _run_one_reap_tick

    now = datetime.now(UTC)
    old = now - timedelta(days=shadow_results.KEEP_DAYS + 1)
    async with get_sessionmaker()() as session:
        for moment, op_id in ((old, "old.op"), (now, "new.op")):
            session.add(
                PolicyShadowDifference(
                    tenant_id=_TENANT,
                    occurred_at=moment,
                    kind="call",
                    caller_sub=_PERSON_SUB,
                    caller_kind="user",
                    connector_id=None,
                    op_id=op_id,
                    today_answer="wait",
                    shadow_answer="run",
                    shadow_rule="default:x",
                )
            )
            session.add(
                PolicyShadowCount(
                    tenant_id=_TENANT,
                    hour=shadow_results.hour_of(moment),
                    kind="call",
                    caller_sub=_PERSON_SUB,
                    compared=1,
                    differed=1,
                    failed=0,
                )
            )
        await session.commit()

    await _run_one_reap_tick()

    assert [row.op_id for row in await _differences()] == ["new.op"]
    (count,) = await _counts()
    assert count.hour.replace(tzinfo=UTC) == shadow_results.hour_of(now)
