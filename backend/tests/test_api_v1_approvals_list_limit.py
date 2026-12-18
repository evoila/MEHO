# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``GET /api/v1/approvals`` returns at most 500 requests per call.

A call with no ``limit`` used to read every request of the tenant into
memory, so one ``?status=all`` call on a large history could exhaust the
server. ``limit`` now defaults to 500 (the maximum), and the
``X-Meho-More-Results: true`` header says more requests match, so a capped
page is never read as the whole list.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.api.v1.approvals import LIST_MAX_LIMIT, MORE_RESULTS_HEADER
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.main import app
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
def client() -> Iterator[TestClient]:
    yield TestClient(app)


def _seed(
    tenant_id: uuid.UUID,
    count: int,
    *,
    status: str = "pending",
    same_time: bool = False,
    resume_result: dict[str, Any] | None = None,
) -> list[str]:
    """Insert *count* requests in *tenant_id*; return their ids newest first."""
    base = datetime.now(UTC)
    ids = [uuid.uuid4() for _ in range(count)]

    async def _insert() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add_all(
                ApprovalRequest(
                    id=request_id,
                    tenant_id=tenant_id,
                    run_id=None,
                    principal_sub="svc-parker",
                    op_id="vault.kv.put",
                    connector_id="vault-1.x",
                    target_id=None,
                    params_hash=compute_params_hash({}),
                    params={},
                    proposed_effect={"op_id": "vault.kv.put", "connector_id": "vault-1.x"},
                    status=status,
                    resume_result=resume_result,
                    created_at=base if same_time else base + timedelta(seconds=i),
                )
                for i, request_id in enumerate(ids)
            )

    asyncio.run(_insert())
    return [str(i) for i in reversed(ids)]


def _get(client: TestClient, tenant_id: uuid.UUID, query: str) -> httpx.Response:
    clear_jwks_cache()  # a fresh key per call
    key = make_rsa_keypair("kid-op-list-limit")
    token = mint_token(
        key, sub="op-test", tenant_role=TenantRole.OPERATOR.value, tenant_id=str(tenant_id)
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = client.get(
            f"/api/v1/approvals{query}", headers={"Authorization": f"Bearer {token}"}
        )
    assert response.status_code == 200, response.text
    return response


def _ids(response: httpx.Response) -> list[str]:
    return [item["id"] for item in response.json()]


def test_status_all_without_limit_returns_at_most_500_and_flags_more(
    client: TestClient,
) -> None:
    """501 requests: the first call gets 500 and the header; the next page gets the last one."""
    tenant_id = uuid.uuid4()
    newest_first = _seed(tenant_id, LIST_MAX_LIMIT + 1)

    first = _get(client, tenant_id, "?status=all")
    assert _ids(first) == newest_first[:LIST_MAX_LIMIT]
    assert first.headers[MORE_RESULTS_HEADER] == "true"

    last = _get(client, tenant_id, f"?status=all&offset={LIST_MAX_LIMIT}")
    assert _ids(last) == newest_first[LIST_MAX_LIMIT:]
    assert MORE_RESULTS_HEADER not in last.headers


def test_no_status_without_limit_is_capped_too(client: TestClient) -> None:
    """The pending-only default list has the same cap."""
    tenant_id = uuid.uuid4()
    _seed(tenant_id, LIST_MAX_LIMIT + 1)

    response = _get(client, tenant_id, "")
    assert len(response.json()) == LIST_MAX_LIMIT
    assert response.headers[MORE_RESULTS_HEADER] == "true"


@pytest.mark.parametrize(
    ("limit", "more"),
    [(2, True), (3, False), (4, False)],
)
def test_header_only_when_more_requests_match(client: TestClient, limit: int, more: bool) -> None:
    """A page that holds every match, exactly or with room to spare, has no header."""
    tenant_id = uuid.uuid4()
    newest_first = _seed(tenant_id, 3)

    response = _get(client, tenant_id, f"?status=all&limit={limit}")
    assert _ids(response) == newest_first[:limit]
    assert (MORE_RESULTS_HEADER in response.headers) is more


def test_empty_tenant_returns_empty_list_without_header(client: TestClient) -> None:
    response = _get(client, uuid.uuid4(), "?status=all")
    assert response.json() == []
    assert MORE_RESULTS_HEADER not in response.headers


def test_page_past_the_end_is_empty_without_header(client: TestClient) -> None:
    tenant_id = uuid.uuid4()
    _seed(tenant_id, 2)

    response = _get(client, tenant_id, "?status=all&offset=5")
    assert response.json() == []
    assert MORE_RESULTS_HEADER not in response.headers


@pytest.mark.parametrize("query", ["?limit=0", "?limit=501", "?limit=-1", "?limit=abc"])
def test_out_of_range_limit_is_refused(client: TestClient, query: str) -> None:
    """The cap cannot be lifted: a limit above 500 is a 422, not a bigger page."""
    clear_jwks_cache()
    key = make_rsa_keypair("kid-op-list-limit-bad")
    token = mint_token(
        key, sub="op-test", tenant_role=TenantRole.OPERATOR.value, tenant_id=str(uuid.uuid4())
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = client.get(
            f"/api/v1/approvals{query}", headers={"Authorization": f"Bearer {token}"}
        )
    assert response.status_code == 422, response.text


def test_other_tenant_requests_do_not_count_toward_the_cap(client: TestClient) -> None:
    """A second tenant's 501 requests neither show up nor set the header."""
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    own = _seed(tenant_a, 2)
    _seed(tenant_b, LIST_MAX_LIMIT + 1)

    response = _get(client, tenant_a, "?status=all")
    assert _ids(response) == own
    assert MORE_RESULTS_HEADER not in response.headers


@pytest.mark.parametrize("outcome_unknown", [False, True])
def test_pages_of_requests_made_at_the_same_time_cover_every_request(
    client: TestClient, outcome_unknown: bool
) -> None:
    """Equal ``created_at`` values: paging still returns each request exactly once, on both lists."""
    tenant_id = uuid.uuid4()
    if outcome_unknown:
        uncertain = {"status": "error", "extras": {"execution_outcome": "uncertain"}}
        ids = set(_seed(tenant_id, 7, status="approved", resume_result=uncertain, same_time=True))
        list_query = "?outcome_unknown=true"
    else:
        ids = set(_seed(tenant_id, 7, same_time=True))
        list_query = "?status=all"

    seen: list[str] = []
    offset = 0
    while True:
        response = _get(client, tenant_id, f"{list_query}&limit=3&offset={offset}")
        seen.extend(_ids(response))
        if MORE_RESULTS_HEADER not in response.headers:
            break
        offset += 3
    assert sorted(seen) == sorted(ids)


def test_outcome_unknown_list_is_capped_and_flags_more(client: TestClient) -> None:
    """``?outcome_unknown=true`` had no cap either; it now has the same one."""
    tenant_id = uuid.uuid4()
    uncertain = {"status": "error", "extras": {"execution_outcome": "uncertain"}}
    newest_first = _seed(tenant_id, 3, status="approved", resume_result=uncertain)

    page = _get(client, tenant_id, "?outcome_unknown=true&limit=2")
    assert _ids(page) == newest_first[:2]
    assert page.headers[MORE_RESULTS_HEADER] == "true"

    rest = _get(client, tenant_id, "?outcome_unknown=true&limit=2&offset=2")
    assert _ids(rest) == newest_first[2:]
    assert MORE_RESULTS_HEADER not in rest.headers
