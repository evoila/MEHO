# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A REST answer says ``Cache-Control: no-store`` only when it carries a value (#6273).

MEHO has no REST route that fetches an approved secret value: a ``POST`` to
the path of the old one gets the answer of an unknown route, runs nothing and
uses up nothing. The answers that carry no value (the stored run result,
every ``POST /api/v1/operations/call``: with ``reveal_secret`` it is refused)
keep their usual headers. A reveal call cannot run in the background:
``reveal_secret: true`` with ``async: true`` is refused, and no run starts.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, OperationRun
from meho_backplane.main import app
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.no_store import NO_STORE_HEADERS, answer_scope, mark_answer_holds_secret
from meho_backplane.operations import _validate, reset_dispatcher_caches
from meho_backplane.operations.reveal_console_only import REVEAL_RULE_TEXT
from meho_backplane.settings import get_settings
from tests._reveal_fetch_helpers import (
    CONNECTOR_ID,
    MINT_OP,
    PLAIN_OP,
    SECRET_VALUE,
    approved_reveal,
    fetch_on_value_page,
    register_mint_op,
    register_plain_read,
    register_vault_read,
)
from tests.mcp_test_fixtures import OPERATOR_TENANT_ID

_REQUESTER = Operator(
    sub="requester-6273",
    name="Requester",
    email=None,
    raw_jwt="fixture-jwt-not-real",
    tenant_id=OPERATOR_TENANT_ID,
    tenant_role=TenantRole.OPERATOR,
    principal_kind=PrincipalKind.USER,
)


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client() -> Iterator[TestClient]:
    """The app, with every REST call made by the person who asked."""

    async def _requester() -> Operator:
        return _REQUESTER

    app.dependency_overrides[verify_jwt_and_bind] = _requester
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(verify_jwt_and_bind, None)


@pytest.fixture
async def vault_read(client: TestClient) -> AsyncIterator[None]:
    """The ``vault.kv.read`` stand-in, registered after the app started."""
    clear_registry()
    reset_dispatcher_caches()
    await register_vault_read()
    await register_plain_read()
    await register_mint_op()
    yield
    clear_registry()
    reset_dispatcher_caches()


def _says_no_store(response: Any) -> bool:
    return all(response.headers.get(name) == value for name, value in NO_STORE_HEADERS.items())


#: The path of the REST fetch route that MEHO had before. No route answers it.
_OLD_FETCH_PATH = "/api/v1/approvals/{request_id}/reveal"


async def _audit_paths() -> list[str]:
    async with get_sessionmaker()() as session:
        return list(await session.scalars(select(AuditLog.path)))


def test_no_route_fetches_an_approved_value() -> None:
    """Neither the app nor its API description has the old fetch route."""
    assert _OLD_FETCH_PATH not in app.openapi()["paths"]
    assert not [route for route in app.routes if getattr(route, "path", "").endswith("/reveal")]


@pytest.mark.usefixtures("vault_read")
@pytest.mark.parametrize("new_credential", [False, True], ids=["read", "new-credential"])
async def test_the_old_rest_fetch_path_is_unknown_and_runs_nothing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, new_credential: bool
) -> None:
    """A ``POST`` to the old path is a 404 or a 405; the value page still gives the value."""
    # The stand-in takes no store place: the real operation's params check is not under test.
    monkeypatch.delitem(_validate._PARAMS_CHECKS, MINT_OP, raising=False)
    request_id = await approved_reveal(_REQUESTER, None if new_credential else "app/db")
    rows_before = await _audit_paths()

    for _ in range(2):
        answer = client.post(_OLD_FETCH_PATH.format(request_id=request_id))
        assert answer.status_code in (404, 405), answer.text
        assert SECRET_VALUE not in answer.text
        assert not _says_no_store(answer)
    # Nothing ran: no audit row of a fetch, and no row of a run.
    assert "approval.reveal" not in await _audit_paths()
    assert sorted(await _audit_paths()) == sorted(rows_before)

    # Nothing was used up: the approved operation still runs once on the value page.
    shown = await fetch_on_value_page(_REQUESTER, request_id)
    assert shown.status == "ok", shown.error
    if not new_credential:
        assert shown.result is not None
        assert shown.result["data"]["password"] == SECRET_VALUE

    stored = client.get(f"/api/v1/approvals/{request_id}/result")
    assert stored.status_code == 200, stored.text
    assert SECRET_VALUE not in stored.text
    assert not _says_no_store(stored)


def test_the_old_rest_fetch_path_of_an_unknown_request_is_unknown(client: TestClient) -> None:
    missing = client.post(_OLD_FETCH_PATH.format(request_id="00000000-0000-0000-0000-000000006273"))
    assert missing.status_code in (404, 405), missing.text
    assert not _says_no_store(missing)


@pytest.mark.usefixtures("vault_read")
@pytest.mark.parametrize("reveal", [True, False], ids=["reveal", "no-reveal"])
async def test_rest_call_never_says_no_store(client: TestClient, reveal: bool) -> None:
    """A token call holds no value, so it never says no-store.

    With ``reveal_secret: true`` the call does not run: it is refused.
    """
    params: dict[str, Any] = {"reveal_secret": True} if reveal else {}
    answer = client.post(
        "/api/v1/operations/call",
        json={"connector_id": CONNECTOR_ID, "op_id": PLAIN_OP, "params": params},
    )
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["status"] == ("denied" if reveal else "ok"), answer.text
    assert (body["extras"].get("reason_code") == "reveal_console_only") is reveal
    assert SECRET_VALUE not in answer.text
    assert not _says_no_store(answer)
    assert "pragma" not in answer.headers


async def _run_count() -> int:
    async with get_sessionmaker()() as session:
        return int(await session.scalar(select(func.count()).select_from(OperationRun)) or 0)


@pytest.mark.usefixtures("vault_read")
async def test_rest_reveal_call_cannot_run_in_the_background(client: TestClient) -> None:
    """``reveal_secret: true`` with ``async: true`` is refused with a 422; no run starts."""
    before = await _run_count()
    answer = client.post(
        "/api/v1/operations/call",
        json={
            "connector_id": CONNECTOR_ID,
            "op_id": PLAIN_OP,
            "params": {"reveal_secret": True},
            "async": True,
        },
    )
    assert answer.status_code == 422, answer.text
    detail = answer.json()["detail"]
    assert detail["error_code"] == "reveal_secret_with_async"
    assert REVEAL_RULE_TEXT in detail["message"]
    assert "without `reveal_secret`" in detail["message"]
    assert SECRET_VALUE not in answer.text
    assert await _run_count() == before


def test_answer_scope_marks_only_inside_and_starts_unset() -> None:
    """A mark outside a scope does nothing; each scope starts unset."""
    mark_answer_holds_secret()
    with answer_scope() as first:
        assert first.holds_secret is False
        mark_answer_holds_secret()
    assert first.holds_secret is True
    with answer_scope() as second:
        assert second.holds_secret is False
