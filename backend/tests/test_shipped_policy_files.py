# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The two shipped policy files do what their descriptions say.

Each sentence of a description has a test here. A test reads the shipped
file itself (``deploy/policy-profiles/``), stores it with the import that
``meho policy import`` runs after its approval, and then sends a real
approve of another person's waiting change.

* "Separated duties": an Operator's approve of a ``dangerous`` change is
  refused, an Admin's is accepted.
* "Small team": the import changes nothing, and an Operator's approve of
  a ``dangerous`` change is accepted, as without a file.

The files hold no part that decides nothing: no ``routing`` section, and
no classification entry that sets a risk level or "always wait".
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from httpx import ASGITransport

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, Target
from meho_backplane.main import app
from meho_backplane.operations import dispatch, register_typed_operation
from meho_backplane.policy.classification import Scope
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.policy.service import NO_CHANGE, apply_policy, build_plan
from meho_backplane.settings import get_settings
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests.test_agent_grant_required import _TENANT, _reset_state, stub_embedding_service
from tests.test_operations_dispatcher import _NoOpVaultConnector

__all__ = ["_reset_state", "stub_embedding_service"]

_PROFILES = Path(__file__).resolve().parents[2] / "deploy" / "policy-profiles"
_SEPARATED_DUTIES = _PROFILES / "separated-duties.yaml"
_SMALL_TEAM = _PROFILES / "small-team.yaml"

_OP = "shipbox.thing.change"
_CONNECTOR = "shipbox-1.x"
_PARAMS: dict[str, Any] = {"name": "ship-cell"}

#: The sentences of each description. A new sentence needs a test here.
_SENTENCES: dict[Path, list[str]] = {
    _SEPARATED_DUTIES: [
        "Separated duties.",
        "An Operator cannot approve a dangerous change: an Admin approves it.",
    ],
    _SMALL_TEAM: [
        "Small team: MEHO's default policy.",
        "Every operation keeps the risk level and the approval rule it has in MEHO's code.",
    ],
}


class _ShipConnector(_NoOpVaultConnector):
    product = "shipbox"
    version = "1.x"
    impl_id = "shipbox"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


def _document(path: Path) -> dict[str, Any]:
    parsed = parse_policy_file(path.read_bytes())
    assert parsed.model is not None, parsed.mistakes
    return document_of(parsed.model)


def _sentences(path: Path) -> list[str]:
    """The description of the file at *path*, one sentence per item."""
    words = " ".join(str(_document(path)["description"]).split())
    return [part if part.endswith(".") else f"{part}." for part in words.split(". ")]


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del operator, target, params
    return {"done": True}


async def _import(path: Path, *, scope: Scope, tenant_id: uuid.UUID | None) -> dict[str, Any]:
    """Store the shipped file at *path* the way an approved import does."""
    content = path.read_bytes()
    async with get_sessionmaker()() as session, session.begin():
        plan = await build_plan(session, scope=scope, tenant_id=tenant_id, content=content)
        assert plan.mistakes == [], plan.mistakes
        return await apply_policy(
            session,
            scope=scope,
            tenant_id=tenant_id,
            content=content,
            expected_sha256=plan.file_sha256,
            based_on=plan.based_on,
            imported_by="policy-importer",
            approved_by="policy-approver",
        )


async def _waiting_dangerous_change(embedding_service: AsyncMock) -> uuid.UUID:
    """Another person's ``dangerous`` change that waits for approval; its request id."""
    register_connector_v2(product="shipbox", version="", impl_id="", cls=_ShipConnector)
    await register_typed_operation(
        product="shipbox",
        version="1.x",
        impl_id="shipbox",
        op_id=_OP,
        handler=_handler,
        summary="Made-up change.",
        description="A made-up dangerous change.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        requires_approval=True,
        when_to_use=None,
        embedding_service=embedding_service,
        changes_rights=False,
    )
    async with get_sessionmaker()() as session:
        target = Target(
            tenant_id=_TENANT,
            name="ship-box-01",
            aliases=[],
            product="shipbox",
            host="ship-box-01.test",
            port=443,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.x"},
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
    requester = Operator(
        sub="ship-requester",
        name="ship-requester",
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    result = await dispatch(
        operator=requester, connector_id=_CONNECTOR, op_id=_OP, target=target, params=_PARAMS
    )
    assert result.status == "awaiting_approval", result
    request_id = uuid.UUID(result.extras["approval_request_id"])
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        assert (row.proposed_effect or {})["safety_level"] == "dangerous"
    return request_id


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    key = make_rsa_keypair("kid-shipped-policy")
    with respx.mock as mock:
        mock_discovery_and_jwks(mock, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            yield ac, key


async def _approve(
    client: tuple[httpx.AsyncClient, Any], request_id: uuid.UUID, role: str
) -> httpx.Response:
    """Send the approve of *request_id* as a second person with *role*."""
    ac, key = client
    token = mint_token(
        key,
        sub="ship-approver",
        tenant_id=str(_TENANT),
        tenant_role={"Operator": "operator", "Admin": "tenant_admin"}[role],
        fresh_sign_in=True,
    )
    return await ac.post(
        f"/api/v1/approvals/{request_id}/approve",
        json={"params": _PARAMS},
        headers={"Authorization": f"Bearer {token}"},
    )


@pytest.mark.parametrize("path", [_SEPARATED_DUTIES, _SMALL_TEAM], ids=lambda p: p.name)
def test_each_sentence_of_a_description_has_a_test(path: Path) -> None:
    assert _sentences(path) == _SENTENCES[path]


@pytest.mark.parametrize("path", [_SEPARATED_DUTIES, _SMALL_TEAM], ids=lambda p: p.name)
def test_a_shipped_file_holds_no_part_that_decides_nothing(path: Path) -> None:
    document = _document(path)

    assert not document.get("routing")
    for entry in document.get("classifications") or []:
        assert "risk" not in entry, entry
        assert entry.get("always_wait") is not True, entry


@pytest.mark.parametrize("path", [_SEPARATED_DUTIES, _SMALL_TEAM], ids=lambda p: p.name)
def test_the_comments_of_a_shipped_file_name_no_removed_variable(path: Path) -> None:
    from meho_backplane.removed_variables import REMOVED_VARIABLES

    text = path.read_text()

    assert [name for name in REMOVED_VARIABLES if name in text] == []
    assert "always_wait" not in text


# "An Operator cannot approve a dangerous change: an Admin approves it."
@pytest.mark.parametrize("scope", ["tenant", "install"])
@pytest.mark.parametrize(("role", "code"), [("Operator", 403), ("Admin", 200)])
async def test_separated_duties_a_dangerous_change_needs_an_admin(
    stub_embedding_service: AsyncMock,
    client: tuple[httpx.AsyncClient, Any],
    scope: Scope,
    role: str,
    code: int,
) -> None:
    result = await _import(
        _SEPARATED_DUTIES, scope=scope, tenant_id=_TENANT if scope == "tenant" else None
    )
    assert result["applied"] is True, result
    request_id = await _waiting_dangerous_change(stub_embedding_service)

    response = await _approve(client, request_id, role)

    assert response.status_code == code, response.text
    if code == 403:
        assert "dangerous" in response.json()["detail"]


# "Small team: MEHO's default policy."
async def test_small_team_import_on_a_fresh_install_changes_nothing() -> None:
    result = await _import(_SMALL_TEAM, scope="install", tenant_id=None)

    assert result["applied"] is False
    assert result["message"] == NO_CHANGE


# "Every operation keeps the risk level and the approval rule it has in MEHO's code."
@pytest.mark.parametrize("with_file", [False, True], ids=["no_file", "small_team_imported"])
async def test_small_team_an_operator_approves_a_dangerous_change_as_without_a_file(
    stub_embedding_service: AsyncMock,
    client: tuple[httpx.AsyncClient, Any],
    with_file: bool,
) -> None:
    if with_file:
        await _import(_SMALL_TEAM, scope="install", tenant_id=None)
    request_id = await _waiting_dangerous_change(stub_embedding_service)

    response = await _approve(client, request_id, "Operator")

    assert response.status_code == 200, response.text
