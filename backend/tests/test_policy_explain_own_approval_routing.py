# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``own_approval`` of ``meho policy explain`` next to a stored routing entry.

* A change of rights for every call with a routing entry: the entry plays
  no part. Only an admin in the web console approves it.
* A part built directly or read from JSON, with no text without the place:
  a caller who is not an admin reads a neutral reason, never the place.

All names and values are made up.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient

from meho_backplane.api.v1 import policy as policy_api
from meho_backplane.auth.operator import PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import TenantPolicy
from meho_backplane.main import app
from meho_backplane.operations.grant_approval import register_rights_change_op
from meho_backplane.policy.explain_models import (
    REASON_WITHOUT_PLACE,
    ExplainOwnApproval,
    PolicyExplainResponse,
)
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._own_approval_cases import (
    ADMIN_TOKEN,
    OPERATOR_TOKEN,
    PLATFORM_TOKEN,
    TENANT,
    Caller,
    agrees,
    embedding_service,
    isolate_registries,
    op,
    register,
    row_of,
)
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)
from ._vault_fakes import install_fake_vault


@pytest.fixture(autouse=True)
def _fresh_settings() -> Iterator[None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


@pytest.fixture
def embedding() -> AsyncMock:
    return embedding_service()


async def _routing(scope: str, approvers: list[str]) -> None:
    document = {
        "policy": "v1",
        "routing": [{"match": {"connector": "demo-*"}, "approvers": approvers}],
    }
    async with get_sessionmaker()() as session:
        session.add(
            TenantPolicy(
                tenant_id=None if scope == "install" else TENANT,
                document=document,
                set_by_sub="fixture",
            )
        )
        await session.commit()


#: A platform admin whose role in the tenant is ``operator``: an admin for a
#: change of rights, but in MEHO-Operators for the routing.
_PLATFORM_OPERATOR = Caller(
    "Platform admin, operator role, token",
    "pa-op-token",
    PrincipalKind.USER,
    TenantRole.OPERATOR,
    platform_admin=True,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("caller", [ADMIN_TOKEN, _PLATFORM_OPERATOR], ids=["admin", "platform"])
async def test_case_f_a_change_of_rights_for_every_call_is_not_routed(
    client: TestClient, embedding: AsyncMock, monkeypatch: pytest.MonkeyPatch, caller: Caller
) -> None:
    """Only an admin in the web console approves it; the routing entry plays no part."""
    isolate_registries(monkeypatch)
    register_rights_change_op("demo.rights.write")
    await register(embedding, "demo.rights.write", "caution")
    await _routing("install", ["Operators"])
    key = make_rsa_keypair("kid-ownappr-case-f")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        row = await row_of(client, key, caller, "demo.rights.write")
    assert agrees(row) == []
    assert row.own is not None and (row.own["web"], row.own["token"]) == (True, False)
    assert (row.done["web"].accepted, row.done["token"].accepted) == (True, False)


_PLACED = "Only MEHO-Admins may approve it (`install:routing[0]`). You are in MEHO-Operators."


def _parts_with_a_place() -> dict[str, ExplainOwnApproval]:
    """The part built directly and from its JSON, so it has no text without the place."""
    direct = ExplainOwnApproval(web=False, web_reason=_PLACED, token=False, token_reason=_PLACED)
    return {
        "direct": direct,
        "json": ExplainOwnApproval.model_validate_json(direct.model_dump_json()),
    }


@pytest.mark.parametrize("built", ["direct", "json"])
def test_a_part_without_a_text_without_the_place_never_shows_the_place(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, built: str
) -> None:
    part = _parts_with_a_place()[built]
    answer = PolicyExplainResponse(status="ok", answer="wait", own_approval=part)
    monkeypatch.setattr(policy_api, "_explain", AsyncMock(return_value=answer))
    key = make_rsa_keypair(f"kid-ownappr-place-{built}")
    found = {}
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        for caller in (OPERATOR_TOKEN, ADMIN_TOKEN, PLATFORM_TOKEN, _PLATFORM_OPERATOR):
            found[caller.name] = caller.ask(client, key, op("caution"))["own_approval"]
    neutral = {
        "web": False,
        "web_reason": REASON_WITHOUT_PLACE,
        "token": False,
        "token_reason": REASON_WITHOUT_PLACE,
    }
    assert found[OPERATOR_TOKEN.name] == neutral
    assert "routing[" not in json.dumps(found[OPERATOR_TOKEN.name])
    for admin in (ADMIN_TOKEN, PLATFORM_TOKEN, _PLATFORM_OPERATOR):
        assert found[admin.name] == part.model_dump(), admin.name
