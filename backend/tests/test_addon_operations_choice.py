# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The operations choice made at pairing, through the real REST routes.

A person pairs each add-on with ``POST /api/v1/addons/pairings``. Only the
Keycloak admin client is a stand-in: it records the role MEHO asks for and
hands back the add-on's ``sub``. The add-on then calls the real routes with
a signed token of that role. The dispatcher, the policy decision, the
standing grants and the read scope are the real ones.

* Paired without operations access: the add-on login is a Reader, and the
  targets, search and call routes answer 403 with the plain message, also
  when a standing grant exists.
* Paired with it: the login is an Operator. A plain read inside its read
  scope runs; a read outside it does not. A change waits for a person
  unless a standing grant covers it.
* Approve, reject, grant create and the admin routes stay closed.
* A person with the Reader role, and a service login with no pairing, get
  the answers they got before.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from sqlalchemy import select

from meho_backplane.auth.addon_routes import (
    CLOSED_CODE,
    CLOSED_MESSAGE,
    NO_OPERATIONS_CODE,
    NO_OPERATIONS_MESSAGE,
    UNPAIRED_CODE,
    UNPAIRED_MESSAGE,
)
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AddonPairing, ServicePrincipalGrant, Target, Tenant
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations.addon_pairing_contract import BACKPLANE_CONTRACT_VERSION
from tests._grant_rows import seed_grant_row
from tests._hard_to_undo_helpers import (
    SERVICE,
    TENANT,
    add_connector,
    finish,
    seed_run_approval,
    seed_target,
    service_client,
    start,
)
from tests._oidc_jwt_helpers import mint_token
from tests._vault_fakes import install_fake_vault

_PRODUCT = {"product": "pairbox", "version": "1.x", "impl_id": "pairbox"}
_CONNECTOR = "pairbox-1.x"
_READ = "pairbox.box.read"
_CHANGE = "pairbox.box.change"
_KC_PATCH = "meho_backplane.operations.addon_pairing.KeycloakAdminClient.from_settings"
#: A made-up approval request id: the add-on check answers before the route reads it.
_REQUEST = "0000000a-dd00-4000-8000-0000000000aa"
_NO_OPERATIONS = {"detail": NO_OPERATIONS_CODE, "message": NO_OPERATIONS_MESSAGE}
_CLOSED = {"detail": CLOSED_CODE, "message": CLOSED_MESSAGE}
_UNPAIRED = {"detail": UNPAIRED_CODE, "message": UNPAIRED_MESSAGE}

#: The op ids of every run of a stand-in operation.
_RUNS: list[str] = []

_FACTS: dict[str, Any] = {
    "credential": "none",
    "changes_rights": False,
    "caller_address": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "deletes": False,
    "cannot_be_undone": False,
}


async def _read(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    _RUNS.append(_READ)
    return {"done": True}


async def _change(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    _RUNS.append(_CHANGE)
    return {"done": True}


async def _register(op_id: str, level: str, effect: str, handler: Any) -> None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_typed_operation(
        **_PRODUCT,
        op_id=op_id,
        handler=handler,
        summary="Work on a box.",
        description="Works on one box of a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=level,
        requires_approval=False,
        embedding_service=embedding,
        **{**_FACTS, "effect": effect},
    )


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    _RUNS.clear()
    yield
    finish()
    _RUNS.clear()


@pytest.fixture
async def client() -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    async with get_sessionmaker()() as session:
        session.add(Tenant(id=TENANT, slug="pair-tenant", name="Pair tenant"))
        await session.commit()
    await _register(_READ, "safe", "read", _read)
    await _register(_CHANGE, "caution", "change", _change)
    await seed_target("box-in", product="pairbox", version="1.x")
    await seed_target("box-out", product="pairbox", version="1.x")
    async with service_client() as pair:
        yield pair


def _person(key: Any, role: TenantRole, sub: str = "person-admin") -> dict[str, str]:
    token = mint_token(key, sub=sub, tenant_role=role.value, tenant_id=str(TENANT))
    return {"Authorization": f"Bearer {token}"}


def _keycloak(name: str, sub: str) -> AsyncMock:
    """The stand-in Keycloak admin client: it records the role MEHO asks for."""
    keycloak = AsyncMock()
    keycloak.create_client = AsyncMock(return_value=f"kc-{name}")
    keycloak.get_client_secret = AsyncMock(return_value="made-up-" + "value")
    keycloak.get_service_account_user_id = AsyncMock(return_value=sub)
    keycloak.__aenter__ = AsyncMock(return_value=keycloak)
    keycloak.__aexit__ = AsyncMock(return_value=None)
    keycloak.delete_client = AsyncMock(return_value=None)
    return keycloak


async def _pair(
    client: tuple[httpx.AsyncClient, Any], name: str, *, operations: bool, sub: str = ""
) -> tuple[dict[str, Any], dict[str, str]]:
    """Pair *name* as a person; return the answer and the add-on's own headers."""
    ac, key = client
    sub = sub or f"sa-{name}"
    keycloak = _keycloak(name, sub)
    body: dict[str, Any] = {
        "name": name,
        "addon_contract_version": BACKPLANE_CONTRACT_VERSION,
        "addon_min_backplane_version": BACKPLANE_CONTRACT_VERSION,
    }
    if operations:
        body["operations_access"] = True
    with patch(_KC_PATCH, MagicMock(return_value=keycloak)):
        answer = await ac.post(
            "/api/v1/addons/pairings", json=body, headers=_person(key, TenantRole.TENANT_ADMIN)
        )
    assert answer.status_code == 201, answer.text
    role = keycloak.create_client.call_args.kwargs["tenant_role"]
    token = mint_token(
        key,
        sub=sub,
        tenant_role=role,
        tenant_id=str(TENANT),
        principal_kind="service",
        extra_claims={"client_id": f"addon:{name}"},
    )
    result: dict[str, Any] = answer.json()
    result["role_asked"] = role
    return result, {"Authorization": f"Bearer {token}"}


def _call(op_id: str, target: str, **extra: Any) -> dict[str, Any]:
    return {"connector_id": _CONNECTOR, "op_id": op_id, "target": target, "params": {}, **extra}


async def _three_routes(ac: httpx.AsyncClient, headers: dict[str, str]) -> list[httpx.Response]:
    return [
        await ac.get("/api/v1/targets", headers=headers),
        await ac.get(
            "/api/v1/operations/search",
            params={"connector_id": _CONNECTOR, "query": "box"},
            headers=headers,
        ),
        await ac.post("/api/v1/operations/call", json=_call(_READ, "box-in"), headers=headers),
    ]


async def _grant(sub: str, op_id: str) -> None:
    """A standing grant of *sub* on the target ``box-in``."""
    async with get_sessionmaker()() as session:
        target_id = (
            await session.execute(select(Target.id).where(Target.name == "box-in"))
        ).scalar_one()
    await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=TENANT,
        principal_sub=sub,
        op_id=op_id,
        connector_id=_CONNECTOR,
        target_id=target_id,
    )


async def test_without_operations_the_three_routes_answer_the_message(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, _ = client
    paired, headers = await _pair(client, "plain", operations=False)
    assert paired["role_asked"] == TenantRole.READ_ONLY.value
    assert paired["pairing"]["operations_access"] is False
    assert "no access to operations" in paired["access"]
    await _grant("sa-plain", _READ)

    for response in await _three_routes(ac, headers):
        assert response.status_code == 403, response.text
        assert response.json() == _NO_OPERATIONS
    assert _RUNS == []

    beat = await ac.post("/api/v1/addons/pairings/plain/heartbeat", headers=headers)
    assert beat.status_code == 200, beat.text


async def test_with_operations_a_read_runs_inside_its_read_scope_only(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = client
    paired, headers = await _pair(client, "ops", operations=True)
    assert paired["role_asked"] == TenantRole.OPERATOR.value
    assert paired["pairing"]["operations_access"] is True
    assert "may use operations" in paired["access"]

    targets, search, call = await _three_routes(ac, headers)
    assert targets.status_code == 200, targets.text
    assert search.status_code == 200, search.text
    assert call.status_code == 200, call.text
    assert call.json()["status"] == "ok", call.text
    assert _RUNS == [_READ]

    scope = await ac.put(
        "/api/v1/service-principals/read-scopes/sa-ops",
        json={"entries": [{"target_name_pattern": "box-in"}]},
        headers=_person(key, TenantRole.OPERATOR, sub="person-operator"),
    )
    assert scope.status_code == 200, scope.text
    inside = await ac.post("/api/v1/operations/call", json=_call(_READ, "box-in"), headers=headers)
    assert inside.json()["status"] == "ok", inside.text
    outside = await ac.post(
        "/api/v1/operations/call", json=_call(_READ, "box-out"), headers=headers
    )
    assert outside.status_code in (200, 403), outside.text
    assert outside.json().get("status") != "ok", outside.text
    assert _RUNS == [_READ, _READ]


async def test_with_operations_a_change_waits_and_runs_with_a_grant(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, _ = client
    _, headers = await _pair(client, "ops", operations=True)

    waits = await ac.post("/api/v1/operations/call", json=_call(_CHANGE, "box-in"), headers=headers)
    assert waits.status_code == 200, waits.text
    assert waits.json()["status"] == "awaiting_approval", waits.text
    assert _RUNS == []

    await _grant("sa-ops", _CHANGE)
    runs = await ac.post("/api/v1/operations/call", json=_call(_CHANGE, "box-in"), headers=headers)
    assert runs.json()["status"] == "ok", runs.text
    assert _RUNS == [_CHANGE]


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", f"/api/v1/approvals/{_REQUEST}/approve", {}),
        ("POST", f"/api/v1/approvals/{_REQUEST}/reject", {"reason": "no"}),
        ("POST", "/api/v1/service-principals/grants", {}),
        ("POST", "/api/v1/targets", {}),
        ("POST", "/api/v1/addons/pairings", {}),
        ("GET", "/api/v1/approvals", None),
        ("POST", "/api/v1/audit/query", {}),
        ("GET", "/api/v1/memory", None),
    ],
)
async def test_with_operations_the_decisions_and_admin_routes_stay_closed(
    client: tuple[httpx.AsyncClient, Any], method: str, path: str, body: Any
) -> None:
    ac, _ = client
    _, headers = await _pair(client, "ops", operations=True)
    response = await ac.request(method, path, json=body, headers=headers)
    assert response.status_code == 403, response.text
    assert response.json() == _CLOSED


async def test_an_addon_reads_only_its_own_runs_and_run_approvals(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, _ = client
    _, own = await _pair(client, "ops", operations=True)
    _, other = await _pair(client, "other", operations=True)
    started = await ac.post(
        "/api/v1/operations/call", json=_call(_READ, "box-in", **{"async": True}), headers=own
    )
    assert started.status_code == 202, started.text
    run = f"/api/v1/operations/runs/{started.json()['run_id']}"
    assert (await ac.get(run, headers=own)).status_code == 200
    assert (await ac.get(run, headers=other)).status_code == 404

    target_id = await seed_target("box-run", product="pairbox", version="1.x")
    approval = await seed_run_approval(
        target_id, work_ref="CHG-1", connector_id=_CONNECTOR, op_ids=(_CHANGE,)
    )
    shown = await ac.get(f"/api/v1/service-principals/run-approvals/{approval}", headers=own)
    assert shown.status_code == 404, f"{SERVICE} made it: {shown.text}"

    explain = {"connector_id": _CONNECTOR, "op_id": _READ, "target": "box-in"}
    mine = await ac.post("/api/v1/policy/explain", json={**explain, "me": True}, headers=own)
    assert mine.status_code == 200, mine.text
    others = await ac.post(
        "/api/v1/policy/explain", json={**explain, "groups": ["Operators"]}, headers=own
    )
    assert others.status_code == 403, others.text
    assert others.json() == _CLOSED


async def test_show_and_list_say_whether_an_addon_has_operations(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = client
    await _pair(client, "plain", operations=False)
    await _pair(client, "ops", operations=True)
    headers = _person(key, TenantRole.OPERATOR, sub="person-operator")
    listed = (await ac.get("/api/v1/addons/pairings", headers=headers)).json()["items"]
    assert {item["name"]: item["operations_access"] for item in listed} == {
        "ops": True,
        "plain": False,
    }
    shown = await ac.get("/api/v1/addons/pairings/ops", headers=headers)
    assert shown.json()["operations_access"] is True


async def test_a_person_reader_and_an_unpaired_service_reader_keep_their_answers(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, key = client
    service = mint_token(
        key,
        sub="svc-unpaired",
        tenant_role=TenantRole.READ_ONLY.value,
        tenant_id=str(TENANT),
        principal_kind="service",
    )
    for headers in (
        _person(key, TenantRole.READ_ONLY, sub="person-reader"),
        {"Authorization": f"Bearer {service}"},
    ):
        targets, search, call = await _three_routes(ac, headers)
        assert targets.status_code == search.status_code == 403
        assert targets.json() == {"detail": "insufficient_role"}
        assert search.json() == {"detail": "insufficient_role"}
        # The call takes every role: the policy gate runs the safe read.
        assert call.status_code == 200, call.text
        assert call.json()["status"] == "ok", call.text
        memory = await ac.get("/api/v1/memory", headers=headers)
        assert memory.status_code == 200, memory.text
    assert _RUNS == [_READ, _READ]


async def _unpair(client: tuple[httpx.AsyncClient, Any], name: str) -> None:
    ac, key = client
    with patch(_KC_PATCH, MagicMock(return_value=_keycloak(name, ""))):
        gone = await ac.delete(
            f"/api/v1/addons/pairings/{name}", headers=_person(key, TenantRole.TENANT_ADMIN)
        )
    assert gone.status_code == 204, gone.text


async def _refused_everywhere(ac: httpx.AsyncClient, headers: dict[str, str]) -> None:
    """*headers* get 403 addon_login_not_paired on a closed, an open and an operations route."""
    for method, path in (
        ("GET", "/api/v1/memory"),
        ("GET", "/api/v1/health/live"),
        ("GET", "/api/v1/targets"),
    ):
        refused = await ac.request(method, path, headers=headers)
        assert refused.status_code == 403, refused.text
        assert refused.json() == _UNPAIRED


async def test_an_old_addon_login_reaches_nothing_after_the_unpair(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    ac, _ = client
    _, old = await _pair(client, "ops", operations=True)
    await _unpair(client, "ops")
    await _refused_everywhere(ac, old)

    # The same name paired anew keeps the client id, with a new login: only the new token works.
    _, new = await _pair(client, "ops", operations=True, sub="sa-ops-new")
    await _refused_everywhere(ac, old)
    assert (await ac.get("/api/v1/health/live", headers=new)).status_code == 200
    assert (await ac.get("/api/v1/targets", headers=new)).status_code == 200
    assert _RUNS == []


async def test_the_client_id_counts_only_for_a_pairing_with_no_login_id(
    client: tuple[httpx.AsyncClient, Any],
) -> None:
    """A pairing row from before the login id was kept: its client id finds it."""
    ac, _ = client
    _, headers = await _pair(client, "legacy", operations=False)
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(select(AddonPairing).where(AddonPairing.name == "legacy"))
        ).scalar_one()
        row.service_account_sub = None
        await session.commit()
    assert (await ac.get("/api/v1/health/live", headers=headers)).status_code == 200
    assert (await ac.get("/api/v1/memory", headers=headers)).json() == _CLOSED


async def test_the_two_health_routes_answer_each_choice(
    client: tuple[httpx.AsyncClient, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    ac, _ = client
    install_fake_vault(monkeypatch)
    _, plain = await _pair(client, "plain", operations=False)
    _, ops = await _pair(client, "ops", operations=True)

    assert (await ac.get("/api/v1/health/live", headers=plain)).status_code == 200
    assert (await ac.get("/api/v1/health/live", headers=ops)).status_code == 200
    refused = await ac.get("/api/v1/health", headers=plain)
    assert refused.status_code == 403, refused.text
    assert refused.json() == _NO_OPERATIONS
    health = await ac.get("/api/v1/health", headers=ops)
    assert health.status_code == 200, health.text
