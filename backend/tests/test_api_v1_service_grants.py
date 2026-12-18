# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""REST tests for ``/api/v1/service-principals/grants*`` (#3151).

Three contracts:

* **RBAC** — every route is gated by ``require_role(TenantRole.OPERATOR)``;
  a ``read_only`` JWT gets HTTP 403 ``insufficient_role`` everywhere.
* **People only on create and revoke (#4616)** — a machine ``principal_kind``
  (``agent`` / ``service``) holding the ``operator`` role gets HTTP 403
  ``human_principal_required`` on create and revoke, before the route runs,
  and the refusal lands on the audit log. List and show stay role-only.
* **Happy path (operator)** — create → list → show → revoke round-trips,
  and the create-time review rejects a delete-shaped op / a wildcard with
  HTTP 422.
* **Revoke reason (#3489)** — an optional ``reason`` on revoke lands on
  the grant row (``revoked_reason``) and on the ``service_grant.revoke``
  audit row payload, the same way create records its ``reason``.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, ServicePrincipalGrant
from meho_backplane.main import app
from meho_backplane.operations.role_floors import READER_CHANGE_SENTENCE
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_BASE = "/api/v1/service-principals/grants"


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


def _token(key: Any, *, role: TenantRole, sub: str = "op-test") -> str:
    return mint_token(key, sub=sub, tenant_role=role.value, tenant_id=str(_TENANT_A))


_GRANT_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")

_ENDPOINTS: tuple[tuple[str, str, dict[str, Any] | None], ...] = (
    ("GET", _BASE, None),
    ("GET", f"{_BASE}/{_GRANT_ID}", None),
    (
        "POST",
        _BASE,
        {
            "principal_sub": "svc:deploy-bot",
            "op_id": "vmware.composite.vm.create",
            "connector_id": "vmware-rest-9.0",
            "reason": "unattended build",
        },
    ),
    ("DELETE", f"{_BASE}/{_GRANT_ID}", None),
)


@pytest.mark.parametrize("method, path, body", _ENDPOINTS)
def test_read_only_role_is_rejected(
    client: TestClient, method: str, path: str, body: dict[str, Any] | None
) -> None:
    """``read_only`` JWT → HTTP 403 ``insufficient_role`` on every route."""
    key = make_rsa_keypair("kid-ro")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.READ_ONLY)}"}
        response = client.request(method, path, headers=headers, json=body)
    assert response.status_code == 403, response.text
    expected = {"detail": "insufficient_role"}
    if method != "GET":
        # A Reader who asks for a change also reads the plain sentence.
        expected["message"] = READER_CHANGE_SENTENCE
    assert response.json() == expected


# RUNNER is refused earlier on the wire (401 missing_runner_id and the
# runner path-cage in middleware), so it never reaches the human-only guard
# over REST. Same split as ``test_api_v1_agent_grants``.
_MACHINE_KINDS: tuple[str, ...] = ("agent", "service")

_HUMAN_ONLY_ENDPOINTS: tuple[tuple[str, str, dict[str, Any] | None], ...] = (
    ("POST", _BASE, _ENDPOINTS[2][2]),
    ("DELETE", f"{_BASE}/{_GRANT_ID}", None),
)


def _machine_operator_token(key: Any, *, kind: str, sub: str) -> str:
    """Mint a machine principal at ``operator`` so only the people-only gate can refuse it."""
    return mint_token(
        key,
        sub=sub,
        tenant_role=TenantRole.OPERATOR.value,
        tenant_id=str(_TENANT_A),
        principal_kind=kind,
    )


async def _refusal_audit_rows(operator_sub: str, method: str, path: str) -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        return list(
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.operator_sub == operator_sub,
                        AuditLog.method == method,
                        AuditLog.path == path,
                    )
                )
            )
            .scalars()
            .all()
        )


@pytest.mark.parametrize("kind", _MACHINE_KINDS)
@pytest.mark.parametrize("method, path, body", _HUMAN_ONLY_ENDPOINTS)
async def test_machine_principal_denied_on_create_and_revoke(
    client: TestClient, method: str, path: str, body: dict[str, Any] | None, kind: str
) -> None:
    """A machine ``operator`` token → 403 ``human_principal_required`` on create and revoke (#4616).

    The token holds the ``operator`` role, so the role check passes and the
    403 can only come from the people-only check. The refusal is audited
    as a 403 row, the same way the approval routes record theirs.
    """
    sub = f"machine-{kind}-{method.lower()}"
    key = make_rsa_keypair(f"kid-machine-{kind}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_machine_operator_token(key, kind=kind, sub=sub)}"}
        response = client.request(method, path, headers=headers, json=body)
    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required"), response.text

    rows = await _refusal_audit_rows(sub, method, path)
    assert len(rows) == 1
    assert rows[0].status_code == 403


def test_operator_crud_round_trip(client: TestClient) -> None:
    """create (201) → list → show → revoke (204) → show-revoked → re-revoke (404)."""
    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        body = {
            "principal_sub": "svc:deploy-bot",
            "op_id": "vmware.composite.vm.power",
            "connector_id": "vmware-rest-9.0",
            "reason": "unattended power-on for the build",
        }
        created = client.post(_BASE, headers=headers, json=body)
        assert created.status_code == 201, created.text
        (entry,) = created.json()["grants"]
        grant_id = entry["id"]
        assert entry["reason"] == body["reason"]
        assert entry["revoked_at"] is None
        assert entry["target_id"] is None

        listed = client.get(_BASE, headers=headers, params={"principal_sub": "svc:deploy-bot"})
        assert listed.status_code == 200
        assert grant_id in {g["id"] for g in listed.json()["grants"]}

        shown = client.get(f"{_BASE}/{grant_id}", headers=headers)
        assert shown.status_code == 200
        assert shown.json()["op_id"] == "vmware.composite.vm.power"

        revoked = client.delete(f"{_BASE}/{grant_id}", headers=headers)
        assert revoked.status_code == 204

        after = client.get(f"{_BASE}/{grant_id}", headers=headers)
        assert after.status_code == 200
        assert after.json()["revoked_at"] is not None

        # Re-revoking a soft-deleted grant is a 404 (no live row matched).
        re_revoke = client.delete(f"{_BASE}/{grant_id}", headers=headers)
        assert re_revoke.status_code == 404


@pytest.mark.parametrize(
    "op_id, expect_fragment",
    [
        ("DELETE:/vcenter/vm/{vm}", "delete-shaped"),
        ("POST:/VirtualMachine/{moId}/Destroy_Task", "vendor action name 'Destroy_Task'"),
        ("vmware.composite.vm.*", "wildcard"),
    ],
)
def test_create_review_rejects_bad_op(client: TestClient, op_id: str, expect_fragment: str) -> None:
    """A delete-shaped op, a vendor delete action name, or a wildcard op_id is refused with 422."""
    key = make_rsa_keypair("kid-op2")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        body = {
            "principal_sub": "svc:deploy-bot",
            "op_id": op_id,
            "connector_id": "vmware-rest-9.0",
            "reason": "should be rejected",
        }
        response = client.post(_BASE, headers=headers, json=body)
    assert response.status_code == 422, response.text
    assert expect_fragment in response.json()["detail"]


_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")


def _seed_target(
    name: str,
    *,
    tenant_id: uuid.UUID = _TENANT_A,
    deleted: bool = False,
    target_id: uuid.UUID | None = None,
) -> str:
    from meho_backplane.db.models import Target

    target_id = target_id or uuid.uuid4()

    async def _seed() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                Target(
                    id=target_id,
                    tenant_id=tenant_id,
                    name=name,
                    aliases=[],
                    product="vmware",
                    host=f"{name}.test",
                    port=443,
                    deleted_at=datetime.now(UTC) if deleted else None,
                )
            )

    asyncio.run(_seed())
    return str(target_id)


def _list_body(*target_ids: str) -> dict[str, Any]:
    return {
        "principal_sub": "svc:deploy-bot",
        "op_id": "vmware.composite.vm.create",
        "connector_id": "vmware-rest-9.0",
        "target_ids": list(target_ids),
        "reason": "build on two named hosts",
    }


def test_operator_creates_one_grant_per_named_target(client: TestClient) -> None:
    """A list of two targets answers 201 with two grants, each naming its target."""
    first = _seed_target("esx-01")
    second = _seed_target("esx-02")
    key = make_rsa_keypair("kid-list")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        created = client.post(_BASE, headers=headers, json=_list_body(first, second))
        assert created.status_code == 201, created.text
        grants = created.json()["grants"]
        assert [grant["target_id"] for grant in grants] == [first, second]
        for grant in grants:
            assert "target_product" not in grant
            assert "target_name_pattern" not in grant
            shown = client.get(f"{_BASE}/{grant['id']}", headers=headers)
            assert shown.status_code == 200
            assert shown.json()["target_id"] == grant["target_id"]


@pytest.mark.parametrize(
    "fields",
    [
        {"target_product": "vmware"},
        {"target_name_pattern": "esx-*"},
        {"target_id": "00000000-0000-0000-0000-000000000001"},
        {"target_ids": ["*"]},
        {"target_ids": ["esx-*"]},
        {"target_ids": "esx-01"},
    ],
)
def test_create_refuses_a_target_pattern(client: TestClient, fields: dict[str, Any]) -> None:
    """A wildcard, a name pattern, a product or the old single field is a 422; no grant is made."""
    key = make_rsa_keypair("kid-pattern")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        body = {**_list_body(), **fields}
        response = client.post(_BASE, headers=headers, json=body)
        assert response.status_code == 422, response.text
        listed = client.get(_BASE, headers=headers, params={"include_revoked": "true"})
    assert listed.json()["grants"] == []


@pytest.mark.parametrize("where", ["other_tenant", "deleted"])
def test_create_refuses_a_target_outside_the_tenant(client: TestClient, where: str) -> None:
    """A target of a second tenant, or a deleted one, is a 422 and no grant of the list is made."""
    own = _seed_target("esx-01")
    if where == "other_tenant":
        bad = _seed_target("esx-01", tenant_id=_TENANT_B)
    else:
        bad = _seed_target("esx-gone", deleted=True)
    key = make_rsa_keypair(f"kid-outside-{where}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        response = client.post(_BASE, headers=headers, json=_list_body(own, bad))
        assert response.status_code == 422, response.text
        assert f"target {bad} was not found in this tenant" in response.json()["detail"]
        listed = client.get(_BASE, headers=headers, params={"include_revoked": "true"})
    assert listed.json()["grants"] == []


    """A grant on a deleted target lists as orphaned (#3430); the other target's grant does not."""
    """A grant whose target was deleted lists as orphaned (#3430); the other target's grant does not."""
    gone = _seed_target("old-appliance")
    kept = _seed_target("kept-appliance")
    key = make_rsa_keypair("kid-orphan")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        created = client.post(_BASE, headers=headers, json=_list_body(gone, kept))
        assert created.status_code == 201, created.text

        async def _delete() -> None:
            from meho_backplane.db.models import Target

            async with get_sessionmaker()() as session, session.begin():
                await session.execute(
                    update(Target)
                    .where(Target.id == uuid.UUID(gone))
                    .values(deleted_at=datetime.now(UTC))
                )

        asyncio.run(_delete())
        listed = client.get(_BASE, headers=headers, params={"principal_sub": "svc:deploy-bot"})
    assert listed.status_code == 200, listed.text
    by_target = {g["target_id"]: g for g in listed.json()["grants"]}
    orphan_row = by_target[gone]
    assert orphan_row["orphaned"] is True
    assert "names the target's new id" in orphan_row["orphan_remediation"]
    assert orphan_row["revoked_at"] is None
    assert by_target[kept]["orphaned"] is False
    assert by_target[kept]["orphan_remediation"] is None


def _create_grant(client: TestClient, headers: dict[str, str], op_id: str) -> str:
    body = {
        "principal_sub": "svc:deploy-bot",
        "op_id": op_id,
        "connector_id": "vmware-rest-9.0",
        "reason": "unattended build",
    }
    created = client.post(_BASE, headers=headers, json=body)
    assert created.status_code == 201, created.text
    (entry,) = created.json()["grants"]
    return str(entry["id"])


async def _revoke_audit_payload(grant_id: str) -> dict[str, Any]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        rows = (
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.method == "DELETE",
                        AuditLog.path == f"{_BASE}/{grant_id}",
                    )
                )
            )
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].status_code == 204
    return dict(rows[0].payload)


@pytest.mark.asyncio
async def test_revoke_reason_lands_on_grant_row_and_audit_row(client: TestClient) -> None:
    """A revoke reason round-trips onto ``revoked_reason`` and the audit payload."""
    key = make_rsa_keypair("kid-rev-reason")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        grant_id = _create_grant(client, headers, "vmware.composite.vm.snapshot")

        revoked = client.delete(
            f"{_BASE}/{grant_id}", headers=headers, params={"reason": "bot retired"}
        )
        assert revoked.status_code == 204, revoked.text

        after = client.get(f"{_BASE}/{grant_id}", headers=headers)
        assert after.status_code == 200
        assert after.json()["revoked_reason"] == "bot retired"

        history = client.get(_BASE, headers=headers, params={"include_revoked": "true"})
        by_id = {g["id"]: g for g in history.json()["grants"]}
        assert by_id[grant_id]["revoked_reason"] == "bot retired"

    payload = await _revoke_audit_payload(grant_id)
    assert payload["op_id"] == "service_grant.revoke"
    assert payload["reason"] == "bot retired"


@pytest.mark.asyncio
async def test_revoke_without_reason_stays_valid(client: TestClient) -> None:
    """No reason → 204, ``revoked_reason`` is null, and the audit payload has no reason."""
    key = make_rsa_keypair("kid-rev-noreason")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        grant_id = _create_grant(client, headers, "vmware.composite.vm.clone")

        revoked = client.delete(f"{_BASE}/{grant_id}", headers=headers)
        assert revoked.status_code == 204, revoked.text

        after = client.get(f"{_BASE}/{grant_id}", headers=headers)
        assert after.json()["revoked_at"] is not None
        assert after.json()["revoked_reason"] is None

    payload = await _revoke_audit_payload(grant_id)
    assert payload["op_id"] == "service_grant.revoke"
    assert "reason" not in payload


@pytest.mark.parametrize("reason", ["", "x" * 2049])
def test_revoke_rejects_empty_or_too_long_reason(client: TestClient, reason: str) -> None:
    """The revoke reason uses the same 1..2048 length rule as the create reason."""
    key = make_rsa_keypair("kid-rev-badreason")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        grant_id = _create_grant(client, headers, "vmware.composite.vm.migrate")

        response = client.delete(f"{_BASE}/{grant_id}", headers=headers, params={"reason": reason})
        assert response.status_code == 422, response.text

        # The grant is still live: a rejected revoke changes nothing.
        after = client.get(f"{_BASE}/{grant_id}", headers=headers)
        assert after.json()["revoked_at"] is None


# ---------------------------------------------------------------------------
# A grant that ended but was never revoked does not block a new one (#5424)
# ---------------------------------------------------------------------------

_SHAPE_BODIES: dict[str, dict[str, Any]] = {
    "targetless": {},
    "targeted": {"target_ids": ["00000000-0000-0000-0000-000000005424"]},
}


def _shape_body(shape: str, op_id: str) -> dict[str, Any]:
    return {
        "principal_sub": "svc:deploy-bot",
        "op_id": op_id,
        "connector_id": "vmware-rest-9.0",
        "reason": "one-day test run",
        "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        **_SHAPE_BODIES[shape],
    }


async def _end_grant(model: Any, grant_id: str) -> None:
    """Move a grant's expiry into the past, as if its time ran out."""
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            update(model)
            .where(model.id == uuid.UUID(grant_id))
            .values(expires_at=datetime.now(UTC) - timedelta(days=1))
        )


def _assert_ended_grant_is_replaced(
    client: TestClient, headers: dict[str, str], body: dict[str, Any], model: Any
) -> None:
    """Create, end, create again (201), then a live duplicate (422); both rows stay listed."""
    first = client.post(_BASE, headers=headers, json=body)
    assert first.status_code == 201, first.text
    (ended,) = first.json()["grants"]
    ended_id = ended["id"]
    asyncio.run(_end_grant(model, ended_id))

    again = client.post(_BASE, headers=headers, json=body)
    assert again.status_code == 201, again.text
    (new,) = again.json()["grants"]
    new_id = new["id"]
    assert new_id != ended_id

    duplicate = client.post(_BASE, headers=headers, json=body)
    assert duplicate.status_code == 422, duplicate.text
    assert "already exists; revoke it first" in duplicate.json()["detail"]

    history = client.get(
        _BASE,
        headers=headers,
        params={"principal_sub": body["principal_sub"], "include_expired": "true"},
    )
    assert history.status_code == 200
    by_id = {g["id"]: g for g in history.json()["grants"]}
    assert {ended_id, new_id} <= set(by_id)
    assert by_id[ended_id]["revoked_at"] is None
    live = client.get(
        _BASE,
        headers=headers,
        params={"principal_sub": body["principal_sub"], "include_expired": "false"},
    )
    assert ended_id not in {g["id"] for g in live.json()["grants"]}


@pytest.mark.parametrize("shape", sorted(_SHAPE_BODIES))
def test_ended_grant_does_not_block_a_new_grant(client: TestClient, shape: str) -> None:
    """An ended, never revoked grant of each shape lets the same grant be made again."""
    if shape == "targeted":
        _seed_target("shape-target", target_id=uuid.UUID(_SHAPE_BODIES[shape]["target_ids"][0]))
    key = make_rsa_keypair(f"kid-ended-{shape}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        _assert_ended_grant_is_replaced(
            client,
            headers,
            _shape_body(shape, f"vmware.composite.vm.{shape}_again"),
            ServicePrincipalGrant,
        )


def test_live_grant_still_blocks_a_second_one(client: TestClient) -> None:
    """A grant whose expiry is still ahead answers 422 for the same grant again."""
    key = make_rsa_keypair("kid-live-dup")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        body = _shape_body("targetless", "vmware.composite.vm.live_dup")
        assert client.post(_BASE, headers=headers, json=body).status_code == 201
        duplicate = client.post(_BASE, headers=headers, json=body)
    assert duplicate.status_code == 422, duplicate.text
    assert "already exists; revoke it first" in duplicate.json()["detail"]
