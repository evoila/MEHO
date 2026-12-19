# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approved handoff steps run only on what the approver saw.

* ``secret.handoff.export`` from a ``keycloak:`` client secret is a change
  of rights, like a ``secret.move`` from that source: only an admin
  approves it, in the web console; in MEHO's own login realm only a
  platform admin. The card names the Keycloak target (id, host, port,
  scheme, TLS check, admin login reference); the agent's views leave them
  out. The approved run refuses another Keycloak target before any
  Keycloak call, and makes no handoff.
* ``secret.handoff.import`` names its store target on the card (id, name,
  host, port, scheme, TLS check). The approved run refuses another target,
  address or TLS check, or a card without them, before it uses the
  handoff. A store name that only another tenant has gets no card, so the
  run refuses.

Keycloak is faked with respx, this instance's Vault at the ``_build_client``
seam, the wrap and the unwrap at the handoff module. Targets and approval
rows are real rows.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from sqlalchemy import select, update

import meho_backplane.connectors.secret  # noqa: F401 -- registers the secret kinds
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.connectors.keycloak.session import (
    KeycloakAdminCredentials,
    KeycloakClientCredentials,
    KeycloakTargetLike,
)
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.connectors.secret import handoff as handoff_module
from meho_backplane.connectors.secret.endpoints import SecretMaterial
from meho_backplane.connectors.secret.handoff_check import new_check_key
from meho_backplane.connectors.secret.handoff_ops import register_secret_handoff_operations
from meho_backplane.connectors.secret.handoff_preview import build_secret_handoff_import_preview
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
from meho_backplane.operations._preview import PreviewContext, proposed_effect_for_agent
from meho_backplane.operations.approval_queue import (
    ApprovalRoleFloorError,
    RightsChangeApprovalError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approved_reveal import run_once_for_requester
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.grant_approval import is_rights_change
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.settings import get_settings
from tests._fresh_sign_in_proof import fresh_proof

from ._vault_fakes import install_fake_client

# Made-up values for the tests only.
_SECRET_VALUE = "made-up-handoff-value-5190"
_HANDOFF = "made-up-handoff-token-7720"
_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000000d1")
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000000d2")
_REALM = "example-realm"
_CLIENT_ID = "launcher-app"
_CLIENT_UUID = "66666666-6666-6666-6666-666666666666"
_KC_A = "kc-a.test.invalid"
_KC_B = "kc-b.test.invalid"
_STORE_HOST = "store-a.test.invalid"
_STORE_HOST_2 = "store-b.test.invalid"
_ALIAS = "idp"
_STORE = "old-vault"

_KC_SOURCE = f"keycloak:{_ALIAS}/{_REALM}/clients/{_CLIENT_ID}#secret"
_VAULT_SOURCE = f"vault:tenants/{_TENANT}/app#password"
_SINK = f"vault:tenants/{_TENANT}/moved#password"
_IMPORT = {"handoff_token": _HANDOFF, "store": _STORE, "to": _SINK}
_KC_CARD_KEYS = {"target_id", "target_name", "host", "port", "scheme", "tls", "secret_ref"}


def _person(
    sub: str,
    *,
    role: TenantRole = TenantRole.OPERATOR,
    web: bool = True,
    platform_admin: bool = False,
    tenant: uuid.UUID = _TENANT,
) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fake.jwt.value",
        tenant_id=tenant,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
        self_approver=True,
        web_session=web,
        platform_admin=platform_admin,
    )


_REQUESTER = _person("handoff-requester", role=TenantRole.TENANT_ADMIN)
_ADMIN = _person("handoff-admin", role=TenantRole.TENANT_ADMIN)


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "operator-role")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    reset_dispatcher_caches()


def _stub_loader(_target: KeycloakTargetLike, _operator: Operator) -> Any:
    async def _load() -> KeycloakAdminCredentials:
        return KeycloakClientCredentials(client_id="meho-admin", client_secret="made-up-admin")

    return _load()


async def _seed(
    name: str,
    *,
    product: str,
    host: str,
    port: int,
    aliases: list[str] | None = None,
    tenant: uuid.UUID = _TENANT,
    realm: str = _REALM,
) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            TargetORM(
                tenant_id=tenant,
                name=name,
                aliases=aliases or [],
                product=product,
                host=host,
                port=port,
                fqdn=None,
                secret_ref=f"example/{name}/admin" if product == "keycloak" else None,
                auth_model="shared_service_account",
                vpn_required=False,
                extras={"managed_realm": realm} if product == "keycloak" else {},
                notes="seeded by test_secret_handoff_bindings",
            )
        )
        await session.commit()


@pytest.fixture(autouse=True)
async def _env(_settings_env: None) -> AsyncIterator[None]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    set_default_reducer(PassThroughReducer())
    await register_secret_handoff_operations(embedding_service=embedding)
    await _seed("kc-a", product="keycloak", host=_KC_A, port=443, aliases=[_ALIAS])
    await _seed("kc-b", product="keycloak", host=_KC_B, port=443)
    await _seed(_STORE, product="vault", host=_STORE_HOST, port=8200)
    connector = KeycloakConnector(credentials_loader=_stub_loader)
    _CONNECTOR_INSTANCE_CACHE[KeycloakConnector] = connector
    yield
    await connector.aclose()
    _CONNECTOR_INSTANCE_CACHE.pop(KeycloakConnector, None)


@pytest.fixture
def keycloak() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        for host in (_KC_A, _KC_B):
            base = f"https://{host}"
            mock.post(f"{base}/realms/master/protocol/openid-connect/token").respond(
                200, json={"access_token": "made-up-admin-token", "expires_in": 300}
            )
            mock.get(f"{base}/admin/realms/{_REALM}/clients").respond(
                200, json=[{"id": _CLIENT_UUID, "clientId": _CLIENT_ID, "enabled": True}]
            )
            mock.get(f"{base}/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/client-secret").respond(
                200, json={"type": "secret", "value": _SECRET_VALUE}
            )
        yield mock


class _Handoffs:
    """The wrap on this instance and the unwrap at the other store, counted."""

    def __init__(self) -> None:
        self.wrapped: list[str] = []
        self.unwrapped: list[str] = []

    async def wrap(
        self, _operator: Operator, material: SecretMaterial, _key: bytes, ttl: int
    ) -> tuple[str, int]:
        self.wrapped.append(material.value.decode())
        return _HANDOFF, ttl

    async def unwrap(self, store: Any, token: str) -> tuple[SecretMaterial, bytes | None]:
        self.unwrapped.append(store.url)
        return SecretMaterial(_SECRET_VALUE), new_check_key()


@pytest.fixture
def handoffs(monkeypatch: pytest.MonkeyPatch) -> _Handoffs:
    fake = _Handoffs()
    monkeypatch.setattr(handoff_module, "_wrap_on_local_store", fake.wrap)
    monkeypatch.setattr(handoff_module, "_unwrap", fake.unwrap)
    return fake


def _hosts(mock: respx.MockRouter) -> set[str]:
    return {call.request.url.host for call in mock.calls}


async def _ask(
    op_id: str, params: dict[str, Any], operator: Operator = _REQUESTER
) -> ApprovalRequest:
    result = await dispatch(
        operator=operator,
        connector_id="secret-broker-1.x",
        op_id=op_id,
        target=None,
        params=params,
    )
    assert result.status == "awaiting_approval", result
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(ApprovalRequest))).scalars().all()
    return rows[-1]


async def _approve(request_id: uuid.UUID, operator: Operator) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        request = await approve_request(
            session, request_id, operator=operator, approval_auth=fresh_proof()
        )
        await session.commit()
        return request


async def _status(request_id: uuid.UUID) -> str:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row.status


async def _update(target: str, **values: Any) -> None:
    async with get_sessionmaker()() as session:
        await session.execute(update(TargetORM).where(TargetORM.name == target).values(**values))
        await session.commit()


async def _target_id(name: str) -> str:
    async with get_sessionmaker()() as session:
        found = await session.execute(select(TargetORM.id).where(TargetORM.name == name))
        return str(found.scalar_one())


def _card(row: ApprovalRequest) -> dict[str, Any]:
    return dict(dict(row.proposed_effect)["preview"])


async def _set_card(row: ApprovalRequest, card: dict[str, Any]) -> None:
    async with get_sessionmaker()() as session:
        await session.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == row.id)
            .values(proposed_effect={**dict(row.proposed_effect), "preview": card})
        )
        await session.commit()


def _message(result: OperationResult) -> str:
    extras = result.extras or {}
    return f"{extras.get('exception_message')} {extras.get('remediation')}"


# -- export from a keycloak: source --------------------------------------


async def _run_export(request_id: uuid.UUID) -> OperationResult:
    """Approve as another admin in the web console; the one who asked runs it once."""
    await _approve(request_id, _ADMIN)
    return await run_once_for_requester(_REQUESTER, request_id, way="call")


async def test_an_export_from_keycloak_is_a_change_of_rights(keycloak: respx.MockRouter) -> None:
    row = await _ask("secret.handoff.export", {"from": _KC_SOURCE})

    assert row.rights_change is True
    assert is_rights_change(row)
    reviewer = _person("plain-reviewer")
    with pytest.raises(RightsChangeApprovalError):
        await _approve(row.id, reviewer)
    with pytest.raises(RightsChangeApprovalError):
        await _approve(row.id, _ADMIN.model_copy(update={"web_session": False}))
    assert await _status(row.id) == ApprovalRequestStatus.PENDING.value

    approved = await _approve(row.id, _ADMIN)
    assert approved.status == ApprovalRequestStatus.APPROVED.value
    assert _hosts(keycloak) == set()  # parking and approving call no Keycloak


async def test_an_export_from_vault_is_not_a_change_of_rights() -> None:
    row = await _ask("secret.handoff.export", {"from": _VAULT_SOURCE})

    assert not row.rights_change
    assert not is_rights_change(row)
    assert "grant" not in _card(row)


async def test_an_export_from_the_login_realm_needs_a_platform_admin(
    keycloak: respx.MockRouter,
) -> None:
    await _seed("kc-master", product="keycloak", host=_KC_B, port=443, realm="master")
    row = await _ask(
        "secret.handoff.export", {"from": f"keycloak:kc-master/master/clients/{_CLIENT_ID}#secret"}
    )

    grant = _card(row)["grant"]
    assert grant["login_realm"] is True
    assert grant["platform_admin"] is True
    with pytest.raises(ApprovalRoleFloorError):
        await _approve(row.id, _ADMIN)
    approved = await _approve(row.id, _person("platform", platform_admin=True))
    assert approved.status == ApprovalRequestStatus.APPROVED.value


async def test_the_export_card_names_the_keycloak_target_and_the_agent_view_does_not(
    keycloak: respx.MockRouter,
) -> None:
    row = await _ask("secret.handoff.export", {"from": _KC_SOURCE})
    source = _card(row)["source"]

    assert source["target_id"] == await _target_id("kc-a")
    assert source["host"] == _KC_A
    assert source["port"] == "443"
    assert source["scheme"] == "https"
    assert source["tls"] == "checked"
    assert source["secret_ref"] == "example/kc-a/admin"
    assert _SECRET_VALUE not in json.dumps(row.proposed_effect)
    shown = proposed_effect_for_agent(
        "secret.handoff.export",
        dict(row.proposed_effect),
        params=dict(row.params or {}),
        connector_id="secret-broker-1.x",
        tenant=str(_TENANT),
    )
    assert shown is not None
    assert _KC_CARD_KEYS.isdisjoint(shown["preview"]["source"])
    assert shown["preview"]["source"]["kind"] == "keycloak"


async def test_the_approved_export_with_no_change_runs(
    keycloak: respx.MockRouter, handoffs: _Handoffs
) -> None:
    row = await _ask("secret.handoff.export", {"from": _KC_SOURCE})

    result = await _run_export(row.id)

    assert result.status == "ok", result
    assert result.result["handoff_token"] == _HANDOFF
    assert handoffs.wrapped == [_SECRET_VALUE]
    assert _hosts(keycloak) == {_KC_A}


@pytest.mark.parametrize(
    ("change", "says"),
    [
        ("alias", "now points to Keycloak target 'kc-b'"),
        ("host", "the host of the source target"),
        ("tls", "the TLS check of the source target"),
        ("secret_ref", "the admin login reference of the source target"),
    ],
)
async def test_an_export_whose_keycloak_target_changed_after_approval_does_not_run(
    change: str, says: str, keycloak: respx.MockRouter, handoffs: _Handoffs
) -> None:
    row = await _ask("secret.handoff.export", {"from": _KC_SOURCE})
    if change == "alias":
        await _update("kc-a", aliases=[])
        await _update("kc-b", aliases=[_ALIAS])
    elif change == "host":
        await _update("kc-a", host=_KC_B)
    elif change == "tls":
        await _update("kc-a", verify_tls=False)
    else:
        await _update("kc-a", secret_ref="example/other/admin")

    result = await _run_export(row.id)

    assert result.status == "error", result
    assert result.error == "connector_error: KeycloakTargetChangedError"
    assert says in _message(result)
    assert "example/other/admin" not in _message(result)
    assert handoffs.wrapped == []  # no handoff made
    assert _hosts(keycloak) == set()  # no Keycloak login, no Keycloak call


async def test_an_export_card_without_the_keycloak_target_does_not_run(
    keycloak: respx.MockRouter, handoffs: _Handoffs
) -> None:
    row = await _ask("secret.handoff.export", {"from": _KC_SOURCE})
    card = _card(row)
    card["source"] = {k: v for k, v in card["source"].items() if k != "target_id"}
    await _set_card(row, card)

    result = await _run_export(row.id)

    assert result.status == "error", result
    assert "cannot tell what was approved" in _message(result)
    assert handoffs.wrapped == []
    assert _hosts(keycloak) == set()


async def test_an_export_from_a_keycloak_name_of_another_tenant_does_not_run(
    keycloak: respx.MockRouter, handoffs: _Handoffs
) -> None:
    """The second tenant has the Keycloak target name; this tenant does not.

    The card names no target, and the approved run finds none: no Keycloak call.
    """
    await _seed("kc-other", product="keycloak", host=_KC_B, port=443, tenant=_OTHER_TENANT)
    row = await _ask(
        "secret.handoff.export", {"from": f"keycloak:kc-other/{_REALM}/clients/{_CLIENT_ID}#secret"}
    )
    assert _KC_CARD_KEYS.isdisjoint(_card(row)["source"])
    # MEHO cannot tell the realm of a target it does not find: a platform admin approves.
    with pytest.raises(ApprovalRoleFloorError):
        await _approve(row.id, _ADMIN)
    await _approve(row.id, _person("platform", platform_admin=True))

    result = await run_once_for_requester(_REQUESTER, row.id, way="call")

    assert result.status == "error", result
    assert result.error == "connector_error: TargetNotFoundError"
    assert handoffs.wrapped == []
    assert _hosts(keycloak) == set()


# -- import: the store target is bound -----------------------------------


async def _run_import(row: ApprovalRequest) -> OperationResult:
    request = await _approve(row.id, _ADMIN)
    result: OperationResult = await resume_dispatch_after_approval(
        operator=_ADMIN, request=request, params=dict(_IMPORT)
    )
    return result


async def test_the_import_card_names_the_store_target(handoffs: _Handoffs) -> None:
    row = await _ask("secret.handoff.import", _IMPORT)

    assert _card(row)["store"] == {
        "target_id": await _target_id(_STORE),
        "target_name": _STORE,
        "host": _STORE_HOST,
        "port": "8200",
        "scheme": "https",
        "tls": "checked",
    }
    assert _HANDOFF not in json.dumps(row.proposed_effect)


async def test_the_approved_import_with_no_change_runs(
    monkeypatch: pytest.MonkeyPatch, handoffs: _Handoffs
) -> None:
    fake = install_fake_client(monkeypatch, secret={})
    row = await _ask("secret.handoff.import", _IMPORT)

    result = await _run_import(row)

    assert result.status == "ok", result
    assert handoffs.unwrapped == [f"https://{_STORE_HOST}:8200"]
    assert fake.secrets.kv.v2.put_calls


@pytest.mark.parametrize(
    ("values", "says"),
    [
        ({"host": _STORE_HOST_2}, f"host '{_STORE_HOST}' -> '{_STORE_HOST_2}'"),
        ({"port": 8201}, "port '8200' -> '8201'"),
        ({"verify_tls": False}, "tls 'checked' -> 'not checked'"),
        ({"extras": {"scheme": "http"}}, "scheme 'https' -> 'http'"),
    ],
)
async def test_an_import_whose_store_changed_after_approval_does_not_use_the_handoff(
    values: dict[str, Any], says: str, monkeypatch: pytest.MonkeyPatch, handoffs: _Handoffs
) -> None:
    fake = install_fake_client(monkeypatch, secret={})
    row = await _ask("secret.handoff.import", _IMPORT)
    await _update(_STORE, **values)

    result = await _run_import(row)

    assert result.status == "error", result
    assert "SecretHandoffStoreChangedError" in str(result.error)
    assert says in _message(result)
    assert "still usable" in _message(result)
    assert _HANDOFF not in _message(result)
    assert handoffs.unwrapped == []
    assert fake.secrets.kv.v2.put_calls == []


async def test_an_import_whose_store_name_now_finds_another_target_does_not_run(
    monkeypatch: pytest.MonkeyPatch, handoffs: _Handoffs
) -> None:
    fake = install_fake_client(monkeypatch, secret={})
    row = await _ask("secret.handoff.import", _IMPORT)
    await _update(_STORE, name="retired-vault")
    await _seed("new-vault", product="vault", host=_STORE_HOST, port=8200, aliases=[_STORE])

    result = await _run_import(row)

    assert result.status == "error", result
    assert "target_id" in _message(result)
    assert handoffs.unwrapped == []
    assert fake.secrets.kv.v2.put_calls == []


@pytest.mark.parametrize("key", ["target_id", "target_name", "host", "port", "scheme", "tls"])
async def test_an_import_card_without_a_store_field_does_not_run(
    key: str, monkeypatch: pytest.MonkeyPatch, handoffs: _Handoffs
) -> None:
    install_fake_client(monkeypatch, secret={})
    row = await _ask("secret.handoff.import", _IMPORT)
    card = _card(row)
    card["store"] = {k: v for k, v in card["store"].items() if k != key}
    await _set_card(row, card)

    result = await _run_import(row)

    assert result.status == "error", result
    assert "cannot tell what was approved" in _message(result)
    assert handoffs.unwrapped == []


async def test_an_import_card_without_the_store_block_does_not_run(
    monkeypatch: pytest.MonkeyPatch, handoffs: _Handoffs
) -> None:
    install_fake_client(monkeypatch, secret={})
    row = await _ask("secret.handoff.import", _IMPORT)
    card = _card(row)
    del card["store"]
    await _set_card(row, card)

    result = await _run_import(row)

    assert result.status == "error", result
    assert "cannot tell what was approved" in _message(result)
    assert handoffs.unwrapped == []


async def test_the_agent_view_of_an_import_request_has_no_store_card() -> None:
    row = await _ask("secret.handoff.import", _IMPORT)
    assert "store" in _card(row)

    shown = proposed_effect_for_agent(
        "secret.handoff.import",
        dict(row.proposed_effect),
        params=dict(row.params or {}),
        connector_id="secret-broker-1.x",
        tenant=str(_TENANT),
    )

    assert shown is not None
    assert "store" not in shown["preview"]
    assert shown["preview"]["store_target"] == _STORE
    assert _STORE_HOST not in json.dumps(shown)


async def test_a_store_name_that_is_not_a_vault_target_gets_no_card(
    monkeypatch: pytest.MonkeyPatch, handoffs: _Handoffs
) -> None:
    install_fake_client(monkeypatch, secret={})
    params = {**_IMPORT, "store": "kc-b"}
    row = await _ask("secret.handoff.import", params)

    assert "store" not in _card(row)
    request = await _approve(row.id, _ADMIN)
    result = await resume_dispatch_after_approval(operator=_ADMIN, request=request, params=params)

    assert result.status == "error", result
    assert handoffs.unwrapped == []


async def test_a_store_name_of_another_tenant_gets_no_card_and_does_not_run(
    monkeypatch: pytest.MonkeyPatch, handoffs: _Handoffs
) -> None:
    """The second tenant has the store name; this tenant does not."""
    install_fake_client(monkeypatch, secret={})
    await _seed("other-vault", product="vault", host=_STORE_HOST_2, port=8200, tenant=_OTHER_TENANT)
    params = {**_IMPORT, "store": "other-vault"}
    row = await _ask("secret.handoff.import", params)

    assert "store" not in _card(row)
    request = await _approve(row.id, _ADMIN)
    result = await resume_dispatch_after_approval(operator=_ADMIN, request=request, params=params)

    assert result.status == "error", result
    assert handoffs.unwrapped == []


async def test_the_agent_preview_of_an_import_looks_up_no_store() -> None:
    """No view of the targets is bound here, so any target read would raise."""
    ctx = PreviewContext(
        descriptor=None,
        connector_instance=None,
        operator=_REQUESTER,
        target=None,
        params=_IMPORT,
        agent_preview=True,
    )

    preview = await build_secret_handoff_import_preview(ctx)

    assert preview is not None
    assert "store" not in preview
    assert preview["store_target"] == _STORE
