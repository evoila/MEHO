# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An admin's change of rights in the web console waits like every other call.

``keycloak.group.member.add`` goes through the full dispatch stack against
a respx-mocked Keycloak Admin REST API:

* an admin in the web console (a tenant admin outside MEHO's own login
  realm, a platform admin in it), with a fresh or an old sign-in: the call
  waits for approval, nothing is written, and the request carries the
  rights-change mark;
* the same admin with a token, an operator in the console, an agent, and a
  hosted agent run: the call waits too.

The gate also makes the call wait for a change of rights that reads, writes
or makes a credential, for one whose params carry a credential (a client
secret, a user's credentials, a password), and for one with the "always
wait" mark.

Fixture values are made up.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
import respx
from sqlalchemy import select

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.connectors.keycloak.ops_write_grant import GRANT_OPS
from meho_backplane.connectors.keycloak.rights_changes import RIGHTS_CHANGE_OPS
from meho_backplane.connectors.keycloak.session import (
    KeycloakAdminCredentials,
    KeycloakClientCredentials,
    KeycloakTargetLike,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.operations.rights_change_console import params_write_credential
from meho_backplane.policy.shadow import asked_of
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.resolver import resolve_target
from tests._agent_grants import give_read_everything

_CONNECTOR_ID = "keycloak-admin-26.x"
_TARGET_NAME = "keycloak-console-rights"
_KC_HOST = "keycloak-console-rights.test.invalid"
_KC_BASE_URL = f"https://{_KC_HOST}"
_REALM = "meho"
_ADD = "keycloak.group.member.add"
_GROUP_UUID = "77777777-7777-7777-7777-777777777777"
_USER_UUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000000c7")
_LOGIN_REALMS = "meho_backplane.connectors.keycloak.ops_write_grant._backplane_login_realms"
_PARAMS: dict[str, Any] = {"group_id": _GROUP_UUID, "user_id": _USER_UUID}
_APPROVAL_OPERATOR = "meho_backplane.ui.routes.approvals.sign_in.approval_operator"


#: Two days: older than every sign-in limit of a console approve.
_OLD_SIGN_IN_AGE = 2 * 24 * 3600


def _person(
    *,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    web: bool = True,
    platform_admin: bool = False,
    kind: PrincipalKind = PrincipalKind.USER,
    sign_in_age: int = 5,
) -> Operator:
    return Operator(
        sub="console-rights-admin",
        raw_jwt="<console-rights-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=role,
        principal_kind=kind,
        platform_admin=platform_admin,
        web_session=web,
        acr="1",
        auth_time=int(time.time()) - sign_in_age,
    )


def _stub_loader(_target: KeycloakTargetLike, _operator: Operator) -> Any:
    async def _load() -> KeycloakAdminCredentials:
        return KeycloakClientCredentials(client_id="meho-admin", client_secret="stub-secret")

    return _load()


async def _seed_keycloak_target() -> None:
    async with get_sessionmaker()() as session:
        session.add(
            TargetORM(
                tenant_id=_TENANT_ID,
                name=_TARGET_NAME,
                aliases=[],
                product="keycloak",
                host=_KC_HOST,
                port=443,
                fqdn=None,
                secret_ref="example-site/keycloak/admin",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={"managed_realm": _REALM},
                fingerprint={"version": "26.0.5"},
                notes="seeded by test_rights_change_console_run",
            )
        )
        await session.commit()


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    from meho_backplane.settings import get_settings

    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "observe")
    monkeypatch.setattr(_LOGIN_REALMS, lambda: {_REALM})
    get_settings.cache_clear()
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
async def _agents_have_a_grant(_required_settings_env: None) -> None:
    """The agents of these tests have a grant: an agent with no grant is refused."""
    await give_read_everything(_TENANT_ID, "console-rights-admin", "agent:helper")


@pytest.fixture
async def keycloak() -> AsyncIterator[KeycloakConnector]:
    set_default_reducer(PassThroughReducer())
    await KeycloakConnector.register_operations()
    await _seed_keycloak_target()
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    instance = KeycloakConnector(credentials_loader=_stub_loader)
    _CONNECTOR_INSTANCE_CACHE[KeycloakConnector] = instance
    yield instance
    await instance.aclose()


def _mount(mock: respx.MockRouter, *, group: dict[str, Any] | None) -> respx.Route:
    """Keycloak answers; *group* is the group read, ``None`` for a failed read. Returns the PUT."""
    mock.post("/realms/master/protocol/openid-connect/token").respond(
        200, json={"access_token": "kc-admin-token-console", "expires_in": 300}
    )
    mock.get(f"/admin/realms/{_REALM}").respond(200, json={"realm": _REALM})
    group_path = f"/admin/realms/{_REALM}/groups/{_GROUP_UUID}"
    if group is None:
        mock.get(group_path).respond(500, json={"error": "unknown_error"})
    else:
        mock.get(group_path).respond(200, json={"id": _GROUP_UUID, **group})
    mock.get(f"{group_path}/members").respond(200, json=[])
    mock.get(f"/admin/realms/{_REALM}/users/{_USER_UUID}").respond(
        200, json={"id": _USER_UUID, "username": "operator-a"}
    )
    mock.get(f"/admin/realms/{_REALM}/users/{_USER_UUID}/groups").respond(200, json=[])
    return mock.put(f"/admin/realms/{_REALM}/users/{_USER_UUID}/groups/{_GROUP_UUID}").respond(204)


_PLAIN_GROUP = {"name": "role-tenant", "path": "/role-tenant", "attributes": {}}
_PLATFORM_GROUP = {"name": "MEHO-Platform-Admins", "path": "/MEHO-Platform-Admins"}


async def _add(operator: Operator) -> dict[str, Any]:
    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _TENANT_ID, _TARGET_NAME)
    result = await dispatch(
        operator=operator, connector_id=_CONNECTOR_ID, op_id=_ADD, target=target, params=_PARAMS
    )
    dumped: dict[str, Any] = result.model_dump(mode="json")
    return dumped


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalRequest))).scalars())


async def _run_main_columns() -> list[tuple[str | None, str | None]]:
    """``policy_decision`` and ``policy_rule`` of the audit rows of a console run."""
    async with get_sessionmaker()() as session:
        rows = (
            await session.execute(
                select(AuditLog.payload, AuditLog.policy_decision, AuditLog.policy_rule)
            )
        ).all()
    return [
        (decision, rule)
        for payload, decision, rule in rows
        if payload.get("rights_change_run") is not None
    ]


async def _run_rows() -> list[dict[str, Any]]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog.payload))).scalars().all()
    return [dict(row) for row in rows if row.get("rights_change_run") is not None]


# -- an admin in the web console waits ------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operator", "login_realm", "group"),
    [
        (_person(), False, _PLAIN_GROUP),
        (_person(platform_admin=True), True, _PLAIN_GROUP),
        (_person(platform_admin=True), True, _PLATFORM_GROUP),
        (_person(platform_admin=True, sign_in_age=_OLD_SIGN_IN_AGE), True, _PLAIN_GROUP),
    ],
    ids=[
        "tenant-admin-outside-the-login-realm",
        "platform-admin-in-the-login-realm",
        "platform-admin-group",
        "platform-admin-with-an-old-sign-in",
    ],
)
async def test_an_admin_s_own_change_in_the_console_waits_for_approval(
    keycloak: KeycloakConnector,
    monkeypatch: pytest.MonkeyPatch,
    operator: Operator,
    login_realm: bool,
    group: dict[str, Any],
) -> None:
    if not login_realm:
        monkeypatch.setattr(_LOGIN_REALMS, lambda: {"another-login-realm"})
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        put = _mount(mock, group=group)
        result = await _add(operator)

    assert result["status"] == "awaiting_approval", result
    assert not put.called
    (request,) = await _requests()
    assert request.rights_change is True
    assert await _run_rows() == []


# -- waits ----------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "operator",
    [
        _person(web=False),
        _person(role=TenantRole.OPERATOR),
        _person(kind=PrincipalKind.AGENT, web=False),
    ],
    ids=["admin-with-a-token", "operator-in-the-console", "agent"],
)
async def test_every_other_call_waits(keycloak: KeycloakConnector, operator: Operator) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        put = _mount(mock, group=_PLAIN_GROUP)
        result = await _add(operator)

    assert result["status"] == "awaiting_approval", result
    assert not put.called
    (request,) = await _requests()
    assert request.rights_change is True
    assert await _run_rows() == []


@pytest.mark.asyncio
async def test_a_hosted_agent_run_of_an_admin_waits(keycloak: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        put = _mount(mock, group=_PLAIN_GROUP)
        with actor_delegation("agent:helper"):
            result = await _add(_person())

    assert result["status"] in {"awaiting_approval", "denied"}, result
    assert not put.called
    assert await _run_rows() == []


# -- a tenant admin in the login realm waits for a platform admin ---------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "group",
    [_PLAIN_GROUP, _PLATFORM_GROUP, None],
    ids=["plain-group", "platform-admin-group", "group-that-cannot-be-read"],
)
async def test_a_tenant_admin_s_change_in_the_login_realm_waits(
    keycloak: KeycloakConnector, group: dict[str, Any] | None
) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        put = _mount(mock, group=group)
        result = await _add(_person())

    assert result["status"] == "awaiting_approval", result
    assert not put.called
    (request,) = await _requests()
    assert request.rights_change is True
    assert await _run_rows() == []


def _approval_sign_in(*, acr: str) -> Operator:
    """The person's console approval sign-in, as the session row gives it back."""
    return Operator(
        sub="console-rights-admin",
        raw_jwt="<console-rights-approval-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        azp="meho-web-approve",
        acr=acr,
        auth_time=int(time.time()) - 5,
    )


# -- no card, no run ------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(set(RIGHTS_CHANGE_OPS) - set(GRANT_OPS)))
async def test_a_keycloak_write_that_is_not_a_change_of_one_login_or_group_waits(
    keycloak: KeycloakConnector, op_id: str
) -> None:
    descriptor = await lookup_descriptor(
        tenant_id=_TENANT_ID,
        product="keycloak",
        version="26.x",
        impl_id="keycloak-admin",
        op_id=op_id,
    )
    assert descriptor is not None
    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _TENANT_ID, _TARGET_NAME)

    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount(mock, group=_PLAIN_GROUP)
        verdict, _reason = await policy_gate(
            operator=_person(),
            descriptor=descriptor,
            target=target,
            connector_id=_CONNECTOR_ID,
            params={"realm": _REALM},
        )

    assert verdict.value == "needs-approval"


# -- the gate keeps the wait ----------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "op_id", ["keycloak.user.reset_password", "keycloak.user.create", "keycloak.realm.update"]
)
async def test_a_change_of_rights_that_writes_a_credential_waits(
    keycloak: KeycloakConnector, op_id: str
) -> None:
    descriptor = await lookup_descriptor(
        tenant_id=_TENANT_ID,
        product="keycloak",
        version="26.x",
        impl_id="keycloak-admin",
        op_id=op_id,
    )
    assert descriptor is not None

    verdict, _reason = await policy_gate(
        operator=_person(), descriptor=descriptor, target=None, connector_id=_CONNECTOR_ID
    )

    assert verdict.value == "needs-approval"


@pytest.mark.asyncio
async def test_an_always_wait_change_of_rights_waits_for_an_admin_in_the_console(
    keycloak: KeycloakConnector,
) -> None:
    descriptor = await lookup_descriptor(
        tenant_id=_TENANT_ID,
        product="keycloak",
        version="26.x",
        impl_id="keycloak-admin",
        op_id=_ADD,
    )
    assert descriptor is not None
    descriptor.policy_always_wait = True

    verdict, _reason = await policy_gate(
        operator=_person(), descriptor=descriptor, target=None, connector_id=_CONNECTOR_ID
    )

    assert verdict.value == "needs-approval"


_CLIENT_SECRET = {"representation": {"clientId": "console-client", "secret": "<made-up>"}}
_REALM_WITH_SECRETS = {
    "representation": {
        "realm": "console-new",
        "clients": [{"clientId": "console-client", "secret": "<made-up>"}],
    }
}
_USER_WITH_CREDENTIALS = {"representation": {"credentials": [{"type": "password"}]}}
_IDP_SECRET = {"representation": {"identityProviders": [{"config": {"clientSecret": "<made-up>"}}]}}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "params"),
    [
        ("keycloak.client.update", _CLIENT_SECRET),
        ("keycloak.client.create", _CLIENT_SECRET),
        ("keycloak.realm.create", _REALM_WITH_SECRETS),
        ("keycloak.realm.create", _IDP_SECRET),
        ("keycloak.user.update", _USER_WITH_CREDENTIALS),
    ],
    ids=["client-update", "client-create", "realm-client", "realm-idp", "user"],
)
async def test_a_change_of_rights_whose_params_carry_a_credential_waits(
    keycloak: KeycloakConnector, op_id: str, params: dict[str, Any]
) -> None:
    descriptor = await lookup_descriptor(
        tenant_id=_TENANT_ID,
        product="keycloak",
        version="26.x",
        impl_id="keycloak-admin",
        op_id=op_id,
    )
    assert descriptor is not None

    verdict, _reason = await policy_gate(
        operator=_person(),
        descriptor=descriptor,
        target=None,
        connector_id=_CONNECTOR_ID,
        params=params,
    )

    assert verdict.value == "needs-approval"
    assert params_write_credential(op_id, params) is True
    asked = asked_of(descriptor, connector_id=_CONNECTOR_ID, target=None, params=params)
    assert "credential_waits" in asked.op_class


@pytest.mark.asyncio
async def test_a_client_update_without_a_credential_is_not_a_credential_write(
    keycloak: KeycloakConnector,
) -> None:
    descriptor = await lookup_descriptor(
        tenant_id=_TENANT_ID,
        product="keycloak",
        version="26.x",
        impl_id="keycloak-admin",
        op_id="keycloak.client.update",
    )
    assert descriptor is not None
    params = {"client_id": "console-client", "representation": {"redirectUris": []}}

    assert params_write_credential("keycloak.client.update", params) is False
    asked = asked_of(descriptor, connector_id=_CONNECTOR_ID, target=None, params=params)
    assert "credential_waits" not in asked.op_class


# -- a tenant admin's protocol mapper in the login realm ------------------------

_MAPPER_CREATE = "keycloak.protocol_mapper.create"
_CLIENT_UUID = "cccccccc-cccc-cccc-cccc-cccccccccccc"


@pytest.mark.asyncio
async def test_a_tenant_admin_s_protocol_mapper_in_the_login_realm_writes_nothing(
    keycloak: KeycloakConnector,
) -> None:
    dumped, post = await _create_mapper(_person())

    assert dumped["status"] in {"awaiting_approval", "denied"}, dumped
    assert not post.called
    assert await _run_rows() == []


async def _create_mapper(operator: Operator) -> tuple[dict[str, Any], respx.Route]:
    """Dispatch a protocol mapper create of *operator*; returns the result and the POST."""
    params = {
        "id": _CLIENT_UUID,
        "representation": {
            "name": "tenant-role",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-attribute-mapper",
            "config": {"claim.name": "tenant_role", "user.attribute": "tenant_role"},
        },
    }
    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _TENANT_ID, _TARGET_NAME)
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount(mock, group=_PLAIN_GROUP)
        mock.get(f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}").respond(
            200, json={"id": _CLIENT_UUID, "clientId": "meho-web"}
        )
        mock.get(f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/protocol-mappers/models").respond(
            200, json=[]
        )
        post = mock.post(
            f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/protocol-mappers/models"
        ).respond(201)
        result = await dispatch(
            operator=operator,
            connector_id=_CONNECTOR_ID,
            op_id=_MAPPER_CREATE,
            target=target,
            params=params,
        )
    dumped: dict[str, Any] = result.model_dump(mode="json")
    return dumped, post


@pytest.mark.asyncio
@pytest.mark.parametrize("sign_in_age", [5, _OLD_SIGN_IN_AGE], ids=["fresh-sign-in", "old-sign-in"])
async def test_a_platform_admin_s_protocol_mapper_in_the_login_realm_waits(
    keycloak: KeycloakConnector, sign_in_age: int
) -> None:
    dumped, post = await _create_mapper(_person(platform_admin=True, sign_in_age=sign_in_age))

    assert dumped["status"] == "awaiting_approval", dumped
    assert not post.called
    (request,) = await _requests()
    assert request.rights_change is True
    assert await _run_rows() == []


@pytest.mark.asyncio
async def test_a_tenant_admin_s_protocol_mapper_outside_the_login_realm_waits(
    keycloak: KeycloakConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_LOGIN_REALMS, set)

    dumped, post = await _create_mapper(_person())

    assert dumped["status"] == "awaiting_approval", dumped
    assert not post.called
    assert await _run_rows() == []
