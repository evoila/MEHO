# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Keycloak account writes: client roles, user details, one stored credential.

Drives ``keycloak.role_mapping.client.assign``, ``keycloak.role_mapping.client.remove``,
``keycloak.user.update`` and ``keycloak.user.credential.delete`` through the real
dispatch stack against a respx-mocked Keycloak Admin REST API. No running
Keycloak and no Vault: the admin-credential loader is a stub and the connector
instance is preseeded into the dispatcher's cache.

What is proven:

* each op registers with the right risk level, needs approval and shows as a
  plain write on the broadcast feed;
* a client role call reads the client and every role first, so an unknown
  client or role is an error and nothing is sent;
* ``keycloak.user.update`` changes only the fields that were sent, and says
  which field Keycloak did not change (the user name when the realm does not
  allow it);
* ``keycloak.user.credential.delete`` removes only the matching credentials and
  lists the type and date of the removed and the remaining ones;
* a recorded credential list that holds ``secretData`` and ``credentialData``
  never reaches a result, an approval card or an audit row.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.broadcast.events import classify_op
from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.connectors.keycloak.ops_write import WRITE_OPS
from meho_backplane.connectors.keycloak.ops_write_account_preview import _credential_warning
from meho_backplane.connectors.keycloak.ops_write_grant import CREDENTIALS_CHANGED
from meho_backplane.connectors.keycloak.ops_write_platform_reach import REASON_KEYS
from meho_backplane.connectors.keycloak.session import (
    KeycloakAdminCredentials,
    KeycloakClientCredentials,
    KeycloakTargetLike,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
from meho_backplane.operations.approval_queue import (
    ApprovalRoleFloorError,
    RightsChangeApprovalError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.resolver import resolve_target
from tests._keycloak_access_guard_helpers import platform_admins_not_counted

#: Writes in MEHO's login realm count the platform admins; these tests are about other checks.
pytestmark = pytest.mark.usefixtures(platform_admins_not_counted.__name__)


_CONNECTOR_ID = "keycloak-admin-26.x"
_TARGET_NAME = "kc-account-e2e"
_KC_HOST = "keycloak-account-e2e.test.invalid"
_KC_BASE_URL = f"https://{_KC_HOST}"
_REALM = "meho"
_ADMIN_REALM = "master"
_USER_UUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
_CLIENT_UUID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000005675")
_USER_PATH = f"/admin/realms/{_REALM}/users/{_USER_UUID}"
_MAPPING_PATH = f"{_USER_PATH}/role-mappings/clients/{_CLIENT_UUID}"
_CREDENTIALS_PATH = f"{_USER_PATH}/credentials"

#: Values that sit in the recorded credential list and must never come out.
_SECRET_DATA = '{"value":"hash-of-sentinel-7f3a","salt":"salt-sentinel-9c1d"}'
_CREDENTIAL_DATA = '{"hashIterations":27500,"algorithm":"seed-sentinel-5b2e"}'
_SENTINELS = ("hash-of-sentinel-7f3a", "salt-sentinel-9c1d", "seed-sentinel-5b2e")

_ROLE_ADMIN = {"id": "role-1", "name": "realm-admin", "containerId": _CLIENT_UUID}
_ROLE_VIEW = {"id": "role-2", "name": "view-users", "containerId": _CLIENT_UUID}


def _operator(sub: str = "kc-account-requester") -> Operator:
    return Operator(
        sub=sub,
        name="Keycloak Account Test Operator",
        email=None,
        raw_jwt="<kc-account-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


def _creds_loader(_target: KeycloakTargetLike, _operator: Operator) -> Any:
    async def _load() -> KeycloakAdminCredentials:
        return KeycloakClientCredentials(client_id="meho-admin", client_secret="stub-secret")

    return _load()


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()


@pytest.fixture
async def kc() -> AsyncIterator[KeycloakConnector]:
    set_default_reducer(PassThroughReducer())
    await KeycloakConnector.register_operations()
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
                secret_ref="keycloak/admin",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={"managed_realm": _REALM, "admin_realm": _ADMIN_REALM},
                fingerprint={"version": "26.3.3"},
                notes="seeded by test_connectors_keycloak_account_writes",
            )
        )
        await session.commit()
    connector = KeycloakConnector(credentials_loader=_creds_loader)
    _CONNECTOR_INSTANCE_CACHE[KeycloakConnector] = connector
    yield connector
    await connector.aclose()


async def _run(op_id: str, params: dict[str, Any]) -> dict[str, Any]:
    """Run an op as an already-approved call (the handler path)."""
    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _TENANT_ID, _TARGET_NAME)
    result = await dispatch(
        operator=_operator(),
        connector_id=_CONNECTOR_ID,
        op_id=op_id,
        target=target,
        params=params,
        _approved=True,
    )
    dumped: dict[str, Any] = result.model_dump(mode="json")
    return dumped


#: A read that keeps failing: the connector retries a GET four times.
_FAILING_READS = [httpx.Response(500, json={}) for _ in range(4)]


def _mount_token(mock: respx.MockRouter) -> None:
    """Mount the admin token and the user read of the shared user check.

    A test that mounts its own user read replaces this one (same route).
    """
    mock.post(f"/realms/{_ADMIN_REALM}/protocol/openid-connect/token").respond(
        200, json={"access_token": "kc-admin-token", "expires_in": 300}
    )
    mock.get(_USER_PATH).respond(200, json={"id": _USER_UUID, "username": "jane.example"})


def _mount_client_and_roles(
    mock: respx.MockRouter, roles: tuple[dict[str, Any], ...] = (_ROLE_ADMIN,)
) -> None:
    mock.get(f"/admin/realms/{_REALM}/clients").respond(
        200, json=[{"id": _CLIENT_UUID, "clientId": "realm-management"}]
    )
    for role in roles:
        mock.get(f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/roles/{role['name']}").respond(
            200, json=role
        )


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

_EXPECTED = {
    "keycloak.role_mapping.client.assign": "dangerous",
    "keycloak.role_mapping.client.remove": "dangerous",
    "keycloak.user.update": "dangerous",
    "keycloak.user.credential.delete": "dangerous",
}


@pytest.mark.parametrize(("op_id", "safety"), sorted(_EXPECTED.items()))
async def test_registers_with_approval_and_plain_write_class(
    kc: KeycloakConnector, op_id: str, safety: str
) -> None:
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
            )
        ).scalar_one()
    assert row.safety_level == safety
    assert row.requires_approval is True
    assert classify_op(op_id) == "write"
    (op,) = [op for op in WRITE_OPS if op.op_id == op_id]
    assert op.group_key == "account_write"


# ---------------------------------------------------------------------------
# Client roles
# ---------------------------------------------------------------------------


async def test_assign_sends_the_role_representations_and_reads_back(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_client_and_roles(mock, (_ROLE_ADMIN, _ROLE_VIEW))
        mock.get(f"/admin/realms/{_REALM}/users").respond(
            200, json=[{"id": _USER_UUID, "username": "jane.example"}]
        )
        post = mock.post(_MAPPING_PATH).respond(204)
        mock.get(_MAPPING_PATH).respond(200, json=[_ROLE_ADMIN, _ROLE_VIEW])
        result = await _run(
            "keycloak.role_mapping.client.assign",
            {
                "username": "jane.example",
                "client_id": "realm-management",
                "roles": ["realm-admin", "view-users", "realm-admin"],
            },
        )
    assert result["status"] == "ok", result
    assert result["result"] == {
        "id": _USER_UUID,
        "username": "jane.example",
        "client_id": "realm-management",
        "roles": ["realm-admin", "view-users"],
        "read_back_checked": True,
        "not_applied": [],
    }
    assert json.loads(post.calls.last.request.content) == [_ROLE_ADMIN, _ROLE_VIEW]


async def test_remove_sends_a_delete_with_the_roles_and_checks_they_are_gone(
    kc: KeycloakConnector,
) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_client_and_roles(mock)
        delete = mock.delete(_MAPPING_PATH).respond(204)
        mock.get(_MAPPING_PATH).respond(200, json=[_ROLE_VIEW])
        result = await _run(
            "keycloak.role_mapping.client.remove",
            {"id": _USER_UUID, "client_id": "realm-management", "roles": ["realm-admin"]},
        )
    assert result["status"] == "ok", result
    assert result["result"]["not_applied"] == []
    assert json.loads(delete.calls.last.request.content) == [_ROLE_ADMIN]


async def test_remove_reports_a_role_that_is_still_held(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_client_and_roles(mock)
        mock.delete(_MAPPING_PATH).respond(204)
        mock.get(_MAPPING_PATH).respond(200, json=[_ROLE_ADMIN])
        result = await _run(
            "keycloak.role_mapping.client.remove",
            {"id": _USER_UUID, "client_id": "realm-management", "roles": ["realm-admin"]},
        )
    assert result["status"] == "ok", result
    assert result["result"]["not_applied"] == ["realm-admin"]


async def test_a_failed_read_back_is_unknown_not_done(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_client_and_roles(mock)
        post = mock.post(_MAPPING_PATH).respond(204)
        mock.get(_MAPPING_PATH).respond(500, json={"error": "boom"})
        result = await _run(
            "keycloak.role_mapping.client.assign",
            {"id": _USER_UUID, "client_id": "realm-management", "roles": ["realm-admin"]},
        )
    assert post.call_count == 1
    assert result["status"] == "ok", result
    assert result["result"]["read_back_checked"] is False
    assert result["result"]["not_applied"] is None


async def test_unknown_client_is_an_error_and_nothing_is_sent(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(f"/admin/realms/{_REALM}/clients").respond(200, json=[])
        post = mock.post(_MAPPING_PATH).respond(204)
        result = await _run(
            "keycloak.role_mapping.client.assign",
            {"id": _USER_UUID, "client_id": "no-such-client", "roles": ["realm-admin"]},
        )
    assert result["status"] != "ok"
    assert "KeycloakClientNotFoundError" in str(result)
    assert not post.called


async def test_one_unknown_role_stops_everything_before_a_write(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_client_and_roles(mock)
        mock.get(f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/roles/no-such-role").respond(
            404, json={"error": "Could not find role"}
        )
        post = mock.post(_MAPPING_PATH).respond(204)
        result = await _run(
            "keycloak.role_mapping.client.assign",
            {
                "id": _USER_UUID,
                "client_id": "realm-management",
                "roles": ["realm-admin", "no-such-role"],
            },
        )
    assert result["status"] != "ok"
    assert "KeycloakRoleNotFoundError" in str(result)
    assert not post.called


async def test_a_role_answer_with_another_name_is_an_error(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(f"/admin/realms/{_REALM}/clients").respond(
            200, json=[{"id": _CLIENT_UUID, "clientId": "realm-management"}]
        )
        mock.get(f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/roles/realm-admin").respond(
            200, json=_ROLE_VIEW
        )
        post = mock.post(_MAPPING_PATH).respond(204)
        result = await _run(
            "keycloak.role_mapping.client.assign",
            {"id": _USER_UUID, "client_id": "realm-management", "roles": ["realm-admin"]},
        )
    assert result["status"] != "ok"
    assert not post.called


async def test_a_role_name_with_a_slash_stays_one_path_segment(kc: KeycloakConnector) -> None:
    role = {"id": "role-3", "name": "a/../b", "containerId": _CLIENT_UUID}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(f"/admin/realms/{_REALM}/clients").respond(
            200, json=[{"id": _CLIENT_UUID, "clientId": "realm-management"}]
        )
        read = mock.get(
            url__regex=rf"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/roles/.*"
        ).respond(200, json=role)
        mock.post(_MAPPING_PATH).respond(204)
        mock.get(_MAPPING_PATH).respond(200, json=[role])
        result = await _run(
            "keycloak.role_mapping.client.assign",
            {"id": _USER_UUID, "client_id": "realm-management", "roles": ["a/../b"]},
        )
    assert result["status"] == "ok", result
    assert read.calls.last.request.url.raw_path.endswith(b"/roles/a%2F%2E%2E%2Fb")


async def test_a_missing_user_on_write_is_not_found(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_client_and_roles(mock)
        mock.post(_MAPPING_PATH).respond(404, json={"error": "User not found"})
        result = await _run(
            "keycloak.role_mapping.client.assign",
            {"id": _USER_UUID, "client_id": "realm-management", "roles": ["realm-admin"]},
        )
    assert result["status"] != "ok"
    assert "KeycloakUserNotFoundError" in str(result)


@pytest.mark.parametrize(
    "params",
    [
        {"client_id": "realm-management", "roles": ["realm-admin"]},
        {"id": _USER_UUID, "roles": ["realm-admin"]},
        {"id": _USER_UUID, "client_id": "realm-management", "roles": []},
        {"id": _USER_UUID, "client_id": "realm-management", "roles": ["  "]},
    ],
)
async def test_client_role_params_are_checked(
    kc: KeycloakConnector, params: dict[str, Any]
) -> None:
    result = await _run("keycloak.role_mapping.client.assign", params)
    assert result["status"] != "ok"


async def test_assign_waits_for_approval_and_names_the_user_for_the_grant_check(
    kc: KeycloakConnector,
) -> None:
    requester = _operator("kc-account-requester")
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(f"/admin/realms/{_REALM}/users").respond(
            200, json=[{"id": _USER_UUID, "username": "jane.example"}]
        )
        post = mock.post(_MAPPING_PATH).respond(204)
        call = await call_operation(
            requester,
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": "keycloak.role_mapping.client.assign",
                "target": _TARGET_NAME,
                "params": {
                    "username": "jane.example",
                    "client_id": "realm-management",
                    "roles": ["realm-admin"],
                },
            },
        )
    assert call["status"] == "awaiting_approval", call
    assert not post.called
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, uuid.UUID(call["extras"]["approval_request_id"]))
    assert row is not None
    preview = row.proposed_effect["preview"]
    assert preview["roles"] == ["realm-admin"]
    assert preview["client_id"] == "realm-management"
    assert preview["grant"]["user_id"] == _USER_UUID


# ---------------------------------------------------------------------------
# User details
# ---------------------------------------------------------------------------

_USER_BEFORE = {
    "id": _USER_UUID,
    "username": "jane.example",
    "email": "jane@example.com",
    "firstName": "Jane",
    "lastName": "Example",
    "enabled": True,
    "emailVerified": True,
    "attributes": {"team": ["ops"]},
}


async def test_update_changes_only_the_fields_that_were_sent(kc: KeycloakConnector) -> None:
    after = {**_USER_BEFORE, "email": "jane.new@example.com"}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        get = mock.get(_USER_PATH).mock(
            side_effect=[httpx.Response(200, json=_USER_BEFORE), httpx.Response(200, json=after)]
        )
        put = mock.put(_USER_PATH).respond(204)
        result = await _run(
            "keycloak.user.update", {"id": _USER_UUID, "changes": {"email": "jane.new@example.com"}}
        )
    assert result["status"] == "ok", result
    assert result["result"] == {
        "id": _USER_UUID,
        "username": "jane.example",
        "requested_fields": ["email"],
        "applied_fields": ["email"],
        "not_applied": [],
        "unrequested_changes": [],
        "read_back_checked": True,
    }
    assert get.call_count == 2
    assert json.loads(put.calls.last.request.content) == {
        **_USER_BEFORE,
        "email": "jane.new@example.com",
    }


async def test_update_changes_the_user_name_when_the_realm_allows_it(kc: KeycloakConnector) -> None:
    after = {**_USER_BEFORE, "username": "jane.renamed"}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(f"/admin/realms/{_REALM}/users").respond(200, json=[_USER_BEFORE])
        mock.get(_USER_PATH).mock(
            side_effect=[httpx.Response(200, json=_USER_BEFORE), httpx.Response(200, json=after)]
        )
        put = mock.put(_USER_PATH).respond(204)
        result = await _run(
            "keycloak.user.update",
            {"username": "jane.example", "changes": {"username": "Jane.Renamed"}},
        )
    assert result["status"] == "ok", result
    assert result["result"]["applied_fields"] == ["username"]
    assert result["result"]["not_applied"] == []
    assert json.loads(put.calls.last.request.content)["username"] == "Jane.Renamed"


async def test_update_says_the_user_name_did_not_change_and_names_the_realm_setting(
    kc: KeycloakConnector,
) -> None:
    """Keycloak answers 204 but keeps the old name when editUsernameAllowed is off."""
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_USER_PATH).mock(
            side_effect=[
                httpx.Response(200, json=_USER_BEFORE),
                httpx.Response(200, json={**_USER_BEFORE, "firstName": "Janet"}),
            ]
        )
        mock.put(_USER_PATH).respond(204)
        result = await _run(
            "keycloak.user.update",
            {"id": _USER_UUID, "changes": {"username": "jane.renamed", "firstName": "Janet"}},
        )
    assert result["status"] == "ok", result
    body = result["result"]
    assert body["applied_fields"] == ["firstName"]
    (miss,) = body["not_applied"]
    assert miss["field"] == "username"
    assert "editUsernameAllowed" in miss["reason"]


async def test_update_compares_user_name_and_email_without_case(kc: KeycloakConnector) -> None:
    after = {**_USER_BEFORE, "email": "jane.upper@example.com"}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_USER_PATH).mock(
            side_effect=[httpx.Response(200, json=_USER_BEFORE), httpx.Response(200, json=after)]
        )
        mock.put(_USER_PATH).respond(204)
        result = await _run(
            "keycloak.user.update",
            {"id": _USER_UUID, "changes": {"email": "Jane.Upper@Example.com"}},
        )
    assert result["result"]["applied_fields"] == ["email"]


async def test_update_reports_a_field_that_changed_without_being_asked(
    kc: KeycloakConnector,
) -> None:
    after = {**_USER_BEFORE, "email": "jane.new@example.com", "enabled": False}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_USER_PATH).mock(
            side_effect=[httpx.Response(200, json=_USER_BEFORE), httpx.Response(200, json=after)]
        )
        mock.put(_USER_PATH).respond(204)
        result = await _run(
            "keycloak.user.update", {"id": _USER_UUID, "changes": {"email": "jane.new@example.com"}}
        )
    assert result["result"]["unrequested_changes"] == ["enabled"]


async def test_update_with_a_failed_read_back_is_unknown_not_done(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_USER_PATH).mock(
            side_effect=[httpx.Response(200, json=_USER_BEFORE), *_FAILING_READS]
        )
        put = mock.put(_USER_PATH).respond(204)
        result = await _run(
            "keycloak.user.update", {"id": _USER_UUID, "changes": {"email": "a@b.c"}}
        )
    assert put.call_count == 1
    assert result["status"] == "ok", result
    assert result["result"]["read_back_checked"] is False
    assert result["result"]["applied_fields"] is None
    assert result["result"]["not_applied"] is None


async def test_update_of_a_missing_user_is_not_found_and_nothing_is_written(
    kc: KeycloakConnector,
) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_USER_PATH).respond(404, json={"error": "User not found"})
        put = mock.put(_USER_PATH).respond(204)
        result = await _run(
            "keycloak.user.update", {"id": _USER_UUID, "changes": {"email": "a@b.c"}}
        )
    assert result["status"] != "ok"
    assert "KeycloakUserNotFoundError" in str(result)
    assert not put.called


@pytest.mark.parametrize(
    "params",
    [
        {"id": _USER_UUID},
        {"id": _USER_UUID, "changes": {}},
        {"id": _USER_UUID, "changes": {"enabled": False}},
        {"id": _USER_UUID, "changes": {"email": None}},
        {"id": _USER_UUID, "changes": {"username": "  "}},
        {"changes": {"email": "a@b.c"}},
    ],
)
async def test_update_params_are_checked(kc: KeycloakConnector, params: dict[str, Any]) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        put = mock.put(_USER_PATH).respond(204)
        result = await _run("keycloak.user.update", params)
    assert result["status"] != "ok"
    assert not put.called


# ---------------------------------------------------------------------------
# One stored credential
# ---------------------------------------------------------------------------

_CREDENTIALS = [
    {
        "id": "cred-pw",
        "type": "password",
        "userLabel": "My password",
        "createdDate": 1700000000000,
        "secretData": _SECRET_DATA,
        "credentialData": _CREDENTIAL_DATA,
    },
    {
        "id": "cred-otp-1",
        "type": "otp",
        "userLabel": "Old phone",
        "createdDate": 1700000001000,
        "secretData": _SECRET_DATA,
        "credentialData": _CREDENTIAL_DATA,
    },
    {
        "id": "cred-otp-2",
        "type": "otp",
        "createdDate": 1700000002000,
        "secretData": _SECRET_DATA,
        "credentialData": _CREDENTIAL_DATA,
    },
    {
        "id": "cred-key",
        "type": "webauthn-passwordless",
        "userLabel": "Hardware key",
        "createdDate": 1700000003000,
        "secretData": _SECRET_DATA,
        "credentialData": _CREDENTIAL_DATA,
    },
]


def _clean(*ids: str) -> list[dict[str, Any]]:
    keep = ("id", "type", "userLabel", "createdDate")
    return [{k: c[k] for k in keep if k in c} for c in _CREDENTIALS if c["id"] in ids]


def _mount_user_lookup(mock: respx.MockRouter) -> None:
    """The user name lookup, and a user with no platform admin rights."""
    mock.get(f"/admin/realms/{_REALM}/users").respond(
        200, json=[{"id": _USER_UUID, "username": "jane.example"}]
    )
    mock.get(_USER_PATH).respond(200, json={"id": _USER_UUID, "username": "jane.example"})
    mock.get(f"{_USER_PATH}/groups").respond(200, json=[])


async def test_delete_by_type_removes_every_match_and_lists_removed_and_remaining(
    kc: KeycloakConnector,
) -> None:
    remaining = [c for c in _CREDENTIALS if c["type"] != "otp"]
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_user_lookup(mock)
        mock.get(_CREDENTIALS_PATH).mock(
            side_effect=[
                httpx.Response(200, json=_CREDENTIALS),
                httpx.Response(200, json=remaining),
            ]
        )
        one = mock.delete(f"{_CREDENTIALS_PATH}/cred-otp-1").respond(204)
        two = mock.delete(f"{_CREDENTIALS_PATH}/cred-otp-2").respond(204)
        other = mock.delete(url__regex=r".*/credentials/cred-(pw|key)$").respond(204)
        result = await _run(
            "keycloak.user.credential.delete",
            {"username": "jane.example", "credential_type": "otp"},
        )
    assert result["status"] == "ok", result
    assert result["result"] == {
        "id": _USER_UUID,
        "username": "jane.example",
        "removed": _clean("cred-otp-1", "cred-otp-2"),
        "remaining": _clean("cred-pw", "cred-key"),
        "read_back_checked": True,
    }
    assert one.call_count == 1
    assert two.call_count == 1
    assert not other.called


async def test_delete_by_id_removes_only_that_credential(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_CREDENTIALS_PATH).mock(
            side_effect=[
                httpx.Response(200, json=_CREDENTIALS),
                httpx.Response(200, json=[c for c in _CREDENTIALS if c["id"] != "cred-key"]),
            ]
        )
        key = mock.delete(f"{_CREDENTIALS_PATH}/cred-key").respond(204)
        other = mock.delete(url__regex=r".*/credentials/cred-(pw|otp-1|otp-2)$").respond(204)
        result = await _run(
            "keycloak.user.credential.delete", {"id": _USER_UUID, "credential_id": "cred-key"}
        )
    assert result["status"] == "ok", result
    assert result["result"]["removed"] == _clean("cred-key")
    assert [c["id"] for c in result["result"]["remaining"]] == [
        "cred-pw",
        "cred-otp-1",
        "cred-otp-2",
    ]
    assert key.call_count == 1
    assert not other.called


async def test_a_credential_id_with_a_slash_reaches_keycloak_encoded_once(
    kc: KeycloakConnector,
) -> None:
    odd = {**_CREDENTIALS[0], "id": "cred/../pw"}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_CREDENTIALS_PATH).mock(
            side_effect=[httpx.Response(200, json=[odd]), httpx.Response(200, json=[])]
        )
        delete = mock.delete(url__regex=r".*/credentials/.*").respond(204)
        result = await _run(
            "keycloak.user.credential.delete", {"id": _USER_UUID, "credential_id": "cred/../pw"}
        )
    assert result["status"] == "ok", result
    assert delete.call_count == 1
    assert delete.calls.last.request.url.raw_path.endswith(b"/credentials/cred%2F%2E%2E%2Fpw")


async def test_delete_with_no_match_names_the_types_the_user_has_and_deletes_nothing(
    kc: KeycloakConnector,
) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_CREDENTIALS_PATH).respond(200, json=_CREDENTIALS)
        deletes = mock.delete(url__regex=r".*/credentials/.*").respond(204)
        result = await _run(
            "keycloak.user.credential.delete", {"id": _USER_UUID, "credential_type": "recovery"}
        )
    assert result["status"] != "ok"
    text = str(result)
    assert "KeycloakCredentialNotFoundError" in text
    for kind in ("otp", "password", "webauthn-passwordless"):
        assert kind in text
    assert not deletes.called
    for sentinel in _SENTINELS:
        assert sentinel not in text


@pytest.mark.parametrize(
    "params",
    [
        {"id": _USER_UUID},
        {"id": _USER_UUID, "credential_id": "cred-key", "credential_type": "otp"},
        {"credential_type": "otp"},
    ],
)
async def test_delete_params_are_checked(kc: KeycloakConnector, params: dict[str, Any]) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_CREDENTIALS_PATH).respond(200, json=_CREDENTIALS)
        deletes = mock.delete(url__regex=r".*/credentials/.*").respond(204)
        result = await _run("keycloak.user.credential.delete", params)
    assert result["status"] != "ok"
    assert not deletes.called


async def test_delete_of_an_unreadable_list_is_an_error_not_an_empty_list(
    kc: KeycloakConnector,
) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_CREDENTIALS_PATH).respond(200, json={"error": "odd body"})
        deletes = mock.delete(url__regex=r".*/credentials/.*").respond(204)
        result = await _run(
            "keycloak.user.credential.delete", {"id": _USER_UUID, "credential_type": "otp"}
        )
    assert result["status"] != "ok"
    assert not deletes.called


async def test_delete_for_a_missing_user_is_not_found(kc: KeycloakConnector) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_CREDENTIALS_PATH).respond(404, json={"error": "User not found"})
        result = await _run(
            "keycloak.user.credential.delete", {"id": _USER_UUID, "credential_type": "otp"}
        )
    assert result["status"] != "ok"
    assert "KeycloakUserNotFoundError" in str(result)


@pytest.mark.parametrize("status_code", [500, 401])
async def test_a_failed_second_delete_names_the_credential_already_removed(
    kc: KeycloakConnector, status_code: int
) -> None:
    """A 401 is no exception: the connector has no login retry, so the ids must show."""
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_CREDENTIALS_PATH).respond(200, json=_CREDENTIALS)
        mock.delete(f"{_CREDENTIALS_PATH}/cred-otp-1").respond(204)
        mock.delete(f"{_CREDENTIALS_PATH}/cred-otp-2").respond(status_code, json={"error": "boom"})
        result = await _run(
            "keycloak.user.credential.delete", {"id": _USER_UUID, "credential_type": "otp"}
        )
    assert result["status"] != "ok"
    text = str(result)
    assert "KeycloakCredentialDeleteError" in text
    assert "cred-otp-1" in text
    assert f"HTTP {status_code}" in text


async def test_a_failed_read_back_after_the_deletes_is_unknown_not_empty(
    kc: KeycloakConnector,
) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        mock.get(_CREDENTIALS_PATH).mock(
            side_effect=[httpx.Response(200, json=_CREDENTIALS), *_FAILING_READS]
        )
        mock.delete(f"{_CREDENTIALS_PATH}/cred-key").respond(204)
        result = await _run(
            "keycloak.user.credential.delete", {"id": _USER_UUID, "credential_id": "cred-key"}
        )
    assert result["status"] == "ok", result
    assert result["result"]["read_back_checked"] is False
    assert result["result"]["remaining"] is None
    assert result["result"]["removed"] == _clean("cred-key")


async def test_no_secret_data_reaches_a_result_a_card_or_an_audit_row(
    kc: KeycloakConnector,
) -> None:
    """A recorded list with secretData and credentialData never comes out."""
    requester = _operator("kc-account-requester")
    # The change is in MEHO's own login realm, so a tenant admin approves it in the console.
    approver = _operator("kc-account-approver").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN, "platform_admin": True, "web_session": True}
    )
    remaining = [c for c in _CREDENTIALS if c["type"] != "otp"]
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_user_lookup(mock)
        mock.get(_CREDENTIALS_PATH).mock(
            side_effect=[
                httpx.Response(200, json=_CREDENTIALS),  # preview
                httpx.Response(200, json=_CREDENTIALS),  # live card before the run
                httpx.Response(200, json=_CREDENTIALS),  # run
                httpx.Response(200, json=remaining),  # read back
            ]
        )
        mock.delete(url__regex=r".*/credentials/cred-otp-\d$").respond(204)
        call = await call_operation(
            requester,
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": "keycloak.user.credential.delete",
                "target": _TARGET_NAME,
                "params": {"username": "jane.example", "credential_type": "otp"},
            },
        )
        assert call["status"] == "awaiting_approval", call
        request_id = uuid.UUID(call["extras"]["approval_request_id"])
        async with get_sessionmaker()() as session:
            await approve_request(session, request_id, operator=approver, params=None)
            await session.commit()
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            resumed = await resume_dispatch_after_approval(
                operator=approver, request=row, params=None
            )
    assert resumed.status == "ok", resumed

    async with get_sessionmaker()() as session:
        approvals = (await session.execute(select(ApprovalRequest))).scalars().all()
        audits = (await session.execute(select(AuditLog))).scalars().all()
    assert audits, "the dispatch wrote no audit rows"

    def _dump(rows: Any, model: Any) -> str:
        return json.dumps(
            [{c.name: getattr(r, c.name) for c in model.__table__.columns} for r in rows],
            default=str,
        )

    card = next(r for r in approvals if r.id == request_id).proposed_effect["preview"]
    assert card["will_remove"] == _clean("cred-otp-1", "cred-otp-2")
    assert card["will_keep"] == _clean("cred-pw", "cred-key")
    blobs = {
        "the result": resumed.model_dump_json(),
        "the approval rows": _dump(approvals, ApprovalRequest),
        "the audit rows": _dump(audits, AuditLog),
    }
    for label, blob in blobs.items():
        for sentinel in _SENTINELS:
            assert sentinel not in blob, f"secret data appears in {label}"
        assert "secretData" not in blob, f"a secret field name appears in {label}"
        assert "credentialData" not in blob, f"a secret field name appears in {label}"


# ---------------------------------------------------------------------------
# A change of how a login signs in is a change of rights
# ---------------------------------------------------------------------------

_SIGN_IN_CHANGES = {
    "keycloak.user.update": {"username": "jane.example", "changes": {"email": "j@example.com"}},
    "keycloak.user.credential.delete": {"username": "jane.example", "credential_type": "otp"},
}


async def _park_sign_in_change(op_id: str, requester: Operator) -> uuid.UUID:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_user_lookup(mock)
        mock.get(_USER_PATH).respond(200, json=_USER_BEFORE)
        mock.get(_CREDENTIALS_PATH).respond(200, json=_CREDENTIALS)
        mock.get(f"/admin/realms/{_REALM}").respond(200, json={"realm": _REALM})
        call = await call_operation(
            requester,
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": op_id,
                "target": _TARGET_NAME,
                "params": _SIGN_IN_CHANGES[op_id],
            },
        )
    assert call["status"] == "awaiting_approval", call
    return uuid.UUID(call["extras"]["approval_request_id"])


async def _approve_as(request_id: uuid.UUID, approver: Operator) -> None:
    """*approver* approves with a click in the web console."""
    console = approver.model_copy(update={"web_session": True})
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=console, params=None)
        await session.commit()


@pytest.mark.parametrize("op_id", sorted(_SIGN_IN_CHANGES))
async def test_a_sign_in_change_card_names_the_user_for_the_grant_check(
    kc: KeycloakConnector, op_id: str
) -> None:
    request_id = await _park_sign_in_change(op_id, _operator())
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    assert row.rights_change is True
    grant = row.proposed_effect["preview"]["grant"]
    assert grant["user_id"] == _USER_UUID
    assert grant["login_realm"] is True


@pytest.mark.parametrize("op_id", sorted(_SIGN_IN_CHANGES))
async def test_an_admin_approves_a_sign_in_change_of_their_own_login(
    kc: KeycloakConnector, op_id: str
) -> None:
    request_id = await _park_sign_in_change(op_id, _operator())
    # In the login realm a platform admin approves a Keycloak write.
    affected = _operator(_USER_UUID).model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN, "platform_admin": True}
    )

    await _approve_as(request_id, affected)

    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None and row.status == "approved"


@pytest.mark.parametrize("op_id", sorted(_SIGN_IN_CHANGES))
async def test_a_self_approver_who_is_not_an_admin_cannot_approve_their_own_sign_in_change(
    kc: KeycloakConnector, op_id: str
) -> None:
    requester = _operator().model_copy(update={"self_approver": True})
    request_id = await _park_sign_in_change(op_id, requester)

    with pytest.raises(RightsChangeApprovalError):
        await _approve_as(request_id, requester)


@pytest.mark.parametrize("op_id", sorted(_SIGN_IN_CHANGES))
async def test_a_sign_in_change_needs_another_admin_not_a_self_approver(
    kc: KeycloakConnector, op_id: str
) -> None:
    request_id = await _park_sign_in_change(op_id, _operator())
    self_approver = _operator("kc-account-approver").model_copy(update={"self_approver": True})

    with pytest.raises(ApprovalRoleFloorError):
        await _approve_as(request_id, self_approver)


# ---------------------------------------------------------------------------
# A realm-management client role needs a platform admin in the login realm
# ---------------------------------------------------------------------------


async def _park_client_role(action: str, client_id: str, requester: Operator) -> uuid.UUID:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_user_lookup(mock)
        call = await call_operation(
            requester,
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": f"keycloak.role_mapping.client.{action}",
                "target": _TARGET_NAME,
                "params": {
                    "username": "jane.example",
                    "client_id": client_id,
                    "roles": ["realm-admin"],
                },
            },
        )
    assert call["status"] == "awaiting_approval", call
    return uuid.UUID(call["extras"]["approval_request_id"])


@pytest.mark.parametrize("client_id", ["realm-management", "Realm-Management"])
async def test_a_realm_management_role_needs_a_platform_admin_in_the_login_realm(
    kc: KeycloakConnector, client_id: str
) -> None:
    request_id = await _park_client_role("assign", client_id, _operator())
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    assert row.proposed_effect["preview"]["grant"]["platform_admin"] is True
    tenant_admin = _operator("kc-account-approver").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN}
    )

    with pytest.raises(ApprovalRoleFloorError) as exc:
        await _approve_as(request_id, tenant_admin)
    assert "platform admin" in exc.value.reason_text

    platform_admin = tenant_admin.model_copy(
        update={"sub": "kc-platform-admin", "platform_admin": True}
    )
    await _approve_as(request_id, platform_admin)


async def test_another_client_role_in_the_login_realm_needs_a_platform_admin(
    kc: KeycloakConnector,
) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_user_lookup(mock)
        mock.get(f"/admin/realms/{_REALM}/clients").respond(
            200, json=[{"id": _CLIENT_UUID, "clientId": "account"}]
        )
        mock.get(f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}").respond(
            200, json={"id": _CLIENT_UUID, "clientId": "account"}
        )
        mock.get(f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/roles/realm-admin").respond(
            200,
            json={
                "id": "ffffffff-0000-0000-0000-000000000001",
                "name": "realm-admin",
                "clientRole": True,
                "containerId": _CLIENT_UUID,
                "composite": False,
            },
        )
        request_id = await _park_client_role("assign", "account", _operator())
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    grant = row.proposed_effect["preview"]["grant"]
    # The role gives nothing; the harmless keys rule still asks for a platform admin.
    assert grant["platform_admin_reason"] == REASON_KEYS
    tenant_admin = _operator("kc-account-approver").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN}
    )
    with pytest.raises(ApprovalRoleFloorError):
        await _approve_as(request_id, tenant_admin)
    await _approve_as(request_id, tenant_admin.model_copy(update={"platform_admin": True}))


# ---------------------------------------------------------------------------
# The approval cards
# ---------------------------------------------------------------------------


async def test_the_remove_card_says_a_realm_management_role_and_who_still_holds_it(
    kc: KeycloakConnector,
) -> None:
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_user_lookup(mock)
        _mount_client_and_roles(mock)
        holders = mock.get(
            f"/admin/realms/{_REALM}/clients/{_CLIENT_UUID}/roles/realm-admin/users"
        ).respond(200, json=[{"id": _USER_UUID}, {"id": "other-admin"}])
        call = await call_operation(
            _operator(),
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": "keycloak.role_mapping.client.remove",
                "target": _TARGET_NAME,
                "params": {
                    "username": "jane.example",
                    "client_id": "realm-management",
                    "roles": ["realm-admin"],
                },
            },
        )
    assert call["status"] == "awaiting_approval", call
    assert holders.called
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, uuid.UUID(call["extras"]["approval_request_id"]))
    assert row is not None
    card = row.proposed_effect["preview"]
    assert card["holders_after"] == {"realm-admin": 1}
    assert "realm-management" in card["warning"]
    assert "realm-admin: 1" in card["warning"]


async def test_the_remove_card_of_another_client_has_no_warning(kc: KeycloakConnector) -> None:
    request_id = await _park_client_role("remove", "account", _operator())
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    assert "warning" not in row.proposed_effect["preview"]


async def test_the_update_card_shows_the_current_user_name_and_email(
    kc: KeycloakConnector,
) -> None:
    request_id = await _park_sign_in_change("keycloak.user.update", _operator())
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    card = row.proposed_effect["preview"]
    assert card["current"] == {
        "username": _USER_BEFORE["username"],
        "email": _USER_BEFORE["email"],
    }
    assert card["changes"] == {"email": "j@example.com"}


@pytest.mark.parametrize(
    ("kept_ids", "expected"),
    [
        ((), "no stored credential at all"),
        (("cred-pw",), "no second factor"),
        (("cred-pw", "cred-key"), None),
    ],
)
def test_the_credential_card_says_when_the_user_is_left_without_a_factor(
    kept_ids: tuple[str, ...], expected: str | None
) -> None:
    warning = _credential_warning(_clean(*(c["id"] for c in _CREDENTIALS)), _clean(*kept_ids))
    if expected is None:
        assert warning is None
    else:
        assert warning is not None and expected in warning


async def test_a_credential_delete_does_not_run_when_the_credentials_changed(
    kc: KeycloakConnector,
) -> None:
    """Parked by type; a new credential of that type appears; the approved run is refused."""
    approver = _operator("kc-account-approver").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN, "platform_admin": True, "web_session": True}
    )
    new_otp = {**_CREDENTIALS[1], "id": "cred-otp-3", "userLabel": "New phone"}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_user_lookup(mock)
        mock.get(_CREDENTIALS_PATH).mock(
            side_effect=[
                httpx.Response(200, json=_CREDENTIALS),  # preview
                httpx.Response(200, json=[*_CREDENTIALS, new_otp]),  # live card before the run
            ]
        )
        delete = mock.delete(url__regex=r".*/credentials/.*").respond(204)
        call = await call_operation(
            _operator(),
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": "keycloak.user.credential.delete",
                "target": _TARGET_NAME,
                "params": {"username": "jane.example", "credential_type": "otp"},
            },
        )
        assert call["status"] == "awaiting_approval", call
        request_id = uuid.UUID(call["extras"]["approval_request_id"])
        await _approve_as(request_id, approver)
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            resumed = await resume_dispatch_after_approval(
                operator=approver, request=row, params=None
            )

    assert resumed.status == "denied", resumed
    assert resumed.extras["reason"] == CREDENTIALS_CHANGED
    assert not delete.called


async def _approve_and_resume_credential_delete(
    credential_reads: list[list[dict[str, Any]]],
) -> tuple[Any, respx.Route, respx.Route]:
    """Park a delete by type, approve it, run it; Keycloak answers *credential_reads* in order."""
    approver = _operator("kc-account-approver").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN, "platform_admin": True, "web_session": True}
    )
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _mount_token(mock)
        _mount_user_lookup(mock)
        mock.get(_CREDENTIALS_PATH).mock(
            side_effect=[httpx.Response(200, json=rows) for rows in credential_reads]
        )
        otp = mock.delete(url__regex=r".*/credentials/cred-otp-(1|2)$").respond(204)
        other = mock.delete(url__regex=r".*/credentials/cred-(pw|key|otp-3)$").respond(204)
        call = await call_operation(
            _operator(),
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": "keycloak.user.credential.delete",
                "target": _TARGET_NAME,
                "params": {"username": "jane.example", "credential_type": "otp"},
            },
        )
        assert call["status"] == "awaiting_approval", call
        request_id = uuid.UUID(call["extras"]["approval_request_id"])
        await _approve_as(request_id, approver)
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            resumed = await resume_dispatch_after_approval(
                operator=approver, request=row, params=None
            )
    return resumed, otp, other


async def test_an_approved_credential_delete_removes_the_credentials_on_the_card(
    kc: KeycloakConnector,
) -> None:
    kept = [c for c in _CREDENTIALS if c["type"] != "otp"]
    # Reads: the card, the check before the run, the handler, the read back.
    resumed, otp, other = await _approve_and_resume_credential_delete(
        [_CREDENTIALS, _CREDENTIALS, _CREDENTIALS, kept]
    )
    assert resumed.status == "ok", resumed
    assert otp.call_count == 2
    assert not other.called


async def test_an_approved_credential_delete_stops_when_the_list_changes_after_the_check(
    kc: KeycloakConnector,
) -> None:
    """A new credential appears between the check before the run and the handler's own read."""
    new_otp = {**_CREDENTIALS[1], "id": "cred-otp-3", "userLabel": "New phone"}
    resumed, otp, other = await _approve_and_resume_credential_delete(
        [_CREDENTIALS, _CREDENTIALS, [*_CREDENTIALS, new_otp]]
    )
    assert resumed.status != "ok", resumed
    assert "KeycloakCredentialsChangedError" in str(resumed)
    assert not otp.called
    assert not other.called


# ---------------------------------------------------------------------------
# A realm that is not MEHO's own sign-in realm
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("op_id", sorted(_SIGN_IN_CHANGES))
async def test_outside_the_login_realm_a_self_approver_cannot_approve_their_own_change(
    kc: KeycloakConnector, op_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A change of rights in every realm: only an admin approves it."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/another-login")
    get_settings.cache_clear()
    requester = _operator().model_copy(update={"self_approver": True})
    request_id = await _park_sign_in_change(op_id, requester)
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    assert row.rights_change
    assert row.proposed_effect["preview"]["grant"]["login_realm"] is False

    with pytest.raises((RightsChangeApprovalError, ApprovalRoleFloorError)):
        await _approve_as(request_id, requester)


@pytest.mark.parametrize("op_id", sorted(_SIGN_IN_CHANGES))
async def test_outside_the_login_realm_another_admin_approves_the_change(
    kc: KeycloakConnector, op_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/another-login")
    get_settings.cache_clear()
    request_id = await _park_sign_in_change(op_id, _operator())
    admin = _operator("kc-account-admin").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN}
    )

    await _approve_as(request_id, admin)

    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
    assert row is not None
    assert row.status == "approved"
