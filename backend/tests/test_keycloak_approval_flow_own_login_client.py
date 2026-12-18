# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``keycloak.authflow.ensure_approval_flow`` keeps MEHO's own sign-in clients working.

The op binds the approval sign-in flow as a client's browser flow.
``keycloak.client.update`` refuses that change on a client MEHO itself signs
in with, so the op refuses it too, unless the client is an approval client
(the client the flow is for). Drives the op through the real dispatch stack
against a respx-mocked Keycloak Admin REST API (made-up names and ids). What
is proven:

* on each of MEHO's own clients but the approval clients, the op is refused
  before approval and when it runs, for a person, an agent login and a
  service login, with and without a standing grant, and nothing is written;
* a client name in other letter case is the same client;
* a realm in another spelling that Keycloak answers as the login realm is
  the login realm; when MEHO cannot read that realm or its settings, the run
  is refused;
* the approval clients, another client, and MEHO's own client in another
  realm wait for approval and pass the check when they run;
* a target of a second tenant on the same login realm is refused the same way;
* the refusal names no client the caller did not name, gives no advice to
  change rights, and says where a realm admin makes the change.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
import respx

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import dispatch
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from meho_backplane.targets.resolver import resolve_target
from tests._agent_grants import give_read_everything
from tests.test_connectors_keycloak_meho_own_login_guard import (  # noqa: F401  (fixtures)
    _ADMIN_CLIENT,
    _CALLERS,
    _OWN_CLIENT_WORDS,
    _OWN_UUID,
    _SPELLED_REALM,
    _WHERE,
    _admin_client_env,
    _call,
    _grant,
    _Keycloak,
    _person,
    _refused_before_approval,
    _refused_on_run,
    _run,
    _writes,
    spelled_target,
)
from tests.test_connectors_keycloak_user_login_guard import (  # noqa: F401  (fixtures)
    _ADMIN_REALM,
    _CONNECTOR_ID,
    _KC_BASE_URL,
    _KC_HOST,
    _LOGIN_REALM,
    _OTHER_REALM,
    _OTHER_REALM_TARGET,
    _TENANT_ID,
    _required_settings_env,
    _reset_module_state,
    _stored_requests,
    kc,
)

_OP = "keycloak.authflow.ensure_approval_flow"
_ACTION = "setting its login flow"
_CODE = "meho_own_client"

#: MEHO's own clients that are not approval clients (default settings and the test's admin client).
_OWN_CLIENTS = [_ADMIN_CLIENT, "meho-backplane", "meho-mcp", "meho-mcp-code"]
_APPROVAL_CLIENTS = ["meho-cli-approve", "meho-web-approve"]

_OTHER_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000003184")
_OTHER_TENANT_TARGET = "kc-approval-flow-second-tenant"


def _api(mock: respx.MockRouter, realm: str, client_id: str) -> _Keycloak:
    """The mocked realm with *client_id* as the stored client; making the flow fails.

    The 500 at the first write of the flow shows a run that passed the check.
    """
    api = _Keycloak(mock, realm)
    api.clients[_OWN_UUID]["clientId"] = client_id
    mock.post(f"/admin/realms/{realm}/authentication/flows").respond(500)
    return api


def _flow_made(realm: str) -> str:
    return f"POST /admin/realms/{realm}/authentication/flows"


def _passed_the_check(result: dict[str, Any], written: list[str], realm: str) -> None:
    assert result["extras"].get("exception_class") != "MehoAccessRefusedError", result
    assert written == [_flow_made(realm)], written


# ---------------------------------------------------------------------------
# Refused on MEHO's own clients
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("client_id", _OWN_CLIENTS)
async def test_the_op_is_refused_on_meho_own_client(
    kc: KeycloakConnector,  # noqa: F811
    client_id: str,
) -> None:
    params = {"client_id": client_id}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _LOGIN_REALM, client_id)
        call = await _call(_OP, params)
        result = await _run(_OP, params)
        written = _writes(mock)
    _refused_before_approval(call, _OWN_CLIENT_WORDS)
    assert _ACTION in call["error"], call["error"]
    _refused_on_run(result, _CODE)
    assert _ACTION in result["extras"]["exception_message"]
    assert await _stored_requests() == []
    assert written == []


@pytest.mark.parametrize("granted", [False, True], ids=["no-grant", "standing-grant"])
@pytest.mark.parametrize("caller_kind", list(_CALLERS))
async def test_every_caller_is_refused_before_approval_and_on_run(
    kc: KeycloakConnector,  # noqa: F811
    caller_kind: str,
    granted: bool,
) -> None:
    caller = _CALLERS[caller_kind]()
    if caller.principal_kind is PrincipalKind.AGENT:
        # An agent with no grant at all is refused before this check runs.
        await give_read_everything(_TENANT_ID, caller.sub)
    if granted:
        await _grant(caller, _OP)
    params = {"client_id": _ADMIN_CLIENT}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _LOGIN_REALM, _ADMIN_CLIENT)
        call = await _call(_OP, params, caller)
        result = await _run(_OP, params, caller)
        written = _writes(mock)
    _refused_before_approval(call, _OWN_CLIENT_WORDS)
    _refused_on_run(result, _CODE)
    assert await _stored_requests() == []
    assert written == []


async def test_a_client_name_in_other_letter_case_is_refused(
    kc: KeycloakConnector,  # noqa: F811
) -> None:
    spelled = "MEHO-Backplane-Admin"
    params = {"client_id": spelled}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _LOGIN_REALM, spelled)
        call = await _call(_OP, params)
        result = await _run(_OP, params)
        written = _writes(mock)
    _refused_before_approval(call, _OWN_CLIENT_WORDS)
    _refused_on_run(result, _CODE)
    assert written == []


async def test_a_realm_in_another_spelling_is_the_login_realm(
    spelled_target: str,  # noqa: F811
) -> None:
    params = {"client_id": _ADMIN_CLIENT}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        api = _api(mock, _SPELLED_REALM, _ADMIN_CLIENT)
        api.realm["realm"] = _LOGIN_REALM
        call = await _call(_OP, params, target=spelled_target)
        result = await _run(_OP, params, target=spelled_target)
        written = _writes(mock)
    _refused_before_approval(call, _OWN_CLIENT_WORDS)
    _refused_on_run(result, _CODE)
    assert written == []


async def test_when_meho_cannot_read_the_realm_the_run_is_refused(
    spelled_target: str,  # noqa: F811
) -> None:
    params = {"client_id": _ADMIN_CLIENT}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        api = _api(mock, _SPELLED_REALM, _ADMIN_CLIENT)
        api.realm_read_fails = True
        call = await _call(_OP, params, target=spelled_target)
        result = await _run(_OP, params, target=spelled_target)
        written = _writes(mock)
    # Before approval a realm MEHO cannot read is left to the run.
    assert call["status"] == "awaiting_approval", call
    _refused_on_run(result, "meho_access_not_checked")
    assert _WHERE in result["extras"]["exception_message"]
    assert written == []


@pytest.mark.parametrize(
    ("broken", "client_id"),
    [("meho_own_client_ids", "event-portal"), ("meho_approval_client_ids", _ADMIN_CLIENT)],
    ids=["own-clients", "approval-clients"],
)
async def test_when_meho_cannot_read_its_settings_the_op_is_refused(
    kc: KeycloakConnector,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    broken: str,
    client_id: str,
) -> None:
    from meho_backplane.connectors.keycloak import ops_meho_own_login_guard

    def _broken() -> frozenset[str]:
        raise RuntimeError("settings cannot be read")

    monkeypatch.setattr(ops_meho_own_login_guard, broken, _broken)
    params = {"client_id": client_id}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _LOGIN_REALM, client_id)
        call = await _call(_OP, params)
        result = await _run(_OP, params)
        written = _writes(mock)
    assert call["status"] == "denied", call
    assert "MEHO could not read its settings" in call["error"], call["error"]
    _refused_on_run(result, "meho_access_not_checked")
    assert written == []


# ---------------------------------------------------------------------------
# Not refused
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "client_id", [*_APPROVAL_CLIENTS, None], ids=[*_APPROVAL_CLIENTS, "default"]
)
async def test_an_approval_client_waits_and_passes_the_check(
    kc: KeycloakConnector,  # noqa: F811
    client_id: str | None,
) -> None:
    params = {} if client_id is None else {"client_id": client_id}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _LOGIN_REALM, client_id or "meho-cli-approve")
        call = await _call(_OP, params)
        result = await _run(_OP, params)
        written = _writes(mock)
    assert call["status"] == "awaiting_approval", call
    _passed_the_check(result, written, _LOGIN_REALM)


async def test_another_client_in_the_login_realm_waits_and_passes_the_check(
    kc: KeycloakConnector,  # noqa: F811
) -> None:
    params = {"client_id": "event-portal"}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _LOGIN_REALM, "event-portal")
        call = await _call(_OP, params)
        result = await _run(_OP, params)
        written = _writes(mock)
    assert call["status"] == "awaiting_approval", call
    _passed_the_check(result, written, _LOGIN_REALM)


async def test_meho_own_client_name_in_another_realm_passes_the_check(
    kc: KeycloakConnector,  # noqa: F811
) -> None:
    params = {"client_id": _ADMIN_CLIENT}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _OTHER_REALM, _ADMIN_CLIENT)
        call = await _call(_OP, params, target=_OTHER_REALM_TARGET)
        result = await _run(_OP, params, target=_OTHER_REALM_TARGET)
        written = _writes(mock)
    assert call["status"] == "awaiting_approval", call
    _passed_the_check(result, written, _OTHER_REALM)


# ---------------------------------------------------------------------------
# A second tenant
# ---------------------------------------------------------------------------


async def _other_tenant_target() -> Any:
    async with get_sessionmaker()() as session:
        session.add(
            TargetORM(
                tenant_id=_OTHER_TENANT_ID,
                name=_OTHER_TENANT_TARGET,
                aliases=[],
                product="keycloak",
                host=_KC_HOST,
                port=443,
                fqdn=None,
                secret_ref="keycloak/admin",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={"managed_realm": _LOGIN_REALM, "admin_realm": _ADMIN_REALM},
                fingerprint={"version": "26.3.3"},
                notes="seeded by test_keycloak_approval_flow_own_login_client",
            )
        )
        await session.commit()
    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            return await resolve_target(session, _OTHER_TENANT_ID, _OTHER_TENANT_TARGET)


def _other_tenant_admin() -> Operator:
    return Operator(
        sub="kc-approval-flow-second-tenant-admin",
        name="Second Tenant Admin",
        email=None,
        raw_jwt="<kc-approval-flow-jwt>",
        tenant_id=_OTHER_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )


async def test_a_second_tenant_on_the_same_login_realm_is_refused(
    kc: KeycloakConnector,  # noqa: F811
) -> None:
    target = await _other_tenant_target()
    caller = _other_tenant_admin()
    params = {"client_id": _ADMIN_CLIENT}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _LOGIN_REALM, _ADMIN_CLIENT)
        call = await call_operation(
            caller,
            {
                "connector_id": _CONNECTOR_ID,
                "op_id": _OP,
                "target": _OTHER_TENANT_TARGET,
                "params": params,
            },
        )
        result = await dispatch(
            operator=caller,
            connector_id=_CONNECTOR_ID,
            op_id=_OP,
            target=target,
            params=params,
            _approved=True,
        )
        written = _writes(mock)
    _refused_before_approval(call, _OWN_CLIENT_WORDS)
    _refused_on_run(result.model_dump(mode="json"), _CODE)
    assert await _stored_requests() == []
    assert written == []


# ---------------------------------------------------------------------------
# The refusal text
# ---------------------------------------------------------------------------


async def test_the_refusal_names_only_the_client_the_caller_named(
    kc: KeycloakConnector,  # noqa: F811
) -> None:
    params = {"client_id": "meho-mcp"}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        _api(mock, _LOGIN_REALM, "meho-mcp")
        call = await _call(_OP, params, _person())
        result = await _run(_OP, params, _person())
    # MEHO shows the first 256 characters of a refusal; where to make the change fits.
    for text in (call["error"], result["extras"]["exception_message"]):
        assert _WHERE in text, text
        for other in (_ADMIN_CLIENT, *_APPROVAL_CLIENTS):
            assert other not in text, text
