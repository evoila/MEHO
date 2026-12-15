# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An Admin's own change of rights in the web console waits like every other call.

The policy plan removes the rule "an Admin's own change of rights runs at
once in the web console" (L192, L379): the level and the approve rule decide.
``keycloak.group.member.add`` is ``dangerous``, so a person's call waits
(L26). A Keycloak target counts as high risk, and a change of rights on a
high-risk target is raised to ``destructive`` (the plan's table of
high-risk targets). So the audit row of the call names the rule
``model:destructive_waits`` and the kind of caller ``person``. The call
goes through the console's real route, ``POST /ui/operations/call``, with a
console session, against a stand-in Keycloak. Nothing is written to
Keycloak.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator

import pytest
import respx

from meho_backplane.connectors.keycloak import KeycloakConnector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.settings import get_settings
from tests._hard_to_undo_helpers import TENANT
from tests._policy_doors_helpers import Doors, check_call_row, doors_env, seed_tenant
from tests.test_rights_change_console_run import (
    _ADD,
    _CONNECTOR_ID,
    _KC_BASE_URL,
    _KC_HOST,
    _LOGIN_REALMS,
    _PARAMS,
    _PLAIN_GROUP,
    _REALM,
    _TARGET_NAME,
    _mount,
    _requests,
    _stub_loader,
)


@pytest.fixture
def keycloak_box(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The Keycloak operations, a Keycloak target of the tenant, and its stand-in login."""
    with doors_env(monkeypatch):
        monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "observe")
        monkeypatch.setattr(_LOGIN_REALMS, lambda: {_REALM})
        get_settings.cache_clear()
        seed_tenant()
        set_default_reducer(PassThroughReducer())

        async def _seed() -> None:
            await KeycloakConnector.register_operations()
            async with get_sessionmaker()() as session, session.begin():
                session.add(
                    Target(
                        tenant_id=TENANT,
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
                    )
                )

        asyncio.run(_seed())
        _CONNECTOR_INSTANCE_CACHE[KeycloakConnector] = KeycloakConnector(
            credentials_loader=_stub_loader
        )
        yield


@pytest.mark.parametrize(
    ("role", "login_realm"),
    [("Admin", False), ("Platform Admin", True)],
    ids=[
        "console_rights_change-person-Admin-outside_the_login_realm-console_call-L192+L379+L26",
        "console_rights_change-person-Platform_Admin-login_realm-console_call-L192+L379+L26",
    ],
)
def test_an_admin_s_own_change_of_rights_in_the_console_waits(
    keycloak_box: None, monkeypatch: pytest.MonkeyPatch, role: str, login_realm: bool
) -> None:
    del keycloak_box
    if not login_realm:
        monkeypatch.setattr(_LOGIN_REALMS, lambda: {"another-login-realm"})
    body = {"connector_id": _CONNECTOR_ID, "op_id": _ADD, "target": _TARGET_NAME, "params": _PARAMS}
    with respx.mock(base_url=_KC_BASE_URL, assert_all_called=False) as mock:
        put = _mount(mock, group=_PLAIN_GROUP)
        doors = Doors("person", role)
        got = doors.ask("console_call", body)

    assert (got.answer, got.reason) == ("wait", ""), got
    check_call_row(got, op_id=_ADD, sub=doors.sub, kind="person", rule="model:destructive_waits")
    assert not put.called
    assert len(asyncio.run(_requests())) == 1
