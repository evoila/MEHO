# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A run approval covers a call with the role its approver has at the call.

An Admin approves a list. The tenant policy says only an Admin approves a
``dangerous`` call, and the listed call is raised to ``dangerous``. At the
call, MEHO reads the Admin's role from a fake Keycloak (respx), as sign-in
gives it:

* a move to a lower group: the call waits; the same group: covered, and
  the answer is kept, so the next call reads nothing;
* a person who is gone, or whose login is turned off: the call waits;
* two role groups in the tenant: the call waits, as sign-in refuses them;
* Keycloak not set up, a failed read, a read that is too slow: the stored
  role counts;
* a person with neither ``meho_tenant`` nor ``tenant_id``: no role when a
  group of the realm carries one of them; the stored role when none does,
  when the walk of the groups reaches its cap, or when it fails;
* a platform admin by a realm role: the stored role counts with the realm
  role, the role of the day without it;
* a revoked run approval, or one whose approver is blocked: the call waits
  and MEHO reads nothing from Keycloak;
* the wait reason of a person with no role does not say why; a person whose
  role may not approve the call gets the words of the approver.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import respx
import structlog

from meho_backplane.auth import tenant_admins
from meho_backplane.auth.principal_block import reset_block_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import PermissionVerdict, PrincipalBlock
from meho_backplane.operations import approver_role_now
from meho_backplane.operations.run_approval_gate import approver_wait_note, no_cover_wait_note
from meho_backplane.operations.run_approval_schemas import RunApprovalEntry
from meho_backplane.operations.run_approvals import RunApprovalService
from meho_backplane.settings import get_settings
from tests import test_run_approvals as _runs
from tests.test_run_approvals import (
    _CONNECTOR,
    _DANGEROUS_ADMIN,
    _TENANT_A,
    _WRITE_OP,
    _admin,
    _approved,
    _descriptor,
    _raise_stored_level,
    _rows_of_run,
    _store_policy,
    _verdict,
)

# The fixtures of the run approval tests, so pytest finds them in this file too.
_settings_env = _runs._settings_env
_descriptors = _runs._descriptors
_known_person_behind = _runs._known_person_behind
run_ref = _runs.run_ref

_KC = "https://keycloak.test"
_ADMIN_URL = f"{_KC}/admin/realms/meho"
_TOKEN_URL = f"{_KC}/realms/meho/protocol/openid-connect/token"
_PERSON = "admin-approver"
_REALM_ROLE = "meho-platform-admin"


@pytest.fixture(autouse=True)
def _fresh_answers() -> Iterator[None]:
    approver_role_now._kept.clear()
    approver_role_now._realm_kept.clear()
    yield
    approver_role_now._kept.clear()
    approver_role_now._realm_kept.clear()


def _keycloak_on(monkeypatch: pytest.MonkeyPatch, *, realm_role: bool = False) -> None:
    """Set up MEHO's Keycloak admin client; after the approve, so the approve reads nothing."""
    monkeypatch.setenv("KEYCLOAK_ADMIN_URL", _ADMIN_URL)
    monkeypatch.setenv("KEYCLOAK_ADMIN_CLIENT_ID", "meho-admin")
    monkeypatch.setenv("KEYCLOAK_ADMIN_CLIENT_SECRET", "made-up-admin-secret")
    monkeypatch.delenv("KEYCLOAK_DISCOVERY_URL", raising=False)
    if realm_role:
        monkeypatch.setenv("JWT_PLATFORM_ADMIN_ROLE_NAME", _REALM_ROLE)
    else:
        monkeypatch.delenv("JWT_PLATFORM_ADMIN_ROLE_NAME", raising=False)
    get_settings.cache_clear()


def _keycloak() -> respx.MockRouter:
    """The fake Keycloak; a route a test does not reach is fine."""
    return respx.mock(assert_all_called=False)


def _group(name: str, **attributes: list[str]) -> dict[str, Any]:
    return {"id": f"g-{name}", "name": name, "attributes": attributes, "subGroupCount": 0}


def _role_group(kind: str) -> dict[str, Any]:
    return _group(f"MEHO-{kind}", meho_tenant=[f"{_TENANT_A}:main:{kind}"])


def _person(
    router: respx.MockRouter, groups: list[dict[str, Any]], *, state: str = "here"
) -> respx.Route:
    """The person (``here``, ``gone`` or ``turned-off``) and their groups.

    The route of the groups is given back.
    """
    router.post(_TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    person = {"id": _PERSON, "username": "admin", "enabled": state != "turned-off"}
    router.get(f"{_ADMIN_URL}/users/{_PERSON}").mock(
        return_value=httpx.Response(404 if state == "gone" else 200, json=person)
    )
    return router.get(f"{_ADMIN_URL}/users/{_PERSON}/groups").mock(
        return_value=httpx.Response(200, json=groups)
    )


async def _dangerous_call_of_an_admins_list() -> PermissionVerdict:
    """The verdict of the listed call, raised to ``dangerous``, under an Admin's list."""
    verdict, _ = await _verdict(None, descriptor=_descriptor(safety_level="dangerous"))
    return verdict


@pytest.fixture
async def admins_list() -> None:
    """An Admin approved the list; then the listed call was raised to ``dangerous``."""
    await _store_policy(_DANGEROUS_ADMIN)
    await _approved(RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP), approver=_admin())
    await _raise_stored_level(_WRITE_OP, "dangerous")


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
@pytest.mark.parametrize("by_parent", [False, True], ids=["own-group", "parent-group"])
async def test_a_move_to_a_lower_group_ends_the_cover(
    monkeypatch: pytest.MonkeyPatch, by_parent: bool
) -> None:
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        if by_parent:
            _person(router, [{**_group("Network"), "parentId": "g-MEHO-Operators"}])
            router.get(f"{_ADMIN_URL}/groups/g-MEHO-Operators").mock(
                return_value=httpx.Response(200, json=_role_group("Operators"))
            )
        else:
            _person(router, [_role_group("Operators")])
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.NEEDS_APPROVAL


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
async def test_the_same_group_covers_and_the_answer_is_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        groups = _person(router, [_role_group("Admins")])
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.AUTO_EXECUTE
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.AUTO_EXECUTE
    assert groups.call_count == 1


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
@pytest.mark.parametrize("state", ["gone", "turned-off"])
async def test_a_person_who_is_gone_or_turned_off_covers_nothing(
    monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        _person(router, [_role_group("Admins")], state=state)
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.NEEDS_APPROVAL


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
async def test_two_groups_in_the_tenant_cover_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        _person(router, [_role_group("Admins"), _role_group("Operators")])
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.NEEDS_APPROVAL


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
async def test_without_keycloak_the_stored_role_counts() -> None:
    assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.AUTO_EXECUTE


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
@pytest.mark.parametrize("problem", ["fails", "too-slow"])
async def test_a_read_that_fails_or_is_too_slow_keeps_the_stored_role(
    monkeypatch: pytest.MonkeyPatch, problem: str
) -> None:
    _keycloak_on(monkeypatch)
    monkeypatch.setattr(approver_role_now, "_READ_TIMEOUT_S", 0.2)
    read = approver_role_now.role_values

    async def _slow(kc: Any, person: str) -> Any:
        await asyncio.sleep(2)
        return await read(kc, person)

    if problem == "too-slow":
        monkeypatch.setattr(approver_role_now, "role_values", _slow)
    with _keycloak() as router, structlog.testing.capture_logs() as logs:
        groups = _person(router, [_role_group("Operators")])
        if problem == "fails":
            groups.mock(return_value=httpx.Response(500))
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.AUTO_EXECUTE
    assert "run_approval_approver_role_not_read" in [e["event"] for e in logs]


def _realm_groups(router: respx.MockRouter, groups: list[dict[str, Any]]) -> respx.Route:
    return router.get(f"{_ADMIN_URL}/groups").mock(return_value=httpx.Response(200, json=groups))


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
async def test_neither_value_in_a_realm_that_uses_them_covers_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        _person(router, [_group("Network")])
        _realm_groups(router, [_group("Network"), _role_group("Admins")])
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.NEEDS_APPROVAL


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
@pytest.mark.parametrize("realm", ["no-such-group", "cap", "walk-fails", "only-tenant-id"])
async def test_the_stored_role_counts_where_the_realm_cannot_tell(
    monkeypatch: pytest.MonkeyPatch, realm: str
) -> None:
    """No group carries the values, the walk reaches its cap or fails, or only a ``tenant_id``."""
    _keycloak_on(monkeypatch)
    monkeypatch.setattr(tenant_admins, "_MAX_GROUPS", 2)
    with _keycloak() as router:
        if realm == "only-tenant-id":
            _person(router, [_group("Old", tenant_id=[str(_TENANT_A)])])
        else:
            _person(router, [_group("Network")])
        walk = _realm_groups(router, [_group("Network"), _group("Lab")])
        if realm == "cap":
            walk.mock(return_value=httpx.Response(200, json=[_group(str(n)) for n in range(3)]))
        if realm == "walk-fails":
            walk.mock(return_value=httpx.Response(500))
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.AUTO_EXECUTE


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref")
@pytest.mark.parametrize("has_role", [True, False], ids=["with-realm-role", "without"])
async def test_a_platform_admin_by_a_realm_role(
    monkeypatch: pytest.MonkeyPatch, has_role: bool
) -> None:
    """A platform admin approved; the groups show an Operator and no platform admin."""
    await _store_policy(_DANGEROUS_ADMIN)
    platform_admin = _admin().model_copy(update={"platform_admin": True})
    await _approved(
        RunApprovalEntry(connector_id=_CONNECTOR, op_id=_WRITE_OP), approver=platform_admin
    )
    await _raise_stored_level(_WRITE_OP, "dangerous")
    _keycloak_on(monkeypatch, realm_role=True)
    roles = [{"name": "offline_access"}, *([{"name": _REALM_ROLE}] if has_role else [])]
    with _keycloak() as router:
        _person(router, [_role_group("Operators")])
        router.get(f"{_ADMIN_URL}/users/{_PERSON}/role-mappings/realm/composite").mock(
            return_value=httpx.Response(200, json=roles)
        )
        verdict = await _dangerous_call_of_an_admins_list()
    expected = PermissionVerdict.AUTO_EXECUTE if has_role else PermissionVerdict.NEEDS_APPROVAL
    assert verdict is expected


async def _block_the_approver() -> None:
    async with get_sessionmaker()() as session:
        session.add(
            PrincipalBlock(
                sub=_PERSON,
                scope=str(_TENANT_A),
                tenant_id=_TENANT_A,
                reason="left the team",
                blocked_by_sub="admin-blocker",
                blocked_at=datetime.now(UTC),
            )
        )
        await session.commit()
    reset_block_cache()


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
@pytest.mark.parametrize("why", ["revoked", "blocked"])
async def test_a_revoked_or_blocked_run_approval_reads_no_role(
    monkeypatch: pytest.MonkeyPatch, why: str
) -> None:
    """The call waits anyway, so MEHO asks Keycloak nothing, also when the role fell."""
    [row] = await _rows_of_run()
    if why == "revoked":
        await RunApprovalService().revoke(_runs._person(), row.id, "stop the run")
    else:
        await _block_the_approver()
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        _person(router, [_role_group("Operators")])
        verdict, reason = await _verdict(None, descriptor=_descriptor(safety_level="dangerous"))
        # Inside the block: the fake Keycloak forgets its calls at its end.
        assert router.calls.call_count == 0

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None and no_cover_wait_note(row.id) in reason


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
@pytest.mark.parametrize("case", ["gone", "turned-off", "two-groups", "no-tenant-value"])
async def test_a_person_with_no_role_gets_the_words_that_do_not_say_why(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    [row] = await _rows_of_run()
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        if case == "two-groups":
            _person(router, [_role_group("Admins"), _role_group("Operators")])
        elif case == "no-tenant-value":
            _person(router, [_group("Network")])
            _realm_groups(router, [_group("Network"), _role_group("Admins")])
        else:
            _person(router, [_role_group("Admins")], state=case)
        verdict, reason = await _verdict(None, descriptor=_descriptor(safety_level="dangerous"))
        assert router.calls.call_count > 0

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None and no_cover_wait_note(row.id) in reason
    assert "the person who approved it" not in reason
    assert "may not approve" not in reason


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
async def test_a_lower_role_gets_the_words_of_the_approver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    [row] = await _rows_of_run()
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        _person(router, [_role_group("Operators")])
        verdict, reason = await _verdict(None, descriptor=_descriptor(safety_level="dangerous"))

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None and approver_wait_note(row.id, "dangerous") in reason
    assert no_cover_wait_note(row.id) not in reason
