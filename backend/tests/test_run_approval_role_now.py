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
* a person with neither ``meho_tenant`` nor ``tenant_id``: no role, and
  MEHO reads none of the realm's groups;
* a platform admin by a realm role: Platform Admin with the realm role,
  the role of the day without it;
* the role at the call is never higher than the role stored at the approve:
  a person moved to a higher group, or given the realm role, after the
  approve has the stored role;
* the values follow Keycloak's rule: a ``platform_admin`` true only when no
  value says otherwise; ``meho_tenant`` values at two levels of one group
  chain give no role; two role groups in any tenant give no role;
* a realm with ``tenant_id`` and ``tenant_role`` only: the role from
  ``tenant_role``; another tenant, or two role groups by name, give none,
  also to a platform admin;
* a failed read keeps the last answer read; with none, the stored role;
  after a failed read MEHO reads again only after 5 seconds; calls at the
  same moment wait for one read, also when one of them stops waiting; a
  read counts for a minute;
* the warning of a role not read names the reason; with no admin client,
  one warning at start; the audit row of a covered call names the role
  and where it came from, also ``last_read``;
* a revoked run approval, or one whose approver is blocked: the call waits
  and MEHO reads nothing from Keycloak;
* the wait reason of a person with no role does not say why; a person whose
  role may not approve the call gets the words of the approver.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import respx
import structlog
from sqlalchemy import update

from meho_backplane import main as main_module
from meho_backplane.auth.principal_block import reset_block_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import PermissionVerdict, PrincipalBlock, RunApproval
from meho_backplane.operations import approver_role_now
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.operations.run_approval_gate import approver_wait_note, no_cover_wait_note
from meho_backplane.operations.run_approval_schemas import RunApprovalEntry
from meho_backplane.operations.run_approvals import RunApprovalService
from meho_backplane.settings import get_settings
from tests import test_run_approvals as _runs
from tests._people_behind_helpers import give_service_a_known_person
from tests.test_run_approvals import (
    _CONNECTOR,
    _DANGEROUS_ADMIN,
    _DANGEROUS_OP,
    _OTHER_OP,
    _PRINCIPAL,
    _RUN,
    _TENANT_A,
    _TENANT_B,
    _WRITE_OP,
    _admin,
    _approved,
    _descriptor,
    _raise_stored_level,
    _rows_of_run,
    _seed_descriptor,
    _store_policy,
    _use_rows,
    _verdict,
)


# The set-up of the run approval tests (``tests/test_run_approvals.py``).
@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    structlog.contextvars.clear_contextvars()
    yield
    structlog.contextvars.clear_contextvars()
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
async def _descriptors(_settings_env: None) -> None:
    """The operations the tests list; approve reads each one's risk level."""
    await _seed_descriptor(_WRITE_OP)
    await _seed_descriptor(_OTHER_OP)
    await _seed_descriptor(_DANGEROUS_OP, safety_level="dangerous")
    await _seed_descriptor("targets.register", product="meho", version="", impl_id="")


@pytest.fixture(autouse=True)
async def _known_person_behind(_settings_env: None) -> None:
    """The service login has a known person behind it, who approves nothing here."""
    for tenant_id in (_TENANT_A, _TENANT_B):
        await give_service_a_known_person(tenant_id, _PRINCIPAL)


@pytest.fixture
def run_ref() -> Iterator[str]:
    token = work_ref_var.set(_RUN)
    yield _RUN
    work_ref_var.reset(token)


_KC = "https://keycloak.test"
_ADMIN_URL = f"{_KC}/admin/realms/meho"
_TOKEN_URL = f"{_KC}/realms/meho/protocol/openid-connect/token"
_PERSON = "admin-approver"
_REALM_ROLE = "meho-platform-admin"


def _forget_answers() -> None:
    for kept in (
        approver_role_now._kept,
        approver_role_now._failed,
        approver_role_now._reading,
    ):
        kept.clear()


@pytest.fixture(autouse=True)
def _fresh_answers(
    _settings_env: None, _descriptors: None, _known_person_behind: None
) -> Iterator[None]:
    """No kept answer, on top of the set-up of the run approval tests."""
    _forget_answers()
    yield
    _forget_answers()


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
    router: respx.MockRouter,
    groups: list[dict[str, Any]],
    *,
    state: str = "here",
    attributes: dict[str, list[str]] | None = None,
) -> respx.Route:
    """The person (``here``, ``gone`` or ``turned-off``), their own values, and their groups.

    The route of the groups is given back.
    """
    router.post(_TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": "t"}))
    person = {
        "id": _PERSON,
        "username": "admin",
        "enabled": state != "turned-off",
        "attributes": attributes or {},
    }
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
@pytest.mark.parametrize(
    ("realm", "expected"),
    [
        ("no-such-group", PermissionVerdict.NEEDS_APPROVAL),
        ("cap", PermissionVerdict.NEEDS_APPROVAL),
        ("walk-fails", PermissionVerdict.NEEDS_APPROVAL),
        ("only-tenant-id", PermissionVerdict.AUTO_EXECUTE),
    ],
    ids=["no-such-group", "cap", "walk-fails", "only-tenant-id"],
)
async def test_only_the_values_of_the_person_and_their_groups_give_the_role(
    monkeypatch: pytest.MonkeyPatch, realm: str, expected: PermissionVerdict
) -> None:
    """A person with no tenant value has no role, whatever the realm's groups hold.

    MEHO does not read the realm's groups: not when none carries a value,
    not when there are many, not when their read would fail. With only
    ``tenant_id`` and ``tenant_role``, the role comes from ``tenant_role``.
    """
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        if realm == "only-tenant-id":
            old = _group("Old", tenant_id=[str(_TENANT_A)], tenant_role=["tenant_admin"])
            _person(router, [old])
        else:
            _person(router, [_group("Network")])
        walk = _realm_groups(router, [_group("Network"), _group("Lab")])
        if realm == "cap":
            walk.mock(return_value=httpx.Response(200, json=[_group(str(n)) for n in range(1001)]))
        if realm == "walk-fails":
            walk.mock(return_value=httpx.Response(500))
        assert await _dangerous_call_of_an_admins_list() is expected
        assert walk.call_count == 0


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


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
async def test_a_row_with_no_stored_role_covers_no_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """The realm says Admin, but the row has no role stored at the approve: the call waits."""
    async with get_sessionmaker()() as session:
        await session.execute(update(RunApproval).values(approver_role=None))
        await session.commit()
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        _person(router, [_role_group("Admins")])
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.NEEDS_APPROVAL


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


# ---------------------------------------------------------------------------
# The role read as sign-in gives it, straight from approver_role_now
# ---------------------------------------------------------------------------


async def _role_at_call(
    tenant_id: Any = _TENANT_A, stored_role: str | None = "Admin"
) -> approver_role_now.RoleAtCall:
    return await approver_role_now.approver_role_now(_PERSON, tenant_id, stored_role)


class _Clock:
    """A clock for the kept answers only; the event loop keeps the real one."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(approver_role_now, "time", fake)
    return fake


@pytest.mark.asyncio
async def test_two_role_groups_in_another_tenant_give_no_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sign-in refuses the login, so the Admin of tenant A has no role there either."""
    _keycloak_on(monkeypatch)
    other = [
        _group("B-Readers", meho_tenant=[f"{_TENANT_B}:other:Readers"]),
        _group("B-Operators", meho_tenant=[f"{_TENANT_B}:other:Operators"]),
    ]
    with _keycloak() as router:
        _person(router, [_role_group("Admins"), *other])
        assert await _role_at_call() == approver_role_now.RoleAtCall(None, "realm")


@pytest.mark.asyncio
@pytest.mark.parametrize("parent_tenant", ["other", "same"])
async def test_meho_tenant_values_at_two_levels_of_one_group_chain_give_no_role(
    monkeypatch: pytest.MonkeyPatch, parent_tenant: str
) -> None:
    """A sub-group with Operators of tenant A, under a parent group with Admins.

    Keycloak may give the token the sub-group's value only, or both. MEHO
    cannot tell which, so the person has no role in either tenant.
    """
    _keycloak_on(monkeypatch)
    lab = {**_role_group("Operators"), "id": "g-Lab", "parentId": "g-Top"}
    tenant = _TENANT_B if parent_tenant == "other" else _TENANT_A
    parent = _group("Top", meho_tenant=[f"{tenant}:top:Admins"])
    with _keycloak() as router:
        _person(router, [lab])
        router.get(f"{_ADMIN_URL}/groups/g-Top").mock(
            return_value=httpx.Response(200, json={**parent, "id": "g-Top"})
        )
        assert await _role_at_call(_TENANT_B) == approver_role_now.RoleAtCall(None, "realm")
        assert await _role_at_call(_TENANT_A) == approver_role_now.RoleAtCall(None, "realm")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (["false", "true"], "Operator"),
        (["true", "false"], "Operator"),
        (["true", "true"], "Platform Admin"),
    ],
    ids=["false-first", "true-first", "both-true"],
)
async def test_platform_admin_from_groups_only_when_no_group_says_otherwise(
    monkeypatch: pytest.MonkeyPatch, values: list[str], expected: str
) -> None:
    """Keycloak reads one group first, and MEHO cannot know which one.

    Stored as Platform Admin, so only the read decides.
    """
    _keycloak_on(monkeypatch)
    flags = [_group(f"Flag-{n}", platform_admin=[v]) for n, v in enumerate(values)]
    with _keycloak() as router:
        _person(router, [_role_group("Operators"), *flags])
        at_call = await _role_at_call(stored_role="Platform Admin")
    assert at_call == approver_role_now.RoleAtCall(expected, "realm")


@pytest.mark.asyncio
async def test_a_realm_role_given_after_the_approve_does_not_raise_the_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stored as Operator; the realm role makes the person a platform admin only later."""
    _keycloak_on(monkeypatch, realm_role=True)
    with _keycloak() as router:
        _person(router, [_role_group("Operators")])
        router.get(f"{_ADMIN_URL}/users/{_PERSON}/role-mappings/realm/composite").mock(
            return_value=httpx.Response(200, json=[{"name": _REALM_ROLE}])
        )
        at_call = await _role_at_call(stored_role="Operator")
    assert at_call == approver_role_now.RoleAtCall("Operator", "realm")


@pytest.mark.asyncio
async def test_a_move_to_a_higher_group_does_not_raise_the_role(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock
) -> None:
    """Stored as Operator, read as Admin: Operator, also from the last answer read."""
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        groups = _person(router, [_role_group("Admins")])
        assert await _role_at_call(stored_role="Operator") == approver_role_now.RoleAtCall(
            "Operator", "realm"
        )
        groups.mock(return_value=httpx.Response(500))
        clock.now += 61
        assert await _role_at_call(stored_role="Operator") == approver_role_now.RoleAtCall(
            "Operator", "last_read"
        )


def _old_group(name: str, tenant: Any, role: str) -> dict[str, Any]:
    return _group(name, tenant_id=[str(tenant)], tenant_role=[role])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("groups", "expected"),
    [
        ([_old_group("MEHO-Operators", _TENANT_A, "operator")], "Operator"),
        ([_old_group("MEHO-Admins", _TENANT_B, "tenant_admin")], None),
    ],
    ids=["lower-role", "other-tenant"],
)
async def test_a_realm_with_tenant_id_and_tenant_role_gives_that_role(
    monkeypatch: pytest.MonkeyPatch, groups: list[dict[str, Any]], expected: str | None
) -> None:
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        _person(router, groups)
        assert await _role_at_call() == approver_role_now.RoleAtCall(expected, "realm")


@pytest.mark.asyncio
async def test_two_role_groups_by_name_give_no_role(monkeypatch: pytest.MonkeyPatch) -> None:
    """Own values give one tenant and one role, but sign-in refuses two role groups."""
    _keycloak_on(monkeypatch)
    own = {"tenant_id": [str(_TENANT_A)], "tenant_role": ["tenant_admin"]}
    with _keycloak() as router:
        _person(router, [_group("MEHO-Admins"), _group("MEHO-Operators")], attributes=own)
        assert await _role_at_call() == approver_role_now.RoleAtCall(None, "realm")


@pytest.mark.asyncio
async def test_a_platform_admin_whose_tenant_id_names_another_tenant_has_no_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A realm with ``tenant_id`` and ``tenant_role`` only; the token names tenant A."""
    _keycloak_on(monkeypatch)
    admins = _group(
        "MEHO-Admins",
        tenant_id=[str(_TENANT_A)],
        tenant_role=["tenant_admin"],
        platform_admin=["true"],
    )
    with _keycloak() as router:
        _person(router, [admins])
        assert await _role_at_call(_TENANT_A, "Platform Admin") == approver_role_now.RoleAtCall(
            "Platform Admin", "realm"
        )
        assert await _role_at_call(_TENANT_B, "Platform Admin") == approver_role_now.RoleAtCall(
            None, "realm"
        )


@pytest.mark.asyncio
async def test_a_failed_read_keeps_the_last_answer(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock
) -> None:
    """A lower role was read; a later failed read does not bring the stored Admin back."""
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        groups = _person(router, [_role_group("Operators")])
        assert await _role_at_call() == approver_role_now.RoleAtCall("Operator", "realm")
        groups.mock(return_value=httpx.Response(500))
        clock.now += 61
        assert await _role_at_call() == approver_role_now.RoleAtCall("Operator", "last_read")
        clock.now += 3600
        assert await _role_at_call() == approver_role_now.RoleAtCall("Operator", "last_read")


@pytest.mark.asyncio
async def test_after_a_failed_read_the_next_read_waits_5_seconds(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock
) -> None:
    """No answer read since the start, so the stored role counts in between."""
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        groups = _person(router, [_role_group("Operators")])
        groups.mock(return_value=httpx.Response(500))
        assert await _role_at_call() == approver_role_now.RoleAtCall("Admin", "stored")
        clock.now += 4
        assert await _role_at_call() == approver_role_now.RoleAtCall("Admin", "stored")
        assert groups.call_count == 1
        groups.mock(return_value=httpx.Response(200, json=[_role_group("Operators")]))
        clock.now += 1
        assert await _role_at_call() == approver_role_now.RoleAtCall("Operator", "realm")
        assert groups.call_count == 2


@pytest.mark.asyncio
async def test_a_read_counts_for_one_minute(monkeypatch: pytest.MonkeyPatch, clock: _Clock) -> None:
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        groups = _person(router, [_role_group("Admins")])
        assert await _role_at_call() == approver_role_now.RoleAtCall("Admin", "realm")
        groups.mock(return_value=httpx.Response(200, json=[_role_group("Readers")]))
        clock.now += 59.5
        assert await _role_at_call() == approver_role_now.RoleAtCall("Admin", "realm")
        assert groups.call_count == 1
        clock.now += 0.5
        assert await _role_at_call() == approver_role_now.RoleAtCall("Reader", "realm")


@pytest.mark.asyncio
async def test_calls_at_the_same_moment_wait_for_one_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A person with no tenant value: no role in both tenants, and one read per tenant."""
    _keycloak_on(monkeypatch)
    read = approver_role_now.role_values

    async def _slow(kc: Any, person: str) -> Any:
        await asyncio.sleep(0.2)
        return await read(kc, person)

    monkeypatch.setattr(approver_role_now, "role_values", _slow)
    with _keycloak() as router:
        groups = _person(router, [_group("Network")])
        answers = await asyncio.gather(
            _role_at_call(_TENANT_A), _role_at_call(_TENANT_A), _role_at_call(_TENANT_B)
        )
        assert groups.call_count == 2
    assert answers == [approver_role_now.RoleAtCall(None, "realm")] * 3


@pytest.mark.asyncio
async def test_a_caller_that_stops_waiting_does_not_stop_the_read_of_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _keycloak_on(monkeypatch)
    read = approver_role_now.role_values

    async def _slow(kc: Any, person: str) -> Any:
        await asyncio.sleep(0.3)
        return await read(kc, person)

    monkeypatch.setattr(approver_role_now, "role_values", _slow)
    with _keycloak() as router:
        groups = _person(router, [_role_group("Operators")])
        first = asyncio.create_task(asyncio.wait_for(_role_at_call(), 0.05))
        second = asyncio.create_task(_role_at_call())
        with pytest.raises(TimeoutError):
            await first
        assert await second == approver_role_now.RoleAtCall("Operator", "realm")
        assert groups.call_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("problem", ["failed", "forbidden", "too_slow", "person_not_found"])
async def test_a_role_not_read_writes_a_warning_with_its_reason(
    monkeypatch: pytest.MonkeyPatch, problem: str
) -> None:
    _keycloak_on(monkeypatch)
    monkeypatch.setattr(approver_role_now, "_READ_TIMEOUT_S", 0.2)
    read = approver_role_now.role_values

    async def _slow(kc: Any, person: str) -> Any:
        await asyncio.sleep(2)
        return await read(kc, person)

    if problem == "too_slow":
        monkeypatch.setattr(approver_role_now, "role_values", _slow)
    state = "gone" if problem == "person_not_found" else "here"
    with _keycloak() as router, structlog.testing.capture_logs() as logs:
        groups = _person(router, [_role_group("Operators")], state=state)
        if problem in ("failed", "forbidden"):
            groups.mock(return_value=httpx.Response(500 if problem == "failed" else 403))
        await _role_at_call()
    [line] = [e for e in logs if e["event"] == "run_approval_approver_role_not_read"]
    assert line["log_level"] == "warning"
    assert line["reason"] == problem


def test_with_no_admin_client_one_warning_at_start(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("KEYCLOAK_ADMIN_URL", "KEYCLOAK_ADMIN_CLIENT_ID", "KEYCLOAK_ADMIN_CLIENT_SECRET"):
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    with structlog.testing.capture_logs() as without:
        approver_role_now.warn_if_role_is_not_read(get_settings())
    _keycloak_on(monkeypatch)
    with structlog.testing.capture_logs() as with_client:
        approver_role_now.warn_if_role_is_not_read(get_settings())
    assert [(e["log_level"], e["reason"]) for e in without] == [("warning", "no_admin_client")]
    assert with_client == []
    start = inspect.getsource(main_module._run_lifespan_startup)
    assert "warn_if_role_is_not_read(get_settings())" in start


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
@pytest.mark.parametrize("keycloak", [True, False], ids=["read", "no-admin-client"])
async def test_the_audit_row_of_a_covered_call_names_the_role_at_the_call(
    monkeypatch: pytest.MonkeyPatch, keycloak: bool
) -> None:
    [row] = await _rows_of_run()
    if keycloak:
        _keycloak_on(monkeypatch)
    with _keycloak() as router:
        _person(router, [_role_group("Admins")])
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.AUTO_EXECUTE
    (use,) = await _use_rows(row.id)
    assert use.payload["approver_role_at_call"] == "Admin"
    assert use.payload["approver_role_source"] == ("realm" if keycloak else "stored")


@pytest.mark.asyncio
@pytest.mark.usefixtures("run_ref", "admins_list")
async def test_the_audit_row_names_the_last_answer_read(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock
) -> None:
    [row] = await _rows_of_run()
    _keycloak_on(monkeypatch)
    with _keycloak() as router:
        groups = _person(router, [_role_group("Admins")])
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.AUTO_EXECUTE
        groups.mock(return_value=httpx.Response(500))
        clock.now += 61
        assert await _dangerous_call_of_an_admins_list() is PermissionVerdict.AUTO_EXECUTE
    sources = [use.payload["approver_role_source"] for use in await _use_rows(row.id)]
    assert sorted(sources) == ["last_read", "realm"]
