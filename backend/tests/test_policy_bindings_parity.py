# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The login path applies no binding.

No tenant below has stored bindings. For every login shape below, the
login gets its answer, its role and its approve flags from the token, and
no login notes a bound kind (``bound_kind`` stays ``None``):

* For a login with a tenant list (``meho_tenants``), the list entry of the
  current tenant decides.
* A group alone never gives or takes the approve right.

See :mod:`meho_backplane.policy.bindings`.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import HTTPException
from sqlalchemy import delete

from meho_backplane.auth import current_tenant
from meho_backplane.auth import jwt as jwt_module
from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import TenantPolicy
from meho_backplane.settings import get_settings

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-6048aaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-6048bbbbbbbb")
_TENANT_C = uuid.UUID("cccccccc-cccc-cccc-cccc-6048cccccccc")


def _entry(tenant: uuid.UUID, slug: str, kind: str) -> str:
    return f"{tenant}:{slug}:{kind}"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    for name in (
        "JWT_ROLE_GROUPS",
        "JWT_SELF_APPROVER_GROUP",
        "JWT_TENANTS_CLAIM_NAME",
    ):
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
async def _no_stored_bindings(_settings_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """No tenant has stored bindings; a platform admin finds tenant C."""
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            delete(TenantPolicy).where(
                TenantPolicy.tenant_id.in_([_TENANT_A, _TENANT_B, _TENANT_C])
            )
        )

    async def _lookup(wanted: str) -> uuid.UUID | None:
        return _TENANT_C if wanted in ("lab-c", str(_TENANT_C)) else None

    monkeypatch.setattr(current_tenant, "_find_existing_tenant", _lookup)


async def _login(
    monkeypatch: pytest.MonkeyPatch, claims: dict[str, Any], header: str | None
) -> Operator | str:
    """The operator of *claims* in the tenant *header* names, or the 401/403 detail."""

    async def _decoded(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return claims

    monkeypatch.setattr(jwt_module, "_decode_with_kid_rotation", _decoded)
    try:
        return await jwt_module.verify_jwt_for_audience(
            "Bearer a.b.c", expected_audience="meho-backplane", requested_tenant=header
        )
    except HTTPException as exc:
        return f"{exc.status_code} {exc.detail}"


def _person(**extra: Any) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "sub": "person-1",
        "tenant_id": str(_TENANT_A),
        "tenant_role": "operator",
    }
    claims.update(extra)
    return claims


def _listed(entries: list[str], **extra: Any) -> dict[str, Any]:
    return {"sub": "person-1", "meho_tenants": entries, **extra}


# ---------------------------------------------------------------------------
# A login with a tenant list: the groups of another tenant decide nothing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("entry_a", "groups_a", "entry_b", "groups_b", "want"),
    [
        pytest.param(
            "SA-Operators",
            "/MEHO-SA-Operators",
            "Operators",
            "/MEHO-lab-b-Operators",
            (False, False),
            id="self-approval-group-of-tenant-a",
        ),
        pytest.param(
            "Approvers",
            "/MEHO-Approvers",
            "Readers",
            "/MEHO-lab-b-Readers",
            (False, False),
            id="approver-group-of-tenant-a",
        ),
        pytest.param(
            "Operators",
            "/MEHO-Operators",
            "SA-Operators",
            "/MEHO-lab-b-SA-Operators",
            (False, False),
            id="self-approval-group-of-tenant-b",
        ),
        pytest.param(
            "Readers",
            "/MEHO-Readers",
            "Approvers",
            "/MEHO-lab-b-Approvers",
            (False, False),
            id="approver-group-of-tenant-b",
        ),
    ],
)
async def test_a_group_of_another_tenant_decides_no_kind_in_this_tenant(
    monkeypatch: pytest.MonkeyPatch,
    entry_a: str,
    groups_a: str,
    entry_b: str,
    groups_b: str,
    want: tuple[bool, bool],
) -> None:
    """Full group paths, no stored bindings in tenant B."""
    claims = _listed(
        [_entry(_TENANT_A, "lab-a", entry_a), _entry(_TENANT_B, "lab-b", entry_b)],
        groups=[groups_a, groups_b],
    )
    login = await _login(monkeypatch, claims, "lab-b")
    assert isinstance(login, Operator)
    assert login.tenant_id == _TENANT_B
    assert (login.approver, login.self_approver) == want
    assert login.bound_kind is None


# ---------------------------------------------------------------------------
# Every login shape: no bound kind
# ---------------------------------------------------------------------------

_A_READERS = _entry(_TENANT_A, "lab-a", "Readers")
_A_OPERATORS = _entry(_TENANT_A, "lab-a", "Operators")
_A_SA = _entry(_TENANT_A, "lab-a", "SA-Operators")
_B_OPERATORS = _entry(_TENANT_B, "lab-b", "Operators")
_B_SA = _entry(_TENANT_B, "lab-b", "SA-Operators")

#: The login shapes of ``test_auth_current_tenant.py`` and
#: ``test_auth_self_approver.py``, each with the tenant header of the
#: request, plus the same groups as full paths.
_SHAPES: list[Any] = [
    # test_auth_current_tenant.py
    pytest.param(_person(), None, id="no-list-no-header"),
    pytest.param(_person(), str(_TENANT_A), id="no-list-own-tenant"),
    pytest.param(_person(), str(_TENANT_B), id="no-list-other-tenant"),
    pytest.param(_person(), "lab-a", id="no-list-name"),
    pytest.param(_listed([_A_READERS]), None, id="one-entry"),
    pytest.param(_listed([_B_OPERATORS]), "LAB-B", id="one-entry-by-name"),
    pytest.param(_listed([_B_OPERATORS]), "lab-a", id="one-entry-other-tenant"),
    pytest.param(_listed([_A_READERS], **_person()), None, id="list-and-flat-claims"),
    pytest.param(_listed([_A_READERS, _B_OPERATORS]), None, id="two-entries-no-header"),
    pytest.param(_listed([_A_READERS, _B_OPERATORS]), "lab-a", id="two-entries-a"),
    pytest.param(_listed([_A_READERS, _B_OPERATORS]), str(_TENANT_B), id="two-entries-b"),
    pytest.param(_listed([_A_READERS, _B_OPERATORS]), str(_TENANT_C), id="two-entries-c"),
    pytest.param(_listed([_A_READERS, _A_OPERATORS]), None, id="two-entries-one-tenant"),
    pytest.param(
        _listed([_A_READERS], groups=["MEHO-Admins", "MEHO-Operators"]),
        None,
        id="list-skips-groups",
    ),
    pytest.param(_person(groups=["MEHO-Admins", "MEHO-Operators"]), None, id="two-role-groups"),
    pytest.param(
        _listed([_A_READERS], platform_admin=True), "lab-c", id="platform-admin-other-tenant"
    ),
    pytest.param(_person(platform_admin=True), str(_TENANT_C), id="platform-admin-no-list"),
    pytest.param(
        _listed([_A_SA, _B_OPERATORS], platform_admin=True), "lab-a", id="platform-admin-own-group"
    ),
    # test_auth_self_approver.py
    pytest.param(_person(groups=[]), None, id="groups-empty"),
    *[
        pytest.param(_person(groups=[group]), None, id=f"groups-{group}")
        for group in (
            "MEHO-SA-Operators",
            "/MEHO-SA-Operators",
            "meho-sa-operators",
            "/Meho-SA-operators",
            "MEHO-Operators",
            "/MEHO-Operators",
            "MEHO-SA-Operators-old",
            "MEHO-lab-a-SA-Operators",
        )
    ],
    pytest.param(_person(groups=["/MEHO-Readers"], tenant_role="read_only"), None, id="readers"),
    pytest.param(
        _person(groups=["/MEHO-Approvers"], tenant_role="read_only", approver=True),
        None,
        id="approvers",
    ),
    pytest.param(
        _person(groups=["MEHO-Approvers"], tenant_role="read_only", approver=True),
        None,
        id="approvers-short",
    ),
    pytest.param(_person(groups=["/MEHO-Admins"], tenant_role="tenant_admin"), None, id="admins"),
    pytest.param(_person(groups=["meho-admins"], tenant_role="tenant_admin"), None, id="admins-lc"),
    pytest.param(_person(groups=[42, None]), None, id="groups-not-texts"),
    pytest.param(_person(groups="/MEHO-SA-Operators"), None, id="groups-one-text"),
    pytest.param(_person(groups={"/MEHO-SA-Operators": True}), None, id="groups-map"),
    pytest.param(_person(groups=True), None, id="groups-true"),
    pytest.param(_person(groups=["/MEHO-SA-Operators", 42]), None, id="groups-bad-entry"),
    pytest.param(_person(groups=["/MEHO-SA-Operators", {"n": 1}]), None, id="groups-dict-entry"),
    pytest.param(_listed([_A_SA], groups=["/MEHO-SA-Operators"]), None, id="list-sa"),
    *[
        pytest.param(
            _listed([_entry(_TENANT_A, "lab-a", kind)], groups=[f"/MEHO-{kind}"]),
            None,
            id=f"list-{kind}",
        )
        for kind in ("Readers", "Operators", "Admins", "Approvers")
    ],
    pytest.param(
        _listed([_A_OPERATORS, _B_SA], groups=["/MEHO-Operators", "/MEHO-lab-b-SA-Operators"]),
        None,
        id="sa-entry-of-another-tenant",
    ),
    pytest.param(
        _listed([_A_OPERATORS], groups=["/MEHO-SA-Operators"]), None, id="list-wins-over-groups"
    ),
    pytest.param(
        _person(meho_tenants="not-a-list", groups=["/MEHO-SA-Operators"]),
        None,
        id="tenants-claim-not-a-list",
    ),
    pytest.param(
        _listed([_A_SA, "bad-entry"], groups=["/MEHO-SA-Operators"]),
        None,
        id="good-entry-next-to-a-bad-one",
    ),
    pytest.param(
        _listed([_A_OPERATORS, _B_SA], groups=["/MEHO-Operators"]), "lab-b", id="switch-to-sa"
    ),
    pytest.param(
        _listed([_A_SA, "bad-entry", _B_SA], groups=["/MEHO-SA-Operators"]),
        "lab-b",
        id="switch-after-a-bad-entry",
    ),
    pytest.param(
        _listed([_A_READERS, _B_SA], groups=["/MEHO-SA-Operators"]),
        None,
        id="status-answer-unchosen",
    ),
    *[
        pytest.param(
            _person(principal_kind=kind, groups=["/MEHO-SA-Operators"]), None, id=f"machine-{kind}"
        )
        for kind in ("agent", "service")
    ],
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("claims", "header"), _SHAPES)
async def test_without_stored_bindings_no_login_notes_a_bound_kind(
    monkeypatch: pytest.MonkeyPatch, claims: dict[str, Any], header: str | None
) -> None:
    """A login that passes notes no bound kind and no bound category."""
    login = await _login(monkeypatch, claims, header)
    if isinstance(login, str):
        return
    assert login.bound_kind is None
    assert login.bound_categories == frozenset()


@pytest.mark.asyncio
async def test_a_custom_self_approval_group_next_to_an_operator_group_changes_no_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JWT_SELF_APPROVER_GROUP", "Ops-Self-Approve")
    claims = _person(groups=["/MEHO-Operators", "/Ops-Self-Approve"])
    login = await _login(monkeypatch, claims, None)
    assert isinstance(login, Operator)
    assert login.self_approver is False
    assert login.bound_kind is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("group", "role", "extra"),
    [
        pytest.param("/MEHO-Admins", "tenant_admin", {}, id="admins"),
        pytest.param("/MEHO-Readers", "read_only", {}, id="readers"),
        pytest.param("/MEHO-Approvers", "read_only", {"approver": True}, id="approvers"),
    ],
)
async def test_a_custom_self_approval_group_next_to_another_role_group_changes_no_login(
    monkeypatch: pytest.MonkeyPatch, group: str, role: str, extra: dict[str, Any]
) -> None:
    """The self-approval group is not a role group: the role group decides the kind."""
    monkeypatch.setenv("JWT_SELF_APPROVER_GROUP", "Ops-Self-Approve")
    claims = _person(groups=[group, "/Ops-Self-Approve"], tenant_role=role, **extra)
    login = await _login(monkeypatch, claims, None)
    assert isinstance(login, Operator)
    assert login.self_approver is False
    assert login.bound_kind is None


# ---------------------------------------------------------------------------
# The approve right comes from the token, not from a shipped group alone
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("claims", "want_approver"),
    [
        pytest.param(
            _person(groups=["/MEHO-Approvers"], tenant_role="read_only"),
            False,
            id="approver-group-no-claim",
        ),
        pytest.param(
            _person(groups=["/MEHO-Approvers"], tenant_role="read_only", approver=False),
            False,
            id="approver-group-claim-false",
        ),
        pytest.param(
            _person(groups=["/MEHO-Readers"], tenant_role="read_only", approver=True),
            False,
            id="readers-group-claim-true",
        ),
        pytest.param(
            _person(groups=["/MEHO-Operators"], approver=True),
            False,
            id="operators-group-claim-true",
        ),
    ],
)
async def test_a_shipped_group_alone_gives_or_takes_no_approve_right(
    monkeypatch: pytest.MonkeyPatch, claims: dict[str, Any], want_approver: bool
) -> None:
    """No tenant list, full group paths, no stored bindings: no approver flag.

    MEHO does not read the ``approver`` claim.
    """
    login = await _login(monkeypatch, claims, None)
    assert isinstance(login, Operator)
    assert login.approver is want_approver
    assert login.bound_kind is None
