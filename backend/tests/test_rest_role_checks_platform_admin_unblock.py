# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The unblock route gives a Platform Admin the answer of an Admin of the tenant.

``DELETE /api/v1/principals/blocked/{sub}`` asks whether the caller is an
Admin of the tenant. It reads the role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`).

Each request goes through the real REST route with a signed token.

* A Platform Admin whose group in the tenant is Readers or Operators
  removes the blocks of another login, also a block in every tenant.
* A Platform Admin who is blocked in the tenant removes only their own
  block.
* Controls: a person who is no Platform Admin, an agent login and a
  service login (also with the platform admin claim) are refused, and the
  block stays.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.principal_block import BLOCK_SCOPE_ALL, PRINCIPAL_BLOCKED_MESSAGE
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import PrincipalBlock
from tests._hard_to_undo_helpers import TENANT
from tests._oidc_jwt_helpers import mint_token
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import MACHINE_LOGINS, Login, rest
from tests.test_rest_role_checks_platform_admin import AS_AN_ADMIN

_ROUTE = "/api/v1/principals/blocked"
_BLOCKED = "person-to-block"
_THIS_TENANT = str(TENANT)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with doors_env(monkeypatch):
        seed_tenant()
        yield


def _block(admin: Login, sub: str = _BLOCKED) -> None:
    made = rest(admin, "POST", _ROUTE, json={"sub": sub, "reason": "left the team"})
    assert made.status_code == 201, made.text


def _unblock(login: Login, sub: str = _BLOCKED) -> Any:
    return rest(login, "DELETE", f"{_ROUTE}/{sub}")


def _scopes(sub: str = _BLOCKED) -> list[str]:
    """The scopes of the stored blocks of *sub*: a tenant id, or every tenant."""

    async def _read() -> list[str]:
        async with get_sessionmaker()() as session:
            query = select(PrincipalBlock.scope).where(PrincipalBlock.sub == sub)
            return sorted((await session.execute(query)).scalars().all())

    return asyncio.run(_read())


@pytest.mark.parametrize(("group", "platform_admin"), AS_AN_ADMIN)
def test_a_platform_admin_removes_the_block_of_another_login_as_an_admin(
    group: str, platform_admin: bool
) -> None:
    _block(Login("Admins"))

    got = _unblock(Login(group, platform_admin=platform_admin))

    assert (got.status_code, got.json()) == (200, {"sub": _BLOCKED, "removed": 1})
    assert _scopes() == []


@pytest.mark.parametrize("group", ["Readers", "Operators"])
def test_a_platform_admin_removes_also_the_block_in_every_tenant(group: str) -> None:
    _block(Login("Admins"))
    _block(Login("Admins", platform_admin=True))
    stored = _scopes()

    got = _unblock(Login(group, platform_admin=True))

    assert stored == sorted([BLOCK_SCOPE_ALL, _THIS_TENANT])
    assert (got.status_code, got.json()) == (200, {"sub": _BLOCKED, "removed": 2})
    assert _scopes() == []


def test_an_admin_who_is_no_platform_admin_removes_only_the_block_of_the_tenant() -> None:
    _block(Login("Admins"))
    _block(Login("Admins", platform_admin=True))

    got = _unblock(Login("Admins"))

    assert (got.status_code, got.json()) == (200, {"sub": _BLOCKED, "removed": 1})
    assert _scopes() == [BLOCK_SCOPE_ALL]


@pytest.mark.parametrize("group", ["Readers", "Operators"])
def test_a_person_who_is_no_platform_admin_removes_no_block(group: str) -> None:
    _block(Login("Admins"))

    got = _unblock(Login(group))

    assert (got.status_code, got.json()) == (403, {"detail": "insufficient_role"})
    assert _scopes() == [_THIS_TENANT]


@pytest.mark.parametrize("column", MACHINE_LOGINS)
@pytest.mark.parametrize("group", ["Readers", "Operators"])
def test_a_machine_login_with_the_platform_admin_claim_removes_no_block(
    group: str, column: str
) -> None:
    _block(Login("Admins"))

    got = _unblock(Login(group, column=column, platform_admin=True))

    assert (got.status_code, got.json()) == (403, {"detail": "insufficient_role"})
    assert _scopes() == [_THIS_TENANT]


def _unblock_own_login(login: Login) -> Any:
    """The login removes its own block, with a reason and a fresh approval sign-in."""
    token = mint_token(login.key, sub=login.sub, fresh_sign_in=True, **login._claims(mcp=False))
    with login.signed_in():
        return login.client.request(
            "DELETE",
            f"{_ROUTE}/{login.sub}",
            json={"reason": "the block was a mistake"},
            headers={"Authorization": f"Bearer {token}"},
        )


@pytest.mark.parametrize("group", ["Readers", "Operators"])
def test_a_platform_admin_who_is_blocked_in_the_tenant_removes_only_their_own_block(
    group: str,
) -> None:
    login = Login(group, platform_admin=True)
    _block(Login("Admins"))
    _block(Login("Admins"), sub=login.sub)

    of_another_login = _unblock(login)
    stored = (_scopes(), _scopes(login.sub))
    own = _unblock_own_login(login)

    assert of_another_login.status_code == 403, of_another_login.text
    assert of_another_login.json() == {"detail": f"principal_blocked: {PRINCIPAL_BLOCKED_MESSAGE}"}
    assert stored == ([_THIS_TENANT], [_THIS_TENANT])
    assert (own.status_code, own.json()) == (200, {"sub": login.sub, "removed": 1})
    assert (_scopes(), _scopes(login.sub)) == ([_THIS_TENANT], [])
