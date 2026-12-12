# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Checks that moved to the role helper and give the answer they gave before.

Some checks already counted a platform admin as an Admin, or hold for an
agent login only. They read the one helper now
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`), so
that there is one rule. Their answers are the same:

* the role ceiling of an agent's call in the agent permission gate
  (:func:`~meho_backplane.auth.permissions.resolve_verdict`): an agent
  login keeps its own role, also with the platform admin claim;
* the three admin checks that said "an Admin of the tenant, or a platform
  admin": who may approve a change of rights, who may stop a run of another
  login, and who may read the first-start list.
"""

from __future__ import annotations

import asyncio
import itertools
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from meho_backplane.auth.operator import (
    MACHINE_PRINCIPAL_KINDS,
    Operator,
    PrincipalKind,
    TenantRole,
    may_stop_run,
)
from meho_backplane.auth.permissions import resolve_verdict
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, PermissionVerdict, Tenant
from meho_backplane.first_start import may_see_first_start
from tests._hard_to_undo_helpers import finish, start

_TENANT = uuid.UUID("00000000-0000-0000-0000-00000000e0e1")
_AGENT = "agent:role-ceiling"


def _login(role: TenantRole, **fields: Any) -> Operator:
    return Operator(
        sub="login-1",
        name=None,
        email=None,
        raw_jwt="made-up-token",
        tenant_id=_TENANT,
        tenant_role=role,
        **fields,
    )


# -- the role ceiling of an agent's call -----------------------------------------


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The settings the gate reads."""
    start(monkeypatch)
    yield
    finish()


def _agent_verdict(role: TenantRole, *, platform_admin: bool) -> tuple[PermissionVerdict, str]:
    """The answer of the gate for a safe operation that a grant lets the agent run."""
    agent = _login(
        role, principal_kind=PrincipalKind.AGENT, client_id=_AGENT, platform_admin=platform_admin
    )

    async def _ask() -> tuple[PermissionVerdict, str]:
        async with get_sessionmaker()() as session:
            if await session.get(Tenant, _TENANT) is None:
                session.add(Tenant(id=_TENANT, slug="role-ceiling", name="Tenant role ceiling"))
                session.add(
                    AgentPermission(
                        tenant_id=_TENANT,
                        principal_sub=_AGENT,
                        op_pattern="example.read",
                        verdict=PermissionVerdict.AUTO_EXECUTE.value,
                        target_scope="*",
                        created_by_sub="an-admin",
                    )
                )
                await session.flush()
            return await resolve_verdict(
                session=session,
                operator=agent,
                op_id="example.read",
                safety_level="safe",
                target_id=None,
            )

    return asyncio.run(_ask())


@pytest.mark.usefixtures("settings")
@pytest.mark.parametrize("platform_admin", [False, True], ids=["plain", "platform_admin_claim"])
def test_an_agent_login_in_the_readers_group_keeps_the_ceiling_of_a_reader(
    platform_admin: bool,
) -> None:
    verdict, reason = _agent_verdict(TenantRole.READ_ONLY, platform_admin=platform_admin)

    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert "tightened by role ceiling (read_only" in reason


@pytest.mark.usefixtures("settings")
@pytest.mark.parametrize("platform_admin", [False, True], ids=["plain", "platform_admin_claim"])
@pytest.mark.parametrize("role", [TenantRole.OPERATOR, TenantRole.TENANT_ADMIN])
def test_an_agent_login_above_the_readers_group_has_no_ceiling(
    role: TenantRole, platform_admin: bool
) -> None:
    verdict, reason = _agent_verdict(role, platform_admin=platform_admin)

    assert verdict is PermissionVerdict.AUTO_EXECUTE
    assert "role ceiling" not in reason


# -- the three admin checks --------------------------------------------------------

_EVERY_LOGIN = [
    pytest.param(
        role, platform_admin, kind, chosen, id=f"{role.value}-{platform_admin}-{kind}-{chosen}"
    )
    for role, platform_admin, kind, chosen in itertools.product(
        TenantRole, (False, True), PrincipalKind, (True, False)
    )
]


@pytest.mark.parametrize(("role", "platform_admin", "kind", "chosen"), _EVERY_LOGIN)
def test_the_admin_checks_answer_as_before(
    role: TenantRole, platform_admin: bool, kind: PrincipalKind, chosen: bool
) -> None:
    login = _login(role, platform_admin=platform_admin, principal_kind=kind, tenant_chosen=chosen)
    person = kind not in MACHINE_PRINCIPAL_KINDS
    # The rule in the words it had before: an Admin of the tenant, or a platform admin.
    admin = role is TenantRole.TENANT_ADMIN or platform_admin

    assert login.may_approve_rights_change() is (admin and chosen and person)
    assert may_stop_run(login, "another-login") is (admin and chosen and person)
    assert may_stop_run(login, login.sub) is True
    if chosen:
        # The two callers of this check pass only a login with a chosen tenant.
        assert may_see_first_start(login) is (admin and person)
