# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Who may make a standing grant follows the one approve rule.

A standing grant approves a service login's calls ahead of time. So the
person who makes it must be a person who may approve such a call: the same
role table and the same stricter entries of the stored policy files
(``approvals.levels``) as for the approval of a waiting call.

* With the default policy an Operator makes a grant up to ``dangerous``.
* With ``approvals.levels.dangerous: Admin`` an Operator cannot make a grant
  for a ``dangerous`` operation; an Admin can. A ``caution`` operation keeps
  the Operator.
* A stricter entry for a level a grant never covers changes nothing.
* A Platform Admin entry lets only a Platform Admin make the grant.
* An operation MEHO cannot find yet counts as ``dangerous``.
* The policy of one tenant does not reach the grants of another tenant.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ServicePrincipalGrant, TenantPolicy
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate
from meho_backplane.operations.service_grants import (
    GrantApproveRuleError,
    ServicePrincipalGrantService,
)
from meho_backplane.policy.document import document_of, parse_policy_file
from tests._hard_to_undo_helpers import TENANT, add_connector, finish, start

_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-000000008180")
_PRODUCT = {"product": "grantbox", "version": "1.x", "impl_id": "grantbox"}
_CONNECTOR = "grantbox-1.x"
_SERVICE = "svc:grant-bot"

_NONE: dict[str, Any] = {
    "credential": "none",
    "changes_rights": False,
    "caller_address": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "deletes": False,
    "cannot_be_undone": False,
}
_FACTS: dict[str, dict[str, Any]] = {
    "caution": {**_NONE, "effect": "change"},
    "dangerous": {**_NONE, "effect": "change", "deletes": True},
}

_ROLES: dict[str, tuple[TenantRole, bool]] = {
    "Reader": (TenantRole.READ_ONLY, False),
    "Operator": (TenantRole.OPERATOR, False),
    "Admin": (TenantRole.TENANT_ADMIN, False),
    "Platform Admin": (TenantRole.TENANT_ADMIN, True),
}


def _op_id(level: str) -> str:
    return f"grantbox.box.{level}"


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {"done": True}


async def _register(level: str) -> None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_typed_operation(
        **_PRODUCT,
        op_id=_op_id(level),
        handler=_handler,
        summary="Work on a box.",
        description="Works on one box of a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=level,
        requires_approval=False,
        embedding_service=embedding,
        **_FACTS[level],
    )


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    yield
    finish()


@pytest.fixture
async def ops() -> None:
    for level in _FACTS:
        await _register(level)


async def _store_policy(tenant_id: uuid.UUID, text: str) -> None:
    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None, parsed.mistakes
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(tenant_id=tenant_id, document=document_of(parsed.model), set_by_sub="a")
        )


def _levels(level: str, role: str) -> str:
    return f"policy: v1\napprovals:\n  levels:\n    {level}: {role}\n"


async def _create(op_id: str, role: str, tenant_id: uuid.UUID = TENANT) -> None:
    tenant_role, platform_admin = _ROLES[role]
    await ServicePrincipalGrantService().create(
        tenant_id,
        "grant-maker",
        ServiceGrantCreate(
            principal_sub=_SERVICE, op_id=op_id, connector_id=_CONNECTOR, reason="test"
        ),
        creator_role=tenant_role,
        creator_platform_admin=platform_admin,
    )


async def _grant_ops(tenant_id: uuid.UUID = TENANT) -> list[str]:
    async with get_sessionmaker()() as session:
        rows = await session.scalars(
            select(ServicePrincipalGrant.op_id).where(ServicePrincipalGrant.tenant_id == tenant_id)
        )
        return sorted(rows.all())


@pytest.mark.asyncio
@pytest.mark.parametrize("level", ["caution", "dangerous"])
async def test_with_the_default_policy_an_operator_makes_a_grant(ops: None, level: str) -> None:
    await _create(_op_id(level), "Operator")

    assert await _grant_ops() == [_op_id(level)]


@pytest.mark.asyncio
async def test_an_operator_cannot_grant_a_dangerous_operation_when_the_policy_asks_for_an_admin(
    ops: None,
) -> None:
    await _store_policy(TENANT, _levels("dangerous", "Admin"))

    with pytest.raises(GrantApproveRuleError) as caught:
        await _create(_op_id("dangerous"), "Operator")

    message = caught.value.message
    assert "approves its dangerous calls ahead of time" in message
    assert "an Admin or a Platform Admin" in message
    assert "rule approve:stricter_level" in message
    assert await _grant_ops() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["Admin", "Platform Admin"])
async def test_an_admin_grants_a_dangerous_operation_when_the_policy_asks_for_an_admin(
    ops: None, role: str
) -> None:
    await _store_policy(TENANT, _levels("dangerous", "Admin"))

    await _create(_op_id("dangerous"), role)

    assert await _grant_ops() == [_op_id("dangerous")]


@pytest.mark.asyncio
async def test_a_stricter_dangerous_entry_keeps_the_operator_for_a_caution_operation(
    ops: None,
) -> None:
    await _store_policy(TENANT, _levels("dangerous", "Admin"))

    await _create(_op_id("caution"), "Operator")

    assert await _grant_ops() == [_op_id("caution")]


@pytest.mark.asyncio
async def test_a_stricter_caution_entry_refuses_the_operator_for_a_caution_operation(
    ops: None,
) -> None:
    await _store_policy(TENANT, _levels("caution", "Admin"))

    with pytest.raises(GrantApproveRuleError):
        await _create(_op_id("caution"), "Operator")
    await _create(_op_id("caution"), "Admin")

    assert await _grant_ops() == [_op_id("caution")]


@pytest.mark.asyncio
async def test_a_platform_admin_entry_refuses_an_admin(ops: None) -> None:
    await _store_policy(TENANT, _levels("dangerous", "Platform Admin"))

    with pytest.raises(GrantApproveRuleError, match="only a person who may approve them"):
        await _create(_op_id("dangerous"), "Admin")
    await _create(_op_id("dangerous"), "Platform Admin")

    assert await _grant_ops() == [_op_id("dangerous")]


@pytest.mark.asyncio
async def test_a_reader_never_makes_a_grant(ops: None) -> None:
    """The REST route already refuses a Reader; the service refuses one too."""
    with pytest.raises(GrantApproveRuleError, match="approve:reader_never"):
        await _create(_op_id("caution"), "Reader")

    assert await _grant_ops() == []


@pytest.mark.asyncio
async def test_an_operation_meho_cannot_find_counts_as_dangerous() -> None:
    """No row for the operation yet: the grant is checked at the highest level it can cover."""
    unknown = "grantbox.box.not-loaded-yet"
    await _store_policy(TENANT, _levels("dangerous", "Admin"))

    with pytest.raises(GrantApproveRuleError, match="approves its dangerous calls"):
        await _create(unknown, "Operator")
    await _create(unknown, "Admin")

    assert await _grant_ops() == [unknown]


@pytest.mark.asyncio
async def test_an_operation_meho_cannot_find_keeps_the_operator_with_the_default_policy() -> None:
    unknown = "grantbox.box.not-loaded-yet"

    await _create(unknown, "Operator")

    assert await _grant_ops() == [unknown]


@pytest.mark.asyncio
async def test_the_policy_of_one_tenant_does_not_reach_another_tenant(ops: None) -> None:
    await _store_policy(_OTHER_TENANT, _levels("dangerous", "Admin"))

    await _create(_op_id("dangerous"), "Operator", TENANT)
    with pytest.raises(GrantApproveRuleError):
        await _create(_op_id("dangerous"), "Operator", _OTHER_TENANT)

    assert await _grant_ops(TENANT) == [_op_id("dangerous")]
    assert await _grant_ops(_OTHER_TENANT) == []
