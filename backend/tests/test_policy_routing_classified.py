# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A stored classification and routing change no real call.

The install's file gives the operation a category and routes that
category. No call reads either: the looked-up row has no category, and a
call or a step that waits for approval stores no group kinds.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, OperationPolicyOverride, TenantPolicy
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations.approval_queue import approve_request
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.document import file_sha256
from meho_backplane.policy.service import apply_policy, build_plan
from meho_backplane.policy.store import ClassificationEdit, set_classification
from meho_backplane.settings import get_settings
from tests._people_behind_helpers import give_known_person

_TENANT = uuid.UUID("00000000-0000-0000-0000-000000006437")
_FIX = {"product": "clsroute", "version": "1.x", "impl_id": "clsroute"}
_CONNECTOR = "clsroute-1.x"
_OP = "clsroute.switch.port.set"

_NETWORK_TO_SA: dict[str, Any] = {
    "classifications": [{"match": {"connector": _CONNECTOR}, "category": "network"}],
    "routing": [{"match": {"category": "network"}, "approvers": ["Operators", "Admins"]}],
}

_CALL: dict[str, Any] = {"connector_id": _CONNECTOR, "op_id": _OP, "params": {}}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
async def _known_person_behind(_settings_env: None) -> None:
    """The service login has a known person behind it, who approves nothing here."""
    await give_known_person(_service())


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {}


async def _register(embedding: AsyncMock) -> None:
    """A ``caution`` op: a service call waits for a person."""
    await register_typed_operation(
        **_FIX,
        op_id=_OP,
        handler=_handler,
        summary="Fixture operation.",
        description="Fixture operation.",
        parameter_schema={"type": "object", "properties": {}},
        group_key="switches",
        when_to_use="Fixture group.",
        safety_level="caution",
        embedding_service=embedding,
    )


async def _store_policy(document: dict[str, Any]) -> None:
    async with get_sessionmaker()() as session:
        session.add(TenantPolicy(tenant_id=None, document=document, set_by_sub="fixture"))
        await session.commit()


def _service() -> Operator:
    return Operator(
        sub="svc:routed",
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )


async def _request() -> ApprovalRequest:
    """The one request the call made."""
    async with get_sessionmaker()() as session:
        row: ApprovalRequest = (
            await session.execute(select(ApprovalRequest).where(ApprovalRequest.op_id == _OP))
        ).scalar_one()
        return row


@pytest.mark.asyncio
async def test_the_looked_up_row_carries_no_category(embedding: AsyncMock) -> None:
    await _register(embedding)
    await _store_policy(_NETWORK_TO_SA)

    descriptor = await lookup_descriptor(tenant_id=_TENANT, op_id=_OP, **_FIX)

    assert descriptor is not None
    assert descriptor.policy_category is None


@pytest.mark.asyncio
async def test_a_waiting_call_stores_no_group_kinds(embedding: AsyncMock) -> None:
    await _register(embedding)
    await _store_policy(_NETWORK_TO_SA)

    call = await call_operation(_service(), _CALL)

    assert call["status"] == "awaiting_approval", call
    row = await _request()
    assert row.approver_roles is None
    assert row.approver_rule is None


@pytest.mark.asyncio
async def test_a_waiting_step_stores_no_group_kinds() -> None:
    """The step gate of a multi-step operation stores no group kinds either."""
    await _store_policy(_NETWORK_TO_SA)

    gate = await enforce_subop_policy(
        operator=_service(),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=True,
        target=None,
        params={},
    )

    assert gate is not None
    assert gate.status == "awaiting_approval", gate
    row = await _request()
    assert row.approver_roles is None
    assert row.approver_rule is None


# ---------------------------------------------------------------------------
# A tenant that moves the operation to another category
# ---------------------------------------------------------------------------

_ALL = "[Operators, Admins]"
_INSTALL_FILE = (
    "policy: v1\n"
    "classifications:\n"
    "  - {match: {connector: 'clsroute-*'}, category: network}\n"
    "routing:\n"
    "  - {match: {category: network}, approvers: [Admins]}\n"
)
_MOVE = f"{{match: {{connector: {_CONNECTOR}, op: {_OP}}}, category: {{}}}}"


def _tenant_file(category: str, *, move: bool = True, own: bool = False) -> str:
    lines = ["policy: v1"]
    if own:
        lines.append(f"taxonomy: {{categories: [{category}]}}")
    if move:
        lines += ["classifications:", "  - " + _MOVE.replace("{}", category)]
    lines += ["routing:", f"  - {{match: {{category: {category}}}, approvers: {_ALL}}}"]
    return "\n".join(lines) + "\n"


async def _import(content: str, tenant_id: uuid.UUID | None = None) -> None:
    """Import *content* the way ``meho policy import`` does; the import must accept it."""
    scope = "install" if tenant_id is None else "tenant"
    raw = content.encode()
    async with get_sessionmaker()() as session, session.begin():
        plan = await build_plan(session, scope=scope, tenant_id=tenant_id, content=raw)
        assert plan.mistakes == []
        await apply_policy(
            session,
            scope=scope,
            tenant_id=tenant_id,
            content=raw,
            expected_sha256=file_sha256(raw),
            based_on=plan.based_on,
            imported_by="admin-a",
            approved_by="admin-b",
        )


async def _move_by_file_to_storage() -> None:
    await _import(_tenant_file("storage"), _TENANT)


async def _move_by_file_to_own_category() -> None:
    await _import(_tenant_file("mine", own=True), _TENANT)


async def _move_by_single_edit() -> None:
    await _import(_tenant_file("storage", move=False), _TENANT)
    edit = ClassificationEdit(
        match={"connector": _CONNECTOR, "op": _OP},
        category="storage",
        labels=None,
        always_wait=None,
    )
    async with get_sessionmaker()() as session, session.begin():
        await set_classification(session, tenant_id=_TENANT, set_by_sub="admin-a", edit=edit)


async def _move_by_override() -> None:
    await _import(_tenant_file("storage", move=False), _TENANT)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            OperationPolicyOverride(
                tenant_id=_TENANT, op_id=_OP, category="storage", set_by_sub="admin-a", **_FIX
            )
        )


async def _move_by_database_row() -> None:
    document = {
        "classifications": [{"match": {"connector": _CONNECTOR, "op": _OP}, "category": "storage"}],
        "routing": [
            {
                "match": {"category": "storage"},
                "approvers": ["Operators", "Admins"],
            }
        ],
    }
    async with get_sessionmaker()() as session:
        session.add(TenantPolicy(tenant_id=_TENANT, document=document, set_by_sub="fixture"))
        await session.commit()


_MOVES = {
    "file-storage": (_move_by_file_to_storage, "storage"),
    "file-own-category": (_move_by_file_to_own_category, "mine"),
    "single-edit": (_move_by_single_edit, "storage"),
    "override": (_move_by_override, "storage"),
    "database-row": (_move_by_database_row, "storage"),
}


def _person(sub: str, role: TenantRole) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=role,
        principal_kind=PrincipalKind.USER,
    )


async def _approve(request_id: uuid.UUID, person: Operator) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=person, params={})
        await session.commit()
        return request


# ---------------------------------------------------------------------------
# The install's classification gives the operation two categories
# ---------------------------------------------------------------------------

_INSTALL_TWO_CATEGORIES = (
    "policy: v1\n"
    "classifications:\n"
    "  - {match: {connector: 'clsroute-*'}, category: network}\n"
    "  - {match: {connector: 'clsroute-?.x'}, category: storage}\n"
    "routing:\n"
    "  - {match: {category: network}, approvers: [Admins]}\n"
    "  - {match: {category: storage}, approvers: [Admins]}\n"
)
