# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An operation a person switched off stays off only in its own copy of the connector.

When a group or connector is switched on, the operations a person switched
off one by one (``edit_op`` ``is_enabled=False``) stay off. MEHO reads those
choices from the ``edit_op`` audit rows. These tests check that it reads only
the rows of the copy being switched on: another tenant's choice for the same
``op_id``, or a choice made on the built-in copy, never changes it.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, update

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor, OperationGroup
from meho_backplane.operations.ingest import ReviewService
from meho_backplane.operations.ingest._internals import (
    OP_EDIT_OP,
    _edit_of_copy,
    write_audit_row,
)
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts

_CONNECTOR = "vmware-rest-9.0"
_OP = "GET:/api/v1/group-0/0"
_OTHER_OP = "GET:/api/v1/group-0/1"


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Set the settings an :class:`Operator` needs."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _operator(tenant_id: uuid.UUID, *, platform_admin: bool = False) -> Operator:
    return Operator(
        sub=f"test-operator-{uuid.uuid4()}",
        name="Test Operator",
        email=None,
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        platform_admin=platform_admin,
    )


async def _seed_copy(tenant_id: uuid.UUID | None) -> None:
    """Add one staged group with two switched-off operations to the copy of *tenant_id*."""
    async with get_sessionmaker()() as session:
        group_id = uuid.uuid4()
        session.add(
            OperationGroup(
                id=group_id,
                tenant_id=tenant_id,
                product="vmware",
                version="9.0",
                impl_id="vmware-rest",
                group_key="group-0",
                name="Group 0",
                when_to_use="Use group 0 for things.",
                review_status="staged",
            )
        )
        for op_id in (_OP, _OTHER_OP):
            session.add(
                EndpointDescriptor(
                    tenant_id=tenant_id,
                    product="vmware",
                    version="9.0",
                    impl_id="vmware-rest",
                    op_id=op_id,
                    source_kind="ingested",
                    method="GET",
                    path=op_id.removeprefix("GET:"),
                    group_id=group_id,
                    summary=f"Operation {op_id}",
                    is_enabled=False,
                    **confirmed_facts("GET"),
                )
            )
        await session.commit()


async def _enabled(tenant_id: uuid.UUID | None) -> dict[str, bool]:
    async with get_sessionmaker()() as session:
        stmt = select(EndpointDescriptor)
        if tenant_id is None:
            stmt = stmt.where(EndpointDescriptor.tenant_id.is_(None))
        else:
            stmt = stmt.where(EndpointDescriptor.tenant_id == tenant_id)
        return {op.op_id: op.is_enabled for op in (await session.execute(stmt)).scalars()}


async def _edit_payloads() -> list[dict[str, object]]:
    async with get_sessionmaker()() as session:
        stmt = select(AuditLog).where(AuditLog.path == OP_EDIT_OP).order_by(AuditLog.occurred_at)
        return [row.payload for row in (await session.execute(stmt)).scalars()]


async def test_other_tenants_newer_switch_on_does_not_undo_a_switch_off() -> None:
    """Tenant B switches the same op on after tenant A switched it off: A's op stays off."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _seed_copy(tenant_a)
    await _seed_copy(tenant_b)
    service_a = ReviewService(_operator(tenant_a))
    service_b = ReviewService(_operator(tenant_b))

    await service_a.edit_op(_CONNECTOR, _OP, tenant_id=tenant_a, is_enabled=False)
    await service_b.edit_op(_CONNECTOR, _OP, tenant_id=tenant_b, is_enabled=False)
    await service_b.edit_op(_CONNECTOR, _OP, tenant_id=tenant_b, is_enabled=True)

    await service_a.enable_connector(_CONNECTOR, tenant_id=tenant_a)

    assert await _enabled(tenant_a) == {_OP: False, _OTHER_OP: True}


async def test_other_tenants_switch_off_does_not_hold_an_op_off() -> None:
    """Only tenant B switched the op off: tenant A's group switch-on turns A's op on."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _seed_copy(tenant_a)
    await _seed_copy(tenant_b)
    await ReviewService(_operator(tenant_b)).edit_op(
        _CONNECTOR, _OP, tenant_id=tenant_b, is_enabled=False
    )

    await ReviewService(_operator(tenant_a)).enable_group(_CONNECTOR, "group-0", tenant_id=tenant_a)

    assert await _enabled(tenant_a) == {_OP: True, _OTHER_OP: True}
    assert await _enabled(tenant_b) == {_OP: False, _OTHER_OP: False}


async def test_tenant_copy_switch_on_does_not_undo_a_built_in_switch_off() -> None:
    """A platform admin switches a built-in op off; a tenant's own copy switches it on later."""
    admin_tenant, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _seed_copy(None)
    await _seed_copy(tenant_b)
    admin = ReviewService(_operator(admin_tenant, platform_admin=True))
    service_b = ReviewService(_operator(tenant_b))

    await admin.edit_op(_CONNECTOR, _OP, tenant_id=None, is_enabled=False)
    await service_b.edit_op(_CONNECTOR, _OP, tenant_id=tenant_b, is_enabled=False)
    await service_b.edit_op(_CONNECTOR, _OP, tenant_id=tenant_b, is_enabled=True)

    await admin.enable_connector(_CONNECTOR, tenant_id=None)

    assert await _enabled(None) == {_OP: False, _OTHER_OP: True}


async def test_built_in_switch_off_does_not_hold_the_admins_own_tenant_copy_off() -> None:
    """A platform admin's built-in switch-off is written in their tenant but is not that copy's."""
    admin_tenant = uuid.uuid4()
    await _seed_copy(None)
    await _seed_copy(admin_tenant)
    admin = ReviewService(_operator(admin_tenant, platform_admin=True))

    await admin.edit_op(_CONNECTOR, _OP, tenant_id=None, is_enabled=False)
    await admin.enable_connector(_CONNECTOR, tenant_id=admin_tenant)

    assert await _enabled(admin_tenant) == {_OP: True, _OTHER_OP: True}
    assert await _enabled(None) == {_OP: False, _OTHER_OP: False}


async def test_edit_audit_row_names_the_tenant_of_the_edited_row() -> None:
    """The ``edit_op`` audit row says whose row changed; a built-in row says ``None``."""
    tenant_a = uuid.uuid4()
    await _seed_copy(None)
    await _seed_copy(tenant_a)
    admin = ReviewService(_operator(tenant_a, platform_admin=True))

    await admin.edit_op(_CONNECTOR, _OP, tenant_id=tenant_a, is_enabled=False)
    await admin.edit_op(_CONNECTOR, _OP, tenant_id=None, is_enabled=False)
    await admin.edit_op(_CONNECTOR, _OP, tenant_id=tenant_a, custom_description="Lists things.")

    payloads = await _edit_payloads()
    assert [p.get("row_tenant_id", "absent") for p in payloads] == [str(tenant_a), None, "absent"]


async def _old_edit_row(tenant_id: uuid.UUID, is_enabled: bool, **fields: object) -> None:
    """Write an ``edit_op`` audit row the way older MEHO versions did, without ``row_tenant_id``."""
    async with get_sessionmaker()() as session:
        await write_audit_row(
            session,
            operator_sub=f"test-operator-{tenant_id}",
            operator_tenant_id=tenant_id,
            op_id=OP_EDIT_OP,
            payload={
                "connector_id": _CONNECTOR,
                "op_id": _OP,
                "is_enabled_set_to": is_enabled,
                **fields,
            },
        )
        await session.commit()


async def test_older_audit_row_of_another_tenant_is_not_read() -> None:
    """An audit row without ``row_tenant_id`` counts only in the tenant that wrote it."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _seed_copy(tenant_a)
    await _old_edit_row(tenant_b, False)

    await ReviewService(_operator(tenant_a)).enable_connector(_CONNECTOR, tenant_id=tenant_a)

    assert await _enabled(tenant_a) == {_OP: True, _OTHER_OP: True}


async def test_old_switch_on_that_names_no_copy_does_not_undo_a_built_in_switch_off() -> None:
    """Old rows name neither copy: tenant B's later switch-on cannot turn the built-in op on."""
    admin_tenant, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _seed_copy(None)
    await _old_edit_row(admin_tenant, False)
    await _old_edit_row(tenant_b, True)

    admin = ReviewService(_operator(admin_tenant, platform_admin=True))
    await admin.enable_connector(_CONNECTOR, tenant_id=None)

    assert await _enabled(None) == {_OP: False, _OTHER_OP: True}


async def test_old_switch_on_that_names_no_copy_keeps_the_own_tenant_op_off() -> None:
    """Fail closed: an old switch-on that names no copy is not trusted, even in the same tenant."""
    tenant_a = uuid.uuid4()
    await _seed_copy(tenant_a)
    await _old_edit_row(tenant_a, False)
    await _old_edit_row(tenant_a, True)

    await ReviewService(_operator(tenant_a)).enable_connector(_CONNECTOR, tenant_id=tenant_a)

    assert await _enabled(tenant_a) == {_OP: False, _OTHER_OP: True}


async def test_switch_on_after_an_old_row_that_names_no_copy_turns_the_op_on() -> None:
    """A newer row that names the copy wins over an old switch-off that names no copy."""
    tenant_a = uuid.uuid4()
    await _seed_copy(tenant_a)
    await _old_edit_row(tenant_a, False)
    await ReviewService(_operator(tenant_a)).edit_op(
        _CONNECTOR, _OP, tenant_id=tenant_a, is_enabled=True
    )

    await ReviewService(_operator(tenant_a)).enable_connector(_CONNECTOR, tenant_id=tenant_a)

    assert await _enabled(tenant_a) == {_OP: True, _OTHER_OP: True}


@pytest.mark.parametrize("order", [(False, True), (True, False)])
async def test_switch_off_wins_when_two_edits_have_the_same_time(order: tuple[bool, bool]) -> None:
    """Two edits of the same copy at the same moment: the op stays off, in either order."""
    tenant_a = uuid.uuid4()
    await _seed_copy(tenant_a)
    for is_enabled in order:
        await _old_edit_row(tenant_a, is_enabled, scope="tenant")
    async with get_sessionmaker()() as session:
        await session.execute(
            update(AuditLog)
            .where(AuditLog.path == OP_EDIT_OP)
            .values(occurred_at=datetime(2026, 1, 1, tzinfo=UTC))
        )
        await session.commit()

    await ReviewService(_operator(tenant_a)).enable_connector(_CONNECTOR, tenant_id=tenant_a)

    assert await _enabled(tenant_a) == {_OP: False, _OTHER_OP: True}


_TENANT = uuid.uuid4()


@pytest.mark.parametrize(
    ("payload", "tenant_id", "expected"),
    [
        ({"row_tenant_id": str(_TENANT)}, _TENANT, True),
        ({"row_tenant_id": str(_TENANT)}, None, False),
        ({"row_tenant_id": str(uuid.uuid4())}, _TENANT, False),
        ({"row_tenant_id": None}, None, True),
        ({"row_tenant_id": None}, _TENANT, False),
        # A wrong type matches no copy.
        ({"row_tenant_id": 7}, _TENANT, False),
        ({"row_tenant_id": 7}, None, False),
        ({"row_tenant_id": ""}, None, False),
        # The row tenant wins over the older scope name.
        ({"row_tenant_id": None, "scope": "tenant"}, None, True),
        # Older rows name only the kind of copy.
        ({"scope": "tenant"}, _TENANT, True),
        ({"scope": "tenant"}, None, False),
        ({"scope": "install"}, None, True),
        ({"scope": "install"}, _TENANT, False),
        # A scope that is present but not a known name matches no copy.
        ({"scope": None}, None, False),
        ({"scope": None}, _TENANT, False),
        ({"scope": 7}, None, False),
        ({"scope": ""}, _TENANT, False),
        # Rows older still name neither and count for every copy.
        ({}, _TENANT, True),
        ({}, None, True),
    ],
)
def test_edit_of_copy(
    payload: dict[str, object], tenant_id: uuid.UUID | None, expected: bool
) -> None:
    assert _edit_of_copy(payload, tenant_id) is expected
