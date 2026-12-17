# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A confirmed read of an imported API counts as a read step (#8018).

A step of a multi-step operation is a read only when the row the call would
use says so: the tenant's own row first, then the built-in row. So:

* an imported step whose confirmed effect is ``read`` is a read step, and a
  Reader runs a multi-step read whose steps are all such reads;
* an imported step with no confirmed effect, with the effect ``change``,
  with a credential class that writes, or with no row at all is a change;
* a tenant's own row counts for that tenant only, also when it declares a
  change under the key of a built-in read;
* a registration that is rolled back leaves no declared read behind;
* a connector with a product name and no version is found the way the
  dispatcher finds it.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from unittest.mock import AsyncMock

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.declared_effects import is_declared_read
from meho_backplane.operations.governed_subops import (
    register_governed_subops,
    registered_governed_subop_surfaces,
    reset_governed_subop_registry,
)
from meho_backplane.operations.role_floors import asks_for_change
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.operations.write_steps import is_write_step
from meho_backplane.policy.stamp import take_rule
from meho_backplane.settings import get_settings
from tests._declared_rows import store_step_row

_TENANT = uuid.UUID("77777777-8018-4000-8000-000000000001")
_OTHER_TENANT = uuid.UUID("77777777-8018-4000-8000-000000000002")
_CONNECTOR = "apibox-1.x"
_STEP = "GET:/things/{id}"
_PARENT = "apibox.composite.thing_report"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    before = registered_governed_subop_surfaces()
    yield
    get_settings.cache_clear()
    reset_governed_subop_registry()
    for op_id, surfaces in before.items():
        for surface in surfaces:
            register_governed_subops(
                composite_op_id=op_id,
                connector_id=surface.connector_id,
                sub_op_ids=surface.sub_op_ids,
            )


def _parent(
    product: str = "apibox", version: str = "1.x", impl_id: str = "apibox"
) -> EndpointDescriptor:
    """The row of a multi-step read whose own facts say no change."""
    return EndpointDescriptor(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=_PARENT,
        source_kind="composite",
        safety_level="safe",
        requires_approval=False,
        parameter_schema={},
        effect="read",
        changes_rights=False,
        credential="none",
    )


def _list_step(connector_id: str = _CONNECTOR) -> None:
    register_governed_subops(
        composite_op_id=_PARENT, connector_id=connector_id, sub_op_ids=(_STEP,)
    )


def _reader(tenant_id: uuid.UUID) -> Operator:
    return Operator(
        sub="reader-8018",
        raw_jwt="header.payload.signature",
        tenant_id=tenant_id,
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=PrincipalKind.USER,
        token_checked=True,
    )


async def _reader_rule(tenant_id: uuid.UUID, parent: EndpointDescriptor) -> str | None:
    """The rule the gate keeps for a Reader's call of *parent*, as ``source:rule``."""
    answer, reason = await policy_gate(
        operator=_reader(tenant_id),
        descriptor=parent,
        target=None,
        connector_id=_CONNECTOR,
        params={},
        decide_only=True,
    )
    kept = take_rule()
    rule = None if kept is None else f"{kept.source}:{kept.rule_id}"
    if rule == "gate:reader_change":
        assert answer is PermissionVerdict.DENY, reason
    return rule


async def test_a_confirmed_imported_read_is_a_read_step_and_a_reader_runs_the_parent() -> None:
    await store_step_row(_CONNECTOR, _STEP, "read", source_kind="ingested")
    _list_step()

    assert await is_declared_read(_TENANT, _CONNECTOR, _STEP) is True
    assert await is_write_step(_TENANT, _CONNECTOR, _STEP) is False
    assert await asks_for_change(_TENANT, _parent(), {}) is False
    assert await _reader_rule(_TENANT, _parent()) != "gate:reader_change"


@pytest.mark.parametrize("effect", [None, "change"])
async def test_an_imported_step_with_no_confirmed_read_is_a_change(effect: str | None) -> None:
    await store_step_row(_CONNECTOR, _STEP, effect, source_kind="ingested")
    _list_step()

    assert await is_declared_read(_TENANT, _CONNECTOR, _STEP) is False
    assert await is_write_step(_TENANT, _CONNECTOR, _STEP) is True
    assert await asks_for_change(_TENANT, _parent(), {}) is True
    assert await _reader_rule(_TENANT, _parent()) == "gate:reader_change"


async def test_a_step_with_no_row_is_a_change() -> None:
    _list_step()

    assert await is_declared_read(_TENANT, _CONNECTOR, _STEP) is False
    assert await is_write_step(_TENANT, _CONNECTOR, _STEP) is True
    assert await asks_for_change(_TENANT, _parent(), {}) is True


async def test_an_imported_read_whose_class_writes_a_credential_is_a_change() -> None:
    await store_step_row(
        _CONNECTOR, _STEP, "read", source_kind="ingested", op_class="credential_write"
    )
    _list_step()

    assert await is_declared_read(_TENANT, _CONNECTOR, _STEP) is False
    assert await asks_for_change(_TENANT, _parent(), {}) is True


@pytest.mark.parametrize(("connector_id", "op_id"), [("", _STEP), (_CONNECTOR, ""), ("", "")])
async def test_an_empty_connector_or_op_id_is_no_declared_read(
    connector_id: str, op_id: str
) -> None:
    await store_step_row(_CONNECTOR, _STEP, "read", source_kind="ingested")

    assert await is_declared_read(_TENANT, connector_id, op_id) is False
    assert await is_write_step(_TENANT, connector_id, op_id) is True


async def test_a_tenant_s_own_confirmed_read_counts_for_that_tenant_only() -> None:
    """The built-in row has no confirmed effect; the tenant's own copy confirms ``read``."""
    await store_step_row(_CONNECTOR, _STEP, None, source_kind="ingested")
    await store_step_row(_CONNECTOR, _STEP, "read", source_kind="ingested", tenant_id=_TENANT)
    _list_step()

    assert await asks_for_change(_TENANT, _parent(), {}) is False
    assert await asks_for_change(_OTHER_TENANT, _parent(), {}) is True
    assert await is_write_step(_TENANT, _CONNECTOR, _STEP) is False
    assert await is_write_step(_OTHER_TENANT, _CONNECTOR, _STEP) is True
    assert await _reader_rule(_TENANT, _parent()) != "gate:reader_change"
    assert await _reader_rule(_OTHER_TENANT, _parent()) == "gate:reader_change"


async def test_a_tenant_s_own_change_under_a_built_in_read_makes_the_parent_a_change() -> None:
    """The built-in row is a read; the tenant's own row under the same key declares a change."""
    await store_step_row(_CONNECTOR, _STEP, "read", source_kind="ingested")
    await store_step_row(_CONNECTOR, _STEP, "change", source_kind="ingested", tenant_id=_TENANT)
    _list_step()

    assert await asks_for_change(_TENANT, _parent(), {}) is True
    assert await asks_for_change(_OTHER_TENANT, _parent(), {}) is False
    assert await _reader_rule(_TENANT, _parent()) == "gate:reader_change"
    assert await _reader_rule(_OTHER_TENANT, _parent()) != "gate:reader_change"


async def test_a_connector_with_a_product_name_alone_is_found_like_the_dispatcher_finds_it() -> (
    None
):
    await store_step_row("plainbox", _STEP, "read", source_kind="ingested")
    _list_step("plainbox")
    parent = _parent("plainbox", "", "")

    assert await is_declared_read(_TENANT, "plainbox", _STEP) is True
    assert await asks_for_change(_TENANT, parent, {}) is False
    # A version-suffixed name of the same product is another connector: no row, a change.
    assert await is_declared_read(_TENANT, "plainbox-1.x", _STEP) is False


async def _peek(target: object, params: dict[str, object]) -> dict[str, object]:
    return {}


@pytest.mark.parametrize("commits", [True, False])
async def test_a_registration_that_is_rolled_back_leaves_no_declared_read(commits: bool) -> None:
    op_id = "apibox.thing.peek"
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384

    async with get_sessionmaker()() as session:
        await register_typed_operation(
            product="apibox",
            version="1.x",
            impl_id="apibox",
            op_id=op_id,
            handler=_peek,
            summary="Peek at a thing.",
            description="Reads one thing of a made-up product.",
            parameter_schema={"type": "object", "properties": {}},
            when_to_use=None,
            safety_level="safe",
            effect="read",
            changes_rights=False,
            credential="none",
            caller_address=False,
            deletes=False,
            cannot_be_undone=False,
            runs_caller_code=False,
            turns_off_safeguard=False,
            interrupts_service=False,
            session=session,
            embedding_service=embedding,
        )
        if commits:
            await session.commit()
        else:
            await session.rollback()

    assert await is_declared_read(_TENANT, _CONNECTOR, op_id) is commits
