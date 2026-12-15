# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step reads only the rows of its operation that the tenant may use.

When the tenant has its own copy of a connector, only that copy counts
(:func:`~meho_backplane.operations._lookup.visible_scope_clause`): the
built-in rows of that connector are hidden from the tenant. A step whose
operation is in the built-in rows but not in the tenant's copy is a step
the tenant may not use: the call of the multi-step operation is refused
before it runs, the answer names the step, the step is not sent, and no
approval request is made.

The test drives ``dispatch`` as an agent login with the Reader role. The
tenant's copy of the connector holds the multi-step operation and leaves
out its step; the built-in rows store that step as a plain read.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor
from meho_backplane.operations._lookup import NOT_IN_TENANT_COPY, lookup_descriptor
from meho_backplane.operations.call_level import with_stored_facts

from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from .test_read_only_profile_declared_change import (
    _PLAIN_READ,
    _PLAIN_READ_AS_STEP,
    _RAN,
    _env,
    _readers_agent_call,
    stored,
    stored_reader_kinds,
)

__all__ = ["_env", "stored", "stored_reader_kinds"]


async def _tenant_copy_without_the_step() -> None:
    """The tenant's own copy of the connector: the multi-step operation, and not its step."""
    async with get_sessionmaker()() as session:
        built_in = (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.op_id == _PLAIN_READ_AS_STEP,
                    EndpointDescriptor.tenant_id.is_(None),
                )
            )
        ).scalar_one()
        copy = {
            column.key: getattr(built_in, column.key)
            for column in EndpointDescriptor.__table__.columns
            if column.key not in ("id", "tenant_id")
        }
        session.add(
            EndpointDescriptor(id=uuid.uuid4(), tenant_id=uuid.UUID(DEFAULT_TENANT_ID), **copy)
        )
        await session.commit()


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_step_hidden_from_the_tenant_is_a_change() -> None:
    await _tenant_copy_without_the_step()

    result = await _readers_agent_call(_PLAIN_READ_AS_STEP)

    assert result.status == "denied", result
    assert (
        f"{_PLAIN_READ_AS_STEP!r} runs nothing, because its step {_PLAIN_READ!r} is not "
        f"available: {NOT_IN_TENANT_COPY}."
    ) in str(result.error), result
    assert _RAN == [], "neither the operation nor its step runs"


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_hidden_step_makes_no_approval_request() -> None:
    await _tenant_copy_without_the_step()

    result = await _readers_agent_call(_PLAIN_READ_AS_STEP)

    assert result.status == "denied", result
    async with get_sessionmaker()() as session:
        requests = (await session.execute(select(ApprovalRequest))).scalars().all()
    assert list(requests) == [], "no approval request is made"
    assert f"step {_PLAIN_READ}" not in _RAN, "the step is not sent"


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_step_the_tenant_may_use_keeps_its_stored_read() -> None:
    """The control: with no tenant copy, the built-in row counts, and the step runs."""
    result = await _readers_agent_call(_PLAIN_READ_AS_STEP)

    assert result.status == "ok", result
    assert [_PLAIN_READ_AS_STEP, f"step {_PLAIN_READ}"] == _RAN


@pytest.mark.usefixtures("stored_reader_kinds")
async def test_a_direct_call_keeps_the_row_its_lookup_found() -> None:
    """A row a lookup found is stored, so the stored-row lookup of a step never replaces it."""
    await _tenant_copy_without_the_step()
    tenant_id = uuid.UUID(DEFAULT_TENANT_ID)
    found = await lookup_descriptor(
        tenant_id=tenant_id,
        product="roprofile",
        version="1.x",
        impl_id="roprofile",
        op_id=_PLAIN_READ_AS_STEP,
    )
    hidden = await lookup_descriptor(
        tenant_id=tenant_id,
        product="roprofile",
        version="1.x",
        impl_id="roprofile",
        op_id=_PLAIN_READ,
    )

    assert found is not None
    assert found.tenant_id == tenant_id
    assert await with_stored_facts(tenant_id, found) is found
    assert hidden is None, "a direct call of the step's operation finds no row, as before"
