# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A change or a removal of a target is a change of rights inside MEHO.

A target's address and sign-in settings decide where MEHO sends its logins.
So ``targets.update`` and ``targets.remove`` declare ``changes_rights``, like
the operations that change grants. Their stored risk level stays as it is.

Both operations belong to ``targets-registry-1.x``, one of MEHO's own
connectors. So the level in force of both is ``destructive``, with the
high-risk mark on and off (the reason ``inside_meho``): it is the level a
change of rights inside MEHO gets. Then the request always waits, and only an
Admin or a Platform Admin approves it, never an Operator. No level goes down.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import select

from meho_backplane.connectors.targets.ops import (
    TARGETS_REMOVE_OP_ID,
    register_targets_registry_operations,
)
from meho_backplane.connectors.targets.update import (
    TARGETS_UPDATE_OP_ID,
    register_targets_update_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    EndpointDescriptor,
)
from meho_backplane.operations._preview import has_blast_radius_preview
from meho_backplane.operations.attribute_rules import LEVELS, facts_of
from meho_backplane.policy.approve_rule import may_approve
from meho_backplane.policy.level import LevelInForce, level_in_force
from meho_backplane.policy.model import AgentLimits, PolicyCells, decide

from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._targets_helpers import _insert_target, _settings_env  # noqa: F401

_TARGET_OPS = (TARGETS_UPDATE_OP_ID, TARGETS_REMOVE_OP_ID)

#: The risk level each operation has in its code, before and after this change.
_CODE_LEVEL = {TARGETS_UPDATE_OP_ID: "dangerous", TARGETS_REMOVE_OP_ID: "dangerous"}

#: An admin let every agent call run up to the highest outer limit.
_ALL_RUN = PolicyCells("run", "run", "run", "run")
_HIGHEST_LIMITS = AgentLimits(personal_agent="dangerous", service_agent="dangerous")
_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)

#: Both operations cannot be undone and have no preview with the "what else
#: is affected" block, so every call waits; the change of rights inside MEHO
#: then makes them ``destructive``.
_NO_BLOCK_REASONS = ("cannot_be_undone", "no_blast_radius_preview", "inside_meho")


@pytest_asyncio.fixture(autouse=True)
async def _registered(request: pytest.FixtureRequest) -> AsyncIterator[None]:
    request.getfixturevalue("_settings_env")
    embedder = AsyncMock()
    embedder.encode_one.return_value = [0.1] * 384
    embedder.encode.return_value = [[0.1] * 384]
    embedder.dimension = 384
    await register_targets_registry_operations(embedding_service=embedder)
    await register_targets_update_operation(embedding_service=embedder)
    yield


async def _stored(op_id: str) -> EndpointDescriptor:
    async with get_sessionmaker()() as session:
        query = select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
        row = (await session.execute(query)).scalar_one()
        session.expunge(row)
    return row


@pytest.mark.parametrize("op_id", _TARGET_OPS)
async def test_the_declared_facts_say_changes_rights(op_id: str) -> None:
    row = await _stored(op_id)
    assert facts_of(row).changes_rights is True
    assert row.changes_rights is True
    assert row.safety_level == _CODE_LEVEL[op_id]
    assert row.requires_approval is True


@pytest.mark.parametrize("op_id", _TARGET_OPS)
async def test_with_the_mark_on_an_operators_agent_waits_and_only_an_admin_approves(
    op_id: str,
) -> None:
    assert not has_blast_radius_preview(op_id)
    answer = level_in_force(await _stored(op_id), high_risk=True, has_preview=False)
    assert answer == LevelInForce("destructive", _NO_BLOCK_REASONS, always_waits=True)

    waits = decide(
        answer.level,
        "personal_agent",
        "Operator",
        _ALL_RUN,
        _HIGHEST_LIMITS,
        None,
        None,
        always_waits=answer.always_waits,
    )
    assert (waits.answer, waits.rule) == ("wait", "model:destructive_waits")

    assert may_approve("Operator", answer.level, relation="own_agent").yes is False
    assert may_approve("Operator", answer.level, relation="any_agent").yes is False
    assert may_approve("Admin", answer.level, relation="any_agent").yes is True
    assert may_approve("Platform Admin", answer.level, relation="any_agent").yes is True


@pytest.mark.parametrize("op_id", _TARGET_OPS)
async def test_with_the_mark_off_the_level_is_the_one_of_a_change_of_rights(op_id: str) -> None:
    row = await _stored(op_id)
    answer = level_in_force(row, high_risk=False, has_preview=False)
    assert answer == level_in_force(row, high_risk=True, has_preview=False)
    assert answer == LevelInForce("destructive", _NO_BLOCK_REASONS, always_waits=True)
    assert LEVELS.index(answer.level) >= LEVELS.index(_CODE_LEVEL[op_id])


@pytest.mark.parametrize("op_id", _TARGET_OPS)
async def test_without_changes_rights_the_level_would_stay_the_code_level(op_id: str) -> None:
    """The raise comes from ``changes_rights`` alone: the test of the rule, taken out."""
    row = await _stored(op_id)
    row.changes_rights = False
    for high_risk in (False, True):
        assert level_in_force(row, high_risk=high_risk, has_preview=False) == LevelInForce(
            _CODE_LEVEL[op_id], _NO_BLOCK_REASONS[:2], always_waits=True
        )
