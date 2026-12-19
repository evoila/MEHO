# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``targets.probe`` is a ``safe`` read: an agent probes a registered target at once.

After a person approved ``targets.register``, the probe of that target needs
no second approval. A Reader is still refused, another tenant's target is
still the answer of a name with no target, and the probe stays a safe write
for health checks and satellite runners. A row stored by release 0.50
(``caution``, approval on) goes back to ``safe`` at the next registration,
and only that row.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import PrincipalKind, TenantRole
from meho_backplane.connectors.targets.ops import (
    TARGETS_REGISTER_OP_ID,
    TARGETS_REGISTRY_CONNECTOR_ID,
    register_targets_registry_operations,
)
from meho_backplane.connectors.targets.probe import (
    TARGETS_PROBE_OP_ID,
    register_targets_probe_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.op_classes import is_safe_write
from meho_backplane.operations import dispatch
from meho_backplane.operations.targets_probe_upgrade import restore_targets_probe_defaults
from meho_backplane.runner.satellite_tier import SatelliteMintTier, classify_satellite_tier

from ._agent_grants import give_read_everything
from ._probe_waits import make_the_probe_wait
from .test_targets_probe_op import (
    _TENANT_ID,
    _fingerprint,
    _operator,
    _registered_op,
    _seed,
    _settings_env,
    _stored_fingerprint,
    _use_connector,
)

# The autouse fixtures this module takes from the probe op tests.
__all__ = ["_registered_op", "_settings_env"]


def _embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


async def _row() -> EndpointDescriptor:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.op_id == TARGETS_PROBE_OP_ID,
                    EndpointDescriptor.tenant_id.is_(None),
                )
            )
        ).scalar_one()


async def _dispatch(name: str, operator: Any) -> Any:
    return await dispatch(
        operator=operator,
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_PROBE_OP_ID,
        target=None,
        params={"name": name},
    )


async def _approval_requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalRequest))).scalars().all())


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


async def test_registered_as_a_safe_read_with_no_approval() -> None:
    row = await _row()
    assert (row.safety_level, row.requires_approval, row.effect) == ("safe", False, "read")
    # It stores what it found: never a plain read for a check or a runner.
    assert is_safe_write(TARGETS_PROBE_OP_ID)
    assert classify_satellite_tier("safe", op_id=TARGETS_PROBE_OP_ID) is SatelliteMintTier.EXCLUDED


# ---------------------------------------------------------------------------
# Calls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", [PrincipalKind.AGENT, PrincipalKind.SERVICE])
async def test_an_agent_probes_at_once_with_no_approval(kind: PrincipalKind) -> None:
    asked = _use_connector(_fingerprint())
    row = await _seed(f"registered-{kind.value}")
    agent = _operator(f"bot-{kind.value}", kind=kind)
    await give_read_everything(_TENANT_ID, agent.sub)

    result = await _dispatch(f"registered-{kind.value}", agent)

    assert result.status == "ok", result
    assert await _approval_requests() == []
    assert asked == [f"registered-{kind.value}"]
    stored = await _stored_fingerprint(row.id)
    assert stored is not None
    assert stored["version"] == "2.4.1"


async def test_a_reader_is_still_refused_and_nothing_is_stored() -> None:
    asked = _use_connector(_fingerprint())
    row = await _seed("reader-asks")
    reader = _operator("reader-bot", role=TenantRole.READ_ONLY)
    await give_read_everything(_TENANT_ID, reader.sub)

    result = await _dispatch("reader-asks", reader)

    assert result.status != "ok", result
    assert asked == []
    assert await _stored_fingerprint(row.id) is None
    assert await _approval_requests() == []


@pytest.mark.parametrize("level", ["caution", None])
async def test_a_reader_is_refused_when_an_admin_makes_the_probe_wait(level: str | None) -> None:
    # The probe declares a read, but it stores what it found: at a raised
    # level a Reader is refused, and no request waits for a person.
    if level is not None:
        await make_the_probe_wait()
    asked = _use_connector(_fingerprint())
    row = await _seed("reader-raised")
    reader = _operator("reader-raised-bot", role=TenantRole.READ_ONLY)
    await give_read_everything(_TENANT_ID, reader.sub)

    result = await _dispatch("reader-raised", reader)

    assert result.status == "denied", result
    assert asked == []
    assert await _stored_fingerprint(row.id) is None
    assert await _approval_requests() == []


async def test_a_target_whose_registration_still_waits_is_not_probed() -> None:
    await register_targets_registry_operations(embedding_service=_embedding_service())
    asked = _use_connector(_fingerprint())
    person = _operator("person-registers", kind=PrincipalKind.USER, role=TenantRole.TENANT_ADMIN)
    waiting = await dispatch(
        operator=person,
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_REGISTER_OP_ID,
        target=None,
        params={
            "name": "not-approved-yet",
            "product": "keycloak",
            "host": "kc.example",
            "extras": {"managed_realm": "example"},
        },
    )
    assert waiting.status == "awaiting_approval", waiting
    agent = _operator("bot-too-early")
    await give_read_everything(_TENANT_ID, agent.sub)

    result = await _dispatch("not-approved-yet", agent)

    assert result.status == "error", result
    assert result.extras["error_code"] == "no_target"
    assert asked == []
    async with get_sessionmaker()() as session:
        assert (await session.execute(select(TargetORM))).scalars().all() == []


async def test_a_target_of_a_second_tenant_is_not_probed() -> None:
    asked = _use_connector(_fingerprint())
    other_tenant = uuid.uuid4()
    elsewhere = await _seed("same-name", tenant_id=other_tenant)
    agent = _operator("bot-tenant-a")
    await give_read_everything(_TENANT_ID, agent.sub)

    for name in ("same-name", str(elsewhere.id)):
        result = await _dispatch(name, agent)
        assert result.status == "error", result
        assert result.extras["error_code"] == "no_target"

    assert asked == []
    assert await _stored_fingerprint(elsewhere.id) is None


async def test_an_unreachable_system_is_answered_as_unreachable_not_as_a_success() -> None:
    _use_connector(_fingerprint(reachable=False))
    row = await _seed("down-system")
    agent = _operator("bot-down")
    await give_read_everything(_TENANT_ID, agent.sub)

    result = await _dispatch("down-system", agent)

    assert result.status == "ok", result
    assert result.result["reachable"] is False
    assert result.result["version"] is None
    stored = await _stored_fingerprint(row.id)
    assert stored is not None
    assert stored["reachable"] is False


# ---------------------------------------------------------------------------
# The upgrade step
# ---------------------------------------------------------------------------


async def _store_old_values(**changes: Any) -> None:
    """Put the built-in row back to what release 0.50 wrote, with *changes*."""
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.op_id == TARGETS_PROBE_OP_ID,
                    EndpointDescriptor.tenant_id.is_(None),
                )
            )
        ).scalar_one()
        values = {
            "effect": "change",
            "safety_level": "caution",
            "requires_approval": True,
            **changes,
        }
        for name, value in values.items():
            setattr(row, name, value)
        await session.commit()


async def test_a_row_stored_by_release_0_50_goes_back_to_safe() -> None:
    await _store_old_values()

    await register_targets_probe_operation(embedding_service=_embedding_service())

    row = await _row()
    assert (row.safety_level, row.requires_approval, row.effect) == ("safe", False, "read")


@pytest.mark.parametrize(
    "changes",
    [
        {"safety_level": "dangerous"},
        {"safety_level": "destructive"},
        {"is_enabled": False},
    ],
    ids=["stricter-level", "destructive", "turned-off"],
)
async def test_a_row_set_by_hand_keeps_its_values(changes: dict[str, Any]) -> None:
    await _store_old_values(**changes)

    await register_targets_probe_operation(embedding_service=_embedding_service())

    row = await _row()
    expected_level = changes.get("safety_level", "caution")
    assert (row.safety_level, row.requires_approval) == (expected_level, True)


def _descriptor(**changes: Any) -> EndpointDescriptor:
    fields: dict[str, Any] = {
        "tenant_id": None,
        "product": "targets",
        "version": "1.x",
        "impl_id": "targets-registry",
        "op_id": TARGETS_PROBE_OP_ID,
        "effect": "change",
        "safety_level": "caution",
        "requires_approval": True,
        "is_enabled": True,
    }
    return EndpointDescriptor(**{**fields, **changes})


@pytest.mark.parametrize(
    "changes",
    [
        {"tenant_id": uuid.uuid4()},
        {"op_id": "targets.register"},
        {"impl_id": "targets-other"},
        {"version": "2.x"},
        {"effect": "read"},
        {"effect": None},
        {"requires_approval": False},
        {"safety_level": "safe"},
    ],
    ids=[
        "a-tenant-row",
        "another-op",
        "another-connector",
        "another-version",
        "already-a-read",
        "no-effect",
        "approval-off",
        "already-safe",
    ],
)
def test_the_upgrade_step_changes_no_other_row(changes: dict[str, Any]) -> None:
    row = _descriptor(**changes)
    before = (row.safety_level, row.requires_approval)

    changed = restore_targets_probe_defaults(row, safety_level="safe", requires_approval=False)

    assert changed is False
    assert (row.safety_level, row.requires_approval) == before


@pytest.mark.parametrize(
    ("level", "approval"), [("caution", True), ("safe", True), ("caution", False)]
)
def test_the_upgrade_step_never_lowers_to_anything_but_safe_with_no_approval(
    level: str, approval: bool
) -> None:
    row = _descriptor()

    assert (
        restore_targets_probe_defaults(row, safety_level=level, requires_approval=approval) is False
    )
    assert (row.safety_level, row.requires_approval) == ("caution", True)
