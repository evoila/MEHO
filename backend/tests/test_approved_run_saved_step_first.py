# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""At the resume of a multi-step run, the saved step is checked before anything is sent.

A multi-step run reads a credential (a read that a resume may send again),
then reaches a step that waits for a person's approval. A person approves the
step's ``caution`` card. When the step's level in force rises after the
approval (an admin marks the step's target "high risk"; the read has no
target, so the mark does not touch it), the resume sends nothing:
the read is not sent again, and the answer names
``level_rose_since_approval``. With no rise the run resumes as before: the
read is sent again, and the step runs.

The step may have its own target, not the parent's. When that target got
the mark after the approval, the resume sends nothing too. When that target
is outside the view of the one who asked (the connector list of the
session's MCP profile changed after the approval), the resume is refused as
for a target that is gone, and nothing is sent.

The set-up is the one of ``test_approved_run_level_in_force.py``. All names
and values are made up.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from sqlalchemy import update

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, Target
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations.approval_queue import resume_dispatch_after_approval
from meho_backplane.operations.composite import enforce_subop_policy, run_governed_subop
from meho_backplane.operations.composite_steps import STEP_RUN_AGAIN
from meho_backplane.operations.deny_reasons import LEVEL_ROSE_SINCE_APPROVAL
from meho_backplane.settings import get_settings
from meho_backplane.targets.resolver import resolve_target_by_id
from tests._composite_wait_audit_helpers import EMBEDDING
from tests._people_behind_helpers import give_known_person
from tests.test_approved_run_level_in_force import (
    _CONNECTOR,
    _PARAMS,
    _REVIEWER,
    _ROSE,
    _STEP,
    _TENANT,
    _approve,
    _mark_high_risk,
    _PackConnector,
    _person,
    _request,
    _reset_state,
    _seed_target,
    _settings_env,
    _step_row,
    stub_embedding_service,
)

__all__ = ["_reset_state", "_settings_env", "stub_embedding_service"]

_RUN = "levelpack.run.read_then_step"
#: The read a resume may send again: its operation is a credential read.
_READ = "vault.kv.read"
#: Each request that reached the target, in order.
_SENT: list[str] = []
#: The id of the step's own target when it is not the parent's.
_STEP_TARGET: list[uuid.UUID] = []
_OTHER = "levelpack-other-target"
_NARROW = "narrow"


async def read_then_step(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """A credential read, then a step with the approval mark."""
    del params

    async def _read() -> dict[str, Any]:
        _SENT.append(_READ)
        return {"data": {"value": "made-up"}, "version": 1}

    read = await run_governed_subop(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=_READ,
        safety_level="safe",
        requires_approval=False,
        # The read goes to another system than the step: the mark of the
        # step's target does not touch it.
        target=None,
        params={"path": "app"},
        call=_read,
    )
    if read.stopped is not None:
        return read.stopped
    gated = await enforce_subop_policy(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=_STEP,
        safety_level="caution",
        requires_approval=True,
        target=await _step_target(target),
        params=_PARAMS,
    )
    if gated is not None:
        return gated
    _SENT.append(_STEP)
    return {"done": True}


async def _step_target(target: Any) -> Any:
    """The step's own target, read fresh by its id as the run's view sees it; else *target*."""
    if not _STEP_TARGET:
        return target
    async with get_sessionmaker()() as session:
        return await resolve_target_by_id(session, _TENANT, _STEP_TARGET[0])


async def _store_run() -> None:
    from meho_backplane.connectors.registry import register_connector_v2

    register_connector_v2(product="levelpack", version="", impl_id="", cls=_PackConnector)
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="levelpack",
                version="1.x",
                impl_id="levelpack",
                op_id=_RUN,
                source_kind="composite",
                handler_ref=f"{__name__}.read_then_step",
                summary="The run.",
                description="The run.",
                tags=[],
                parameter_schema={"type": "object"},
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
                embedding=EMBEDDING,
                changes_rights=False,
            )
        )
        session.add(_step_row())
        await session.commit()


@pytest.mark.parametrize("rose", [True, False], ids=["level-rose", "no-rise"])
async def test_the_saved_step_is_checked_before_the_read_is_sent_again(rose: bool) -> None:
    _SENT.clear()
    _STEP_TARGET.clear()
    await _store_run()
    target = await _seed_target()
    person = _person("person-1")
    await give_known_person(person)
    first = await dispatch(
        operator=person, connector_id=_CONNECTOR, op_id=_RUN, target=target, params={}
    )
    assert first.status == "awaiting_approval", first
    assert _SENT == [_READ]
    request_id = uuid.UUID(first.extras["approval_request_id"])
    request = await _request(request_id)
    assert request.op_id == _STEP
    steps = (request.resume_parent or {}).get("steps") or []
    assert [(step["op_id"], step["status"]) for step in steps] == [(_READ, STEP_RUN_AGAIN)]
    await _approve(request_id)
    if rose:
        await _mark_high_risk()

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER), request=await _request(request_id), params=None
    )

    if not rose:
        assert result.status == "ok", result.error
        assert _SENT == [_READ, _READ, _STEP]
        return
    assert result.status == "denied", result
    assert result.extras["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL
    assert _ROSE in result.extras["reason"]
    assert _SENT == [_READ]


async def _seed_other_target() -> Target:
    """A second target of the same connector, for the step only."""
    async with get_sessionmaker()() as session:
        target = Target(
            tenant_id=_TENANT,
            name=_OTHER,
            aliases=[],
            product="levelpack",
            host="levelpack-other.test",
            port=443,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.x"},
            notes="seeded by test_approved_run_saved_step_first",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
        return target


async def _mark_other_high_risk() -> None:
    """An admin marks the step's own target "high risk" after the approval."""
    async with get_sessionmaker()() as session:
        await session.execute(
            update(Target)
            .where(Target.name == _OTHER)
            .values(high_risk=True, high_risk_source="admin")
        )
        await session.commit()
    reset_dispatcher_caches()


def _narrow_profile(monkeypatch: pytest.MonkeyPatch, connector: str) -> None:
    """The MCP profile of the one who asked: its connector list holds *connector* only."""
    profiles = {_NARROW: {"tools": "operate", "connectors": [connector], "read_only": False}}
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(profiles))
    get_settings.cache_clear()
    reset_dispatcher_caches()


async def _park_on_the_other_target(asker: Operator) -> uuid.UUID:
    """The run on the first target; its step waits on the second target."""
    _SENT.clear()
    _STEP_TARGET.clear()
    await _store_run()
    target = await _seed_target()
    other = await _seed_other_target()
    _STEP_TARGET.append(other.id)
    await give_known_person(asker)
    first = await dispatch(
        operator=asker, connector_id=_CONNECTOR, op_id=_RUN, target=target, params={}
    )
    assert first.status == "awaiting_approval", first
    assert _SENT == [_READ]
    request_id = uuid.UUID(first.extras["approval_request_id"])
    request = await _request(request_id)
    assert request.op_id == _STEP
    assert request.target_id == other.id != target.id
    await _approve(request_id)
    return request_id


async def test_the_saved_step_on_its_own_target_is_checked_before_the_read() -> None:
    request_id = await _park_on_the_other_target(_person("person-1"))
    await _mark_other_high_risk()

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER), request=await _request(request_id), params=None
    )

    _STEP_TARGET.clear()
    assert result.status == "denied", result
    assert result.extras["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL
    assert _ROSE in result.extras["reason"]
    assert _SENT == [_READ]


async def test_a_step_target_outside_the_askers_view_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _narrow_profile(monkeypatch, "levelpack")
    asker = _person("person-1").model_copy(update={"mcp_tool_profile": _NARROW})
    request_id = await _park_on_the_other_target(asker)
    _narrow_profile(monkeypatch, "otherpack")

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER), request=await _request(request_id), params=None
    )

    _STEP_TARGET.clear()
    assert result.status == "denied", result
    assert result.extras["error_code"] == "target_gone_since_approval"
    assert result.extras["target_id"] == str((await _request(request_id)).target_id)
    assert _SENT == [_READ]
