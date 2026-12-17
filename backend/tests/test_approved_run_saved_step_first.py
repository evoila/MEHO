# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""At the resume of a multi-step run, the saved step is checked before anything is sent.

A multi-step run reads a credential (a read that a resume may send again),
then reaches a step that waits for a person's approval. A person approves the
step's ``caution`` card. When the step's level in force rises after the
approval (an admin marks the step's target "high risk"; the read has no
target, so the mark does not touch it), the resume sends nothing:
the read is not sent again, and the answer names
``level_rose_since_approval``. With no rise the run resumes: the read is
sent again, and the step runs.

The step may have its own target, not the parent's. When that target got
the mark after the approval, the resume sends nothing too. When that target
is outside the view of the one who asked (the connector list of the
session's MCP profile changed after the approval), the resume is refused as
for a target that is gone, and nothing is sent.

The check uses the step's own host, and the level and the approval flag the
step declared. A refused step keeps its own operation in the answer, and
the parent's row of the refusal must commit. A card with no declared pair
(a request that waited before the upgrade) is checked at its step.

The set-up is the one of ``test_approved_run_level_in_force.py``. All names
and values are made up.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from sqlalchemy import select, update

from meho_backplane.agent.approval_wait import resume_or_surface_awaiting_approval
from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, Target
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations.approval_queue import resume_dispatch_after_approval
from meho_backplane.operations.approval_resume_checks import apply_recorded_host
from meho_backplane.operations.approved_run_rights import STEP_DECLARED_KEY
from meho_backplane.operations.composite import enforce_subop_policy, run_governed_subop
from meho_backplane.operations.composite_steps import STEP_RUN_AGAIN
from meho_backplane.operations.deny_reasons import LEVEL_ROSE_SINCE_APPROVAL
from meho_backplane.settings import get_settings
from meho_backplane.targets import high_risk
from meho_backplane.targets.caller_view import bound_target_view, caller_view_of
from meho_backplane.targets.resolver import resolve_target_by_id
from tests._composite_wait_audit_helpers import EMBEDDING, fail_operation_row, store_step_rows
from tests._people_behind_helpers import give_known_person
from tests.test_agent_grant_required import _grant, _operator
from tests.test_approved_run_level_in_force import (
    _CONNECTOR,
    _NINE_FACTS,
    _PARAMS,
    _REVIEWER,
    _ROSE,
    _STEP,
    _TARGET,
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
        target=await _step_target(operator, target),
        params=_PARAMS,
    )
    if gated is not None:
        return gated
    _SENT.append(_STEP)
    return {"done": True}


async def _step_target(operator: Operator, target: Any) -> Any:
    """The step's own target, read fresh by its id; else *target*.

    The read binds the view of *operator*'s call, as its entrance does: in
    the run of an approved request, the view of the one who asked.
    """
    if not _STEP_TARGET:
        return target
    async with get_sessionmaker()() as session:
        with bound_target_view(caller_view_of(operator)):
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
    # The read's stored row, as an install has one: without it the step gate
    # counts the read at least ``dangerous`` (#7998).
    await store_step_rows(_CONNECTOR, (_READ,), level="safe")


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


# --- The early check reads the saved step as the step ran -----------------------------

_PG_CONNECTOR = "postgres-pack-1.x"
_PG_RUN = "dbpack.run.read_then_step"
_PG_STEP = "dbpack.step.change"
_PG_HOST = "meho-db.test"
_FREE_RUN = "levelpack.run.read_then_free_step"
_FREE_STEP = "levelpack.step.free"
#: The plan of the step of :func:`read_then_own_step`: connector, operation,
#: approval flag and the host its call names (or ``None``).
_OWN_STEP: list[tuple[str, str, bool, str | None]] = []


class _PgPackConnector(_PackConnector):
    product = "postgres"
    version = "1.x"
    impl_id = "postgres-pack"


async def read_then_own_step(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """A credential read, then the step of :data:`_OWN_STEP` on the run's target."""
    del params
    connector_id, step_op, requires_approval, host = _OWN_STEP[0]

    async def _read() -> dict[str, Any]:
        _SENT.append(_READ)
        return {"data": {"value": "made-up"}, "version": 1}

    read = await run_governed_subop(
        operator=operator,
        connector_id=connector_id,
        op_id=_READ,
        safety_level="safe",
        requires_approval=False,
        target=None,
        params={"path": "app"},
        call=_read,
    )
    if read.stopped is not None:
        return read.stopped
    step_target = target
    if host is not None:
        # The step's call names its own host on the run's target: a fresh copy carries it.
        async with get_sessionmaker()() as session:
            with bound_target_view(caller_view_of(operator)):
                step_target = await resolve_target_by_id(session, _TENANT, target.id)
        apply_recorded_host(step_target, host)
    gated = await enforce_subop_policy(
        operator=operator,
        connector_id=connector_id,
        op_id=step_op,
        safety_level="caution",
        requires_approval=requires_approval,
        target=step_target,
        params=_PARAMS,
    )
    if gated is not None:
        return gated
    _SENT.append(step_op)
    return {"done": True}


def _row(op_id: str, *, product: str, impl_id: str, **values: Any) -> EndpointDescriptor:
    return EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product=product,
        version="1.x",
        impl_id=impl_id,
        op_id=op_id,
        summary="Made up.",
        description="Made up.",
        tags=[],
        parameter_schema={"type": "object"},
        is_enabled=True,
        embedding=EMBEDDING,
        **values,
    )


async def _store_own_run(run_op: str, step: EndpointDescriptor) -> None:
    """The run *run_op* of :func:`read_then_own_step` and its step's stored row *step*."""
    async with get_sessionmaker()() as session:
        session.add(
            _row(
                run_op,
                product=step.product,
                impl_id=step.impl_id,
                source_kind="composite",
                handler_ref=f"{__name__}.read_then_own_step",
                safety_level="safe",
                requires_approval=False,
                changes_rights=False,
            )
        )
        session.add(step)
        await session.commit()
    # The read's stored row on the connector it runs on (#7998).
    await store_step_rows(_OWN_STEP[0][0], (_READ,), level="safe")


async def _seed_pg_target() -> Target:
    """A PostgreSQL target; its own host is not MEHO's database address."""
    async with get_sessionmaker()() as session:
        target = Target(
            tenant_id=_TENANT,
            name="pg-target",
            aliases=[],
            product="postgres",
            host="pg-a.test",
            port=5432,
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


async def _park_own_run(
    asker: Operator, connector_id: str, run_op: str, target: Target
) -> uuid.UUID:
    _SENT.clear()
    await give_known_person(asker)
    first = await dispatch(
        operator=asker, connector_id=connector_id, op_id=run_op, target=target, params={}
    )
    assert first.status == "awaiting_approval", first
    assert _SENT == [_READ]
    request_id = uuid.UUID(first.extras["approval_request_id"])
    request = await _request(request_id)
    assert (request.proposed_effect or {})["safety_level"] == "caution"
    await _approve(request_id)
    return request_id


async def test_the_step_host_of_a_shared_target_is_checked_before_the_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The step's call names a host on the parent's target; only that host is MEHO's database.

    After the approval MEHO's database address moves to that host, so the
    step's level rises. The parent's own host is not MEHO's database.
    """
    register_connector_v2(product="postgres", version="", impl_id="", cls=_PgPackConnector)
    _OWN_STEP[:] = [(_PG_CONNECTOR, _PG_STEP, True, _PG_HOST)]
    step = _row(
        _PG_STEP,
        product="postgres",
        impl_id="postgres-pack",
        source_kind="typed",
        safety_level="caution",
        requires_approval=True,
        **_NINE_FACTS,
    )
    await _store_own_run(_PG_RUN, step)
    target = await _seed_pg_target()
    request_id = await _park_own_run(_person("person-1"), _PG_CONNECTOR, _PG_RUN, target)
    assert (await _request(request_id)).target_id == target.id
    # MEHO's database address moves to the step's host; MEHO's other settings stay.
    moved = get_settings().model_copy(
        update={"database_url": f"postgresql+asyncpg://meho@{_PG_HOST}:5432/meho"}
    )
    monkeypatch.setattr(high_risk, "read_settings", lambda: moved)
    reset_dispatcher_caches()

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER), request=await _request(request_id), params=None
    )

    assert result.status == "denied", result
    assert result.extras.get("reason_code") == LEVEL_ROSE_SINCE_APPROVAL, result
    assert _SENT == [_READ]


async def test_a_step_that_waits_by_a_grant_runs_after_an_operators_approval() -> None:
    """A caution step with no approval mark and one undeclared fact waits by a grant.

    Nothing changes after an Operator approves its caution card: the run
    goes on, and the step runs.
    """
    register_connector_v2(product="levelpack", version="", impl_id="", cls=_PackConnector)
    _OWN_STEP[:] = [(_CONNECTOR, _FREE_STEP, False, None)]
    facts = {name: value for name, value in _NINE_FACTS.items() if name != "interrupts_service"}
    step = _row(
        _FREE_STEP,
        product="levelpack",
        impl_id="levelpack",
        source_kind="typed",
        safety_level="caution",
        requires_approval=False,
        **facts,
    )
    await _store_own_run(_FREE_RUN, step)
    await _grant(_FREE_STEP, "needs-approval")
    target = await _seed_target()
    request_id = await _park_own_run(_operator(), _CONNECTOR, _FREE_RUN, target)
    assert (await _request(request_id)).op_id == _FREE_STEP

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER), request=await _request(request_id), params=None
    )

    assert result.status == "ok", result
    assert _SENT == [_READ, _READ, _FREE_STEP]


async def _park_and_mark() -> uuid.UUID:
    """The run of the first test waits on its step; after the approval the target gets the mark."""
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
    request_id = uuid.UUID(first.extras["approval_request_id"])
    await _approve(request_id)
    await _mark_high_risk()
    return request_id


async def _audit_ids() -> set[uuid.UUID]:
    async with get_sessionmaker()() as session:
        return set((await session.execute(select(AuditLog.id))).scalars())


async def test_the_refused_step_keeps_its_own_operation_in_the_answer() -> None:
    """The client gets the step's operation; one denied row on the run records the refusal.

    The resume writes exactly one denied row. It is on the run's own
    operation, the answer's ``audit_id`` names it, and the resume writes no
    row on the step's path.
    """
    request_id = await _park_and_mark()
    seen = await _audit_ids()

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER), request=await _request(request_id), params=None
    )

    assert result.status == "denied", result
    assert result.op_id == _STEP, result
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog).where(AuditLog.id.not_in(seen)))).scalars()
        written = [(row.id, row.path, row.payload.get("result_status")) for row in rows]
    denied = [(row_id, path) for row_id, path, status in written if status == "denied"]
    assert denied == [(result.audit_id, _RUN)], written
    assert [path for _, path, _ in written if path == _STEP] == [], written


async def test_a_refusal_whose_row_is_not_saved_answers_audit_commit_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The run's row of the refusal does not commit: the caller never hears a plain "denied"."""
    request_id = await _park_and_mark()
    fail_operation_row(monkeypatch, _RUN, RuntimeError("audit DB unavailable"))

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER), request=await _request(request_id), params=None
    )

    assert result.status == "error", result
    assert result.extras["error_code"] == "audit_commit_failed", result
    assert result.audit_id is None


async def _drop_step_declared(request_id: uuid.UUID) -> None:
    """The card as a request that waited before the upgrade has it: no ``step_declared``."""
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        effect = dict(request.proposed_effect or {})
        declared = effect.pop(STEP_DECLARED_KEY)
        assert declared == ["caution", True]
        request.proposed_effect = effect
        await session.commit()


async def test_a_card_with_no_declared_pair_is_checked_at_its_step() -> None:
    """The read is sent a second time, and the step refuses the rise."""
    request_id = await _park_and_mark()
    await _drop_step_declared(request_id)

    result = await resume_dispatch_after_approval(
        operator=_person(_REVIEWER), request=await _request(request_id), params=None
    )

    assert result.status == "denied", result
    assert result.extras["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL
    assert result.op_id == _STEP, result
    assert _SENT == [_READ, _READ]


async def test_the_agents_own_wait_checks_the_saved_step_before_the_read() -> None:
    """An agent waits for its run's step; after the approval the target gets the mark.

    The agent's own wait resumes the run: the read is not sent again, and
    the answer names the step and ``level_rose_since_approval``.
    """
    _SENT.clear()
    _STEP_TARGET.clear()
    await _store_run()
    target = await _seed_target()
    agent = _operator()
    await give_known_person(agent)
    call_arguments: dict[str, Any] = {
        "connector_id": _CONNECTOR,
        "op_id": _RUN,
        "params": {},
        "target": _TARGET,
    }
    first = await dispatch(
        operator=agent, connector_id=_CONNECTOR, op_id=_RUN, target=target, params={}
    )
    assert first.status == "awaiting_approval", first
    assert _SENT == [_READ]
    request_id = uuid.UUID(first.extras["approval_request_id"])
    assert (await _request(request_id)).op_id == _STEP
    await _approve(request_id)
    await _mark_high_risk()

    envelope = await resume_or_surface_awaiting_approval(
        operator=agent,
        call_arguments=call_arguments,
        awaiting_envelope=first.model_dump(mode="json"),
        timeout_seconds=2.0,
    )

    assert envelope["status"] == "denied", envelope
    assert envelope["extras"]["reason_code"] == LEVEL_ROSE_SINCE_APPROVAL, envelope
    assert envelope["op_id"] == _STEP, envelope
    assert _SENT == [_READ]
