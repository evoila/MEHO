# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A declared step with no stored row, through a real call and its approval.

The expected levels come from the plan's data file
(``tests/policy_plan/plan_tables.yaml``, ``step_no_stored_row``, the project
owner's decision of 9 December 2026), and who may approve from its approve
table:

* **A multi-step operation of a connector package.** A service login calls
  it with no preview hash. The call waits for approval; it is not refused
  with ``preview_binding_required``. The card says ``dangerous``, and the
  stored reason names ``step_row_missing_in_package``. An Operator's
  approval is accepted, and the step runs once with no second wait. This
  holds for an operation registered at ``safe``, ``caution`` and
  ``dangerous``. Registered at ``destructive`` it stays ``destructive``:
  the call needs a bound preview, and an Operator's approval is refused.
* **An imported operation.** The card says ``destructive``, and the stored
  reason names ``unknown_is_destructive``. An Operator's approval is
  refused and an Admin's is accepted.
* **A Reader** cannot run the package operation: the call is refused.
* **The step check** reads the same rule: a step that is itself a
  multi-step operation of a package is checked as one.

The package operation is made up: its handler is in this test file, outside
MEHO's own code, as for a connector package. The imported operation is a
stored row of a made-up HTTP connector with every fact confirmed. All names
and values are made up.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import pytest
from scripts.write_policy_plan_tables import load_plan
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor, Target
from meho_backplane.operations import dispatch, governed_subops
from meho_backplane.operations._preview import (
    _BLAST_RADIUS_PREVIEWS,
    _PREVIEW_BUILDERS,
    PreviewContext,
    has_blast_radius_preview,
    register_preview_builder,
)
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.approval_queue import (
    ApprovalGroupForbiddenError,
    UnauthorizedApprovalError,
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.composite import run_governed_subop
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.operations.role_floors import READER_CHANGE_CODE
from meho_backplane.operations.write_steps import WRITE_STEP_LEVEL
from tests import _composite_wait_audit_helpers as h
from tests import _custom_policy_run_steps_helpers as c
from tests._people_behind_helpers import give_service_a_known_person
from tests._step_lists import declare_steps

_CONNECTOR = h.CONNECTOR_ID
_RUN = "vault.composite.norow_run"
_STEP = "vault.norow.disk_add"
_INNER_STEP = "vault.norow.disk_format"
_SERVICE = "svc-norow-1"

_API = {"product": "norowapi", "version": "1.x", "impl_id": "norowapi-rest"}
_API_CONNECTOR = "norowapi-rest-1.x"
_API_OP = "POST:/boxes/resize"
_API_STEP = "POST:/boxes/reindex"
_API_TARGET = "norow-api-01"

_PLAN = {(row["kind"], row["registered"]): row for row in load_plan()["step_no_stored_row"]["rows"]}

#: Every step that ran, in order.
ran: list[str] = []
#: What the made-up HTTP connector sent.
sent: list[str] = []


async def no_row_run(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """One write step, checked at the level a connector package passes."""

    async def _send() -> dict[str, Any]:
        ran.append(_STEP)
        return {"ok": True}

    step = await run_governed_subop(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=_STEP,
        safety_level=WRITE_STEP_LEVEL,
        requires_approval=False,
        target=target,
        params={"name": "vm-1"},
        call=_send,
    )
    if step.stopped is not None:
        return step.stopped
    return {"done": True}


class _ApiConnector(HttpConnector):
    """A made-up HTTP connector that runs imported operations and sends nothing."""

    product = _API["product"]
    version = _API["version"]
    impl_id = _API["impl_id"]
    accepts_ingested_operations = True

    async def _post_json(self, target: Any, path: str, **kwargs: Any) -> dict[str, Any]:
        del target, kwargs
        sent.append(path)
        return {"sent": True}

    async def fingerprint(self, target: Any, operator: Any = None) -> Any:
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:
        raise NotImplementedError


async def _what_else_is_affected(ctx: PreviewContext) -> dict[str, Any]:
    """The block a ``destructive`` call needs before it may wait for approval."""
    del ctx
    return {
        "blast_radius": {
            "object": {"kind": "box", "id": "box-1"},
            "children": [],
            "irreversibility": "permanent",
        }
    }


@pytest.fixture(autouse=True)
def _state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    ran.clear()
    sent.clear()
    declare_steps(monkeypatch, _RUN, _CONNECTOR, (_STEP,))
    declare_steps(monkeypatch, _API_OP, _API_CONNECTOR, (_API_STEP,))
    yield from c.reset(monkeypatch)
    ran.clear()
    sent.clear()


@contextmanager
def _own_block_builders() -> Iterator[Callable[[str], None]]:
    """Give a call that registers the block builder for a made-up operation of this file.

    At the end, also after an error, the builder and its mark are taken out
    again: exactly the op ids registered through the call, and nothing else.
    """
    registered: list[str] = []

    def register(op_id: str) -> None:
        assert op_id not in _PREVIEW_BUILDERS, f"{op_id} has a builder that is not of this test"
        assert op_id not in _BLAST_RADIUS_PREVIEWS, f"{op_id} has a mark that is not of this test"
        registered.append(op_id)
        register_preview_builder(op_id, _what_else_is_affected, blast_radius=True)

    try:
        yield register
    finally:
        for op_id in registered:
            _PREVIEW_BUILDERS.pop(op_id, None)
            _BLAST_RADIUS_PREVIEWS.discard(op_id)


@pytest.fixture
def register_block_builder() -> Iterator[Callable[[str], None]]:
    """The call of :func:`_own_block_builders`, for the time of one test."""
    with _own_block_builders() as register:
        yield register


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


async def _register_run(session: AsyncSession, registered: str) -> None:
    """The package operation at *registered*; its one declared step has no stored row."""
    register_connector_v2(product="vault", version="", impl_id="", cls=h.NoOpVaultConnector)
    await h.register_composite(
        session, _RUN, "no_row_run", safety_level=registered, module=__name__
    )


async def _store_imported(stored: str = "dangerous") -> None:
    """The imported operation stored at *stored*, with every fact confirmed."""
    register_connector_v2(**_API, cls=_ApiConnector)
    row = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        **_API,
        op_id=_API_OP,
        source_kind="ingested",
        method="POST",
        path="/boxes/resize",
        handler_ref=None,
        summary="Resize a box.",
        description="An imported operation of a made-up product.",
        tags=[],
        parameter_schema={"type": "object", "properties": {}},
        response_schema=None,
        llm_instructions=None,
        safety_level=stored,
        requires_approval=False,
        is_enabled=True,
        embedding=h.EMBEDDING,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        effect="change",
        changes_rights=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        deletes=False,
    )
    target = Target(
        tenant_id=h.TENANT_ID,
        name=_API_TARGET,
        aliases=[],
        product=_API["product"],
        host="box.example.invalid",
        port=443,
        fqdn=None,
        secret_ref=None,
        auth_model="shared_service_account",
        vpn_required=False,
        extras={},
        fingerprint={"version": _API["version"]},
        notes="seeded by a test",
    )
    async with get_sessionmaker()() as s, s.begin():
        s.add_all([row, target])


def _service(role: TenantRole = TenantRole.OPERATOR) -> Operator:
    service = h.operator(sub=_SERVICE, principal_kind=PrincipalKind.SERVICE)
    return service.model_copy(update={"tenant_role": role})


def _person(role: TenantRole, *, web: bool = True, sub: str = "norow-person") -> Operator:
    return h.operator(sub=sub).model_copy(update={"tenant_role": role, "web_session": web})


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as s:
        stmt = select(ApprovalRequest).order_by(ApprovalRequest.created_at)
        return list((await s.execute(stmt)).scalars().all())


async def _wait_reason(request: ApprovalRequest) -> str:
    assert request.request_audit_id is not None
    found = await h.row(request.request_audit_id)
    assert found is not None
    return str(found.payload["wait_reason"])


async def _approve(request_id: UUID, person: Operator) -> ApprovalRequest:
    async with get_sessionmaker()() as s:
        await approve_request(s, request_id, operator=person, params=None)
        await s.commit()
    return await h.request(request_id)


async def _refused(request_id: UUID, person: Operator) -> None:
    with pytest.raises((ApprovalGroupForbiddenError, UnauthorizedApprovalError)):
        async with get_sessionmaker()() as s:
            await approve_request(s, request_id, operator=person, params=None)
    assert (await h.request(request_id)).status == "pending"


def _may_approve(role: str, level: str) -> bool:
    """The approve table of the plan: *role* and an agent's request at *level*."""
    (row,) = [r for r in load_plan()["approve"] if r["role"] == role and r["level"] == level]
    return bool(row["any_agent"] == "yes")


def test_the_plan_cells_these_tests_read() -> None:
    """A control: the levels, and who may approve them."""
    assert {_PLAN["package", level]["level"] for level in ("safe", "caution", "dangerous")} == {
        "dangerous"
    }
    assert _PLAN["package", "destructive"]["level"] == "destructive"
    assert _PLAN["import", "dangerous"]["level"] == "destructive"
    assert _may_approve("Operator", "dangerous") is True
    assert _may_approve("Operator", "destructive") is False
    assert _may_approve("Admin", "destructive") is True


# ---------------------------------------------------------------------------
# A multi-step operation of a connector package
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("registered", ["safe", "caution", "dangerous"])
async def test_a_package_call_waits_at_dangerous_and_an_operator_s_approval_runs_it(
    session: AsyncSession, registered: str
) -> None:
    plan = _PLAN["package", registered]
    await _register_run(session, registered)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)

    first = await dispatch(
        operator=_service(), connector_id=_CONNECTOR, op_id=_RUN, target=None, params={}
    )

    # The call has no preview hash. It waits; it is not refused.
    assert first.status == "awaiting_approval", first.error
    assert first.extras.get("error_code") != "preview_binding_required"
    [request] = await _requests()
    assert request.op_id == _RUN
    assert request.proposed_effect["safety_level"] == plan["level"] == "dangerous"
    assert request.proposed_effect["registered_level"] == registered
    reason = await _wait_reason(request)
    assert "(level in force: dangerous; " in reason
    assert plan["reason"] in reason
    assert "unknown_is_destructive" not in reason
    assert ran == []

    operator = _person(TenantRole.OPERATOR)
    result = await resume_dispatch_after_approval(
        operator=operator, request=await _approve(request.id, operator), params=None
    )

    assert result.status == "ok", result.error
    assert ran == [_STEP]
    assert [r.id for r in await _requests()] == [request.id]


async def test_a_reader_may_not_approve_the_package_call(session: AsyncSession) -> None:
    await _register_run(session, "dangerous")
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    first = await dispatch(
        operator=_service(), connector_id=_CONNECTOR, op_id=_RUN, target=None, params={}
    )
    assert first.status == "awaiting_approval", first.error
    [request] = await _requests()

    await _refused(request.id, _person(TenantRole.READ_ONLY))

    assert ran == []


async def test_a_package_operation_registered_destructive_stays_destructive(
    session: AsyncSession, register_block_builder: Callable[[str], None]
) -> None:
    plan = _PLAN["package", "destructive"]
    await _register_run(session, "destructive")
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)
    call = {"connector_id": _CONNECTOR, "op_id": _RUN, "target": None, "params": {}}

    no_hash = await dispatch(operator=_service(), **call)

    assert no_hash.status == "denied"
    assert no_hash.extras["error_code"] == "preview_binding_required"
    assert await _requests() == []

    register_block_builder(_RUN)
    preview = await preview_dispatch(operator=_service(), **call)
    assert preview["status"] == "ok", preview
    first = await dispatch(operator=_service(), **call, preview_hash=preview["preview_hash"])

    assert first.status == "awaiting_approval", first.error
    [request] = await _requests()
    assert request.proposed_effect["safety_level"] == plan["level"] == "destructive"
    reason = await _wait_reason(request)
    assert "(level in force: destructive; " in reason
    assert "step_row_missing_in_package" not in reason
    await _refused(request.id, _person(TenantRole.OPERATOR))
    approved = await _approve(request.id, _person(TenantRole.TENANT_ADMIN))
    assert approved.status == "approved"
    assert ran == []


# ---------------------------------------------------------------------------
# An imported operation
# ---------------------------------------------------------------------------


async def test_an_imported_call_waits_at_destructive_and_only_an_admin_approves_it(
    register_block_builder: Callable[[str], None],
) -> None:
    plan = _PLAN["import", "dangerous"]
    await _store_imported("dangerous")
    register_block_builder(_API_OP)
    requester = _person(TenantRole.OPERATOR, web=False, sub="norow-requester")
    args = {"connector_id": _API_CONNECTOR, "op_id": _API_OP, "target": _API_TARGET, "params": {}}

    preview = await preview_operation(requester, args)
    assert preview["status"] == "ok", preview
    call = await call_operation(requester, {**args, "preview_hash": preview["preview_hash"]})

    assert call["status"] == "awaiting_approval", call
    [request] = await _requests()
    assert request.proposed_effect["safety_level"] == plan["level"] == "destructive"
    assert request.proposed_effect["registered_level"] == "dangerous"
    reason = await _wait_reason(request)
    assert "(level in force: destructive; " in reason
    assert f"highest_step:{_API_STEP}, {plan['reason']}" in reason
    assert "step_row_missing_in_package" not in reason

    await _refused(request.id, _person(TenantRole.OPERATOR))
    admin = _person(TenantRole.TENANT_ADMIN)
    result = await resume_dispatch_after_approval(
        operator=admin, request=await _approve(request.id, admin), params=None
    )
    assert result.status == "ok", result.error
    assert sent == ["/boxes/resize"]


async def test_the_imported_operation_without_the_step_keeps_its_stored_level(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A control: the step with no stored row is what raises the imported operation."""
    await _store_imported("dangerous")
    async with get_sessionmaker()() as s:
        row = await s.scalar(select(EndpointDescriptor).where(EndpointDescriptor.op_id == _API_OP))
        assert row is not None
        s.expunge(row)

    with_step = await call_level(h.TENANT_ID, row, None)
    monkeypatch.delitem(governed_subops._REGISTRY, _API_OP)
    without_step = await call_level(h.TENANT_ID, row, None)

    assert with_step.level == "destructive"
    assert with_step.reasons[-2:] == (f"highest_step:{_API_STEP}", "unknown_is_destructive")
    assert without_step.level == "dangerous"
    assert without_step.reasons == ("imported_stored_level",)


# ---------------------------------------------------------------------------
# A Reader
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "caller",
    [
        pytest.param(lambda: _person(TenantRole.READ_ONLY), id="person-in-the-web-console"),
        pytest.param(lambda: _person(TenantRole.READ_ONLY, web=False), id="person-s-token"),
        pytest.param(lambda: _service(TenantRole.READ_ONLY), id="service-login"),
    ],
)
@pytest.mark.parametrize("registered", ["safe", "caution", "dangerous"])
async def test_a_reader_s_call_of_the_package_operation_is_refused(
    session: AsyncSession, registered: str, caller: Any
) -> None:
    await _register_run(session, registered)
    await give_service_a_known_person(h.TENANT_ID, _SERVICE)

    result = await dispatch(
        operator=caller(), connector_id=_CONNECTOR, op_id=_RUN, target=None, params={}
    )

    assert result.status == "denied", result
    assert result.extras["error_code"] == READER_CHANGE_CODE
    assert ran == []
    assert await _requests() == []


# ---------------------------------------------------------------------------
# The step check reads the same rule
# ---------------------------------------------------------------------------


async def test_a_step_that_is_a_package_operation_is_checked_as_one(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession
) -> None:
    """The step gate builds a row in memory; whose code it is comes from the stored row."""
    await _register_run(session, "caution")
    declare_steps(monkeypatch, _STEP, _CONNECTOR, (_INNER_STEP,))
    await h.register_composite(
        session, _STEP, "no_row_run", safety_level="caution", module=__name__
    )
    in_memory = EndpointDescriptor(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_STEP,
        source_kind="composite",
        safety_level=WRITE_STEP_LEVEL,
        requires_approval=False,
        parameter_schema={},
    )
    async with get_sessionmaker()() as s:
        run = await s.scalar(select(EndpointDescriptor).where(EndpointDescriptor.op_id == _RUN))
        assert run is not None
        s.expunge(run)

    step_level = await call_level(h.TENANT_ID, in_memory, None)
    run_level = await call_level(h.TENANT_ID, run, None)

    assert step_level.level == run_level.level == "dangerous"
    assert step_level.reasons == ("code_level", "step_row_missing_in_package")
    assert run_level.reasons == (
        "code_level",
        f"highest_step:{_STEP}",
        "step_row_missing_in_package",
    )


# ---------------------------------------------------------------------------
# The made-up operations do not stay registered
# ---------------------------------------------------------------------------


def test_the_block_builders_of_this_file_are_taken_out_also_after_an_error() -> None:
    """The builder table and the mark set are as they were; nothing else is taken out."""
    builders_before = dict(_PREVIEW_BUILDERS)
    marks_before = set(_BLAST_RADIUS_PREVIEWS)
    assert builders_before, "no builder of MEHO is registered; the check would pass without a test"

    def fail_inside_the_block() -> None:
        with _own_block_builders() as register:
            register(_RUN)
            register(_API_OP)
            assert has_blast_radius_preview(_RUN) and has_blast_radius_preview(_API_OP)
            raise RuntimeError("the test failed")

    with pytest.raises(RuntimeError, match="the test failed"):
        fail_inside_the_block()

    assert dict(_PREVIEW_BUILDERS) == builders_before
    assert set(_BLAST_RADIUS_PREVIEWS) == marks_before


def test_a_builder_of_meho_is_never_registered_again_or_taken_out() -> None:
    """The call refuses an op id that already has a builder, and leaves it as it is."""
    op_of_meho = next(iter(_PREVIEW_BUILDERS))
    builder_of_meho = _PREVIEW_BUILDERS[op_of_meho]
    had_mark = has_blast_radius_preview(op_of_meho)

    with pytest.raises(AssertionError, match="not of this test"), _own_block_builders() as register:
        register(op_of_meho)

    assert _PREVIEW_BUILDERS[op_of_meho] is builder_of_meho
    assert has_blast_radius_preview(op_of_meho) is had_mark
