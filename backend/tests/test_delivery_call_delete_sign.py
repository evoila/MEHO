# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The answers of the seven delivery calls of the GitOps and cluster connectors.

The seven calls carry no delete sign on the whole operation, and no call
has a check of its ``prune`` value. So ``prune`` changes no answer:

* A stand-in that has only the stored level of the built-in operation (as
  an operation of a connector package that declares no facts): a sync, a
  rollback and a refresh run under a standing grant and under a run
  approval, with ``prune`` or without.
* A stand-in that also has the declared facts of the built-in
  ``argocd.app.sync`` and ``argocd.app.rollback`` (they cannot be undone,
  and they have no preview of what else is affected): every call waits
  for a person, with ``prune`` or without, also under a standing grant and
  a run approval. This is the answer of the two built-in operations.

The app set, the cluster apply, the job create and the command run wait
for a person on every call.

Each call goes the whole path: ``preview_operation`` and ``call_operation``,
then the dispatcher and the real gate. Each operation is a stand-in on a
made-up connector, with the op id, the risk level and the approval flag of
the built-in operation (read from ``tests/snapshots/approval_table.json``),
so no call reaches a real system.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, ServicePrincipalGrant, Target
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.operations.typed_register import register_typed_operation
from tests._agent_grants import give_read_everything
from tests._grant_rows import seed_grant_row
from tests._hard_to_undo_helpers import (
    RUNS,
    SERVICE,
    TENANT,
    add_connector,
    finish,
    register_op,
    seed_run_approval,
    seed_target,
    start,
)

_PRODUCT = "deliver"
_CONNECTOR = "deliver-api-1.0"
_TARGET = "deliver-app-01"
_RUN = "run-deliver-app"
_SNAPSHOT = Path(__file__).parent / "snapshots" / "approval_table.json"

_SYNC = "argocd.app.sync"
_ROLLBACK = "argocd.app.rollback"
_REFRESH = "argocd.app.refresh"
#: The calls that wait for a person on every call.
_ALWAYS = ("argocd.app.set", "k8s.apply", "k8s.job.create", "k8s.exec")
_SEVEN = (_SYNC, _ROLLBACK, _REFRESH, *_ALWAYS)

#: (op id, params of the form that prunes).
_DELETING = [
    (_SYNC, {"name": "web", "prune": True}),
    (_ROLLBACK, {"name": "web", "id": 3, "prune": True}),
]

#: (op id, params of a plain form) of the calls a grant covers on main.
_PLAIN = [
    (_SYNC, {"name": "web"}),
    (_SYNC, {"name": "web", "prune": False}),
    (_ROLLBACK, {"name": "web", "id": 3}),
    (_ROLLBACK, {"name": "web", "id": 3, "prune": False}),
    (_REFRESH, {"name": "web", "hard": True}),
]
_PLAIN_IDS = ["sync", "sync-prune-false", "rollback", "rollback-prune-false", "refresh"]

#: (op id, params) of the calls that wait on every call on main.
_ALWAYS_CALLS = [
    ("argocd.app.set", {"name": "web", "spec": {"syncPolicy": {"automated": {"prune": True}}}}),
    ("k8s.apply", {"manifest": "kind: ConfigMap\nmetadata:\n  name: web\n"}),
    ("k8s.job.create", {"name": "once", "namespace": "apps", "spec": {}}),
    ("k8s.exec", {"pod": "web-0", "namespace": "apps", "command": ["rm", "-rf", "/data"]}),
]


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    add_connector(_PRODUCT, "1.0", "deliver-api")
    yield
    finish()


def _built_in_rows() -> dict[str, dict[str, Any]]:
    rows = json.loads(_SNAPSHOT.read_text())
    return {row["op_id"]: row for row in rows if row["op_id"] in _SEVEN}


async def _register_the_seven() -> None:
    built_in = _built_in_rows()
    assert set(built_in) == set(_SEVEN)
    for op_id, row in built_in.items():
        assert row["needs_approval"] is True, op_id
        await register_op(
            op_id,
            None,
            product=_PRODUCT,
            impl_id="deliver-api",
            safety_level=row["risk_level"],
        )
    await seed_target(_TARGET, product=_PRODUCT)


#: The declared facts of a built-in row, as the approval table names them.
_FACTS = (
    "effect",
    "deletes",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "credential",
    "caller_address",
    "changes_rights",
)


async def _recording_handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target
    RUNS.append(params)
    return {"done": True}


async def _register_with_the_built_in_facts(*op_ids: str) -> None:
    """Stand-ins with the stored level and the declared facts of the built-in rows."""
    built_in = _built_in_rows()
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    for op_id in op_ids:
        row = built_in[op_id]
        await register_typed_operation(
            product=_PRODUCT,
            version="1.0",
            impl_id="deliver-api",
            op_id=op_id,
            handler=_recording_handler,
            summary="Deliver an app.",
            description="Delivers one app of a made-up product.",
            parameter_schema={"type": "object"},
            when_to_use=None,
            safety_level=row["risk_level"],
            requires_approval=True,
            embedding_service=embedding,
            **{fact: row[fact] for fact in _FACTS},
        )
    await seed_target(_TARGET, product=_PRODUCT)


def _service() -> Operator:
    return Operator(
        sub=SERVICE,
        raw_jwt="<test-raw-jwt>",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )


def _person() -> Operator:
    return Operator(
        sub="op:deliver-person",
        name="Person",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


def _agent() -> Operator:
    return Operator(
        sub=str(uuid.uuid5(uuid.NAMESPACE_URL, "agent:deliver")),
        raw_jwt="<test-raw-jwt>",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id="agent:deliver",
    )


async def _seed_grants() -> None:
    """A standing grant of the service login for each of the seven calls, and a grant for the agent.

    An agent with no grant is refused. With the "read everything" grant its
    calls get the answer of their level.
    """
    await give_read_everything(TENANT, "agent:deliver")
    for op_id in _SEVEN:
        await seed_grant_row(
            model=ServicePrincipalGrant,
            tenant_id=TENANT,
            principal_sub=SERVICE,
            op_id=op_id,
            connector_id=_CONNECTOR,
            target_product=_PRODUCT,
        )


async def _seed_run_approval() -> None:
    async with get_sessionmaker()() as session:
        target = (await session.execute(select(Target).where(Target.name == _TARGET))).scalar_one()
    await seed_run_approval(target.id, work_ref=_RUN, connector_id=_CONNECTOR, op_ids=_SEVEN)


def _args(op_id: str, params: dict[str, Any], work_ref: str | None) -> dict[str, Any]:
    args: dict[str, Any] = {
        "connector_id": _CONNECTOR,
        "op_id": op_id,
        "target": _TARGET,
        "params": params,
    }
    if work_ref is not None:
        args["work_ref"] = work_ref
    return args


async def _answer(
    operator: Operator, op_id: str, params: dict[str, Any], work_ref: str | None = None
) -> tuple[str, str]:
    """Preview, then call. Return (the preview's verdict, the call's status)."""
    RUNS.clear()
    args = _args(op_id, params, work_ref)
    preview = await preview_operation(operator, args)
    result = await call_operation(operator, args)
    status = result["status"]
    if status == "ok":
        assert [params] == RUNS, (op_id, RUNS)
    else:
        assert RUNS == [], (op_id, RUNS)
    return preview["policy_verdict"], status


def _never_runs(answer: tuple[str, str]) -> bool:
    """The preview says the call waits, and the call does not run.

    The call waits for a person, or, for the cluster apply, is refused
    before it waits: its card needs a dry run on a real cluster, which the
    stand-in does not have.
    """
    verdict, status = answer
    return verdict == "needs-approval" and status in {"awaiting_approval", "denied"}


async def _cards() -> list[dict[str, Any]]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(ApprovalRequest))).scalars().all()
        return [dict(row.proposed_effect or {}) for row in rows]


# ---------------------------------------------------------------------------
# The whole path
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("op_id", "params"), _PLAIN, ids=_PLAIN_IDS)
async def test_a_plain_call_runs_under_the_grant_and_the_run_approval(
    op_id: str, params: dict[str, Any]
) -> None:
    await _register_the_seven()
    await _seed_grants()
    await _seed_run_approval()

    assert await _answer(_service(), op_id, params) == ("auto-execute", "ok")
    assert await _answer(_service(), op_id, params, work_ref=_RUN) == ("auto-execute", "ok")
    assert await _cards() == []


@pytest.mark.asyncio
async def test_every_answer_is_the_answer_of_main() -> None:
    await _register_the_seven()
    await _seed_grants()
    await _seed_run_approval()
    calls = _DELETING + _PLAIN + _ALWAYS_CALLS
    runs = ("auto-execute", "ok")

    for op_id, params in calls:
        service = [
            await _answer(_service(), op_id, params),
            await _answer(_service(), op_id, params, work_ref=_RUN),
        ]
        if op_id in _ALWAYS:
            assert all(_never_runs(answer) for answer in service), op_id
        else:
            assert service == [runs, runs], op_id
        assert _never_runs(await _answer(_person(), op_id, params)), op_id
        assert _never_runs(await _answer(_agent(), op_id, params)), op_id

    assert all("delete_wait" not in card for card in await _cards())


# ---------------------------------------------------------------------------
# The built-in sync and rollback: every call waits
# ---------------------------------------------------------------------------


def test_the_built_in_sync_and_rollback_wait_on_every_call_in_the_approval_table() -> None:
    built_in = _built_in_rows()
    for op_id in (_SYNC, _ROLLBACK):
        row = built_in[op_id]
        assert row["connector_id"] == "argocd-api-3.x", op_id
        assert row["cannot_be_undone"] is True, op_id
        assert row["level_in_force"]["every_call_waits"] is True, op_id
        assert set(row["answer"].values()) == {"wait"}, op_id
        assert set(row["rule"].values()) == {"model:always_waits"}, op_id


@pytest.mark.asyncio
async def test_with_the_built_in_facts_a_sync_and_a_rollback_wait_also_under_a_cover() -> None:
    """No standing grant and no run approval lets a prune run without a person."""
    await _register_with_the_built_in_facts(_SYNC, _ROLLBACK)
    await _seed_grants()
    await _seed_run_approval()
    waits = ("needs-approval", "awaiting_approval")
    calls = [call for call in _DELETING + _PLAIN if call[0] in (_SYNC, _ROLLBACK)]
    assert len(calls) == 6

    for op_id, params in calls:
        assert await _answer(_service(), op_id, params) == waits, (op_id, params)
        assert await _answer(_service(), op_id, params, work_ref=_RUN) == waits, (op_id, params)
        assert await _answer(_person(), op_id, params) == waits, (op_id, params)
        assert await _answer(_agent(), op_id, params) == waits, (op_id, params)
