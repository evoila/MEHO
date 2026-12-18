# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A step of an approved run runs only on the host of its own card (adversary pass, round 2).

A service login calls a run on box-a; its ``dangerous`` step waits; an Admin
approves the step's request with the real approve. Then the run goes on
through the agent's own wait or the console resume (the real paths of
``tests/test_run_steps_card_grid.py``). The run writes down the host of the
parent and of the step. Each test tries to move the step or the parent to
another host: the step built again with another host, the step on box-b
with the host of box-a, the parent with the host of box-b, a stored host
that changes after the approval, a changed record of the step or of its
parent, and a target that the profile of the one who asked hides. The
expected answer: no run, or the parent on its card host and the step on
its own card host.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.settings import get_settings
from tests import _composite_wait_audit_helpers as h
from tests.test_approved_run_asker_mcp_profile import _store_profile
from tests.test_run_steps_card_grid import (
    _H,
    _go_on,
    _host_step_waits,
    _state,
    hosts,
    resume_as,
    session,
    stub_embedding_service,
)

# The fixtures this module takes from the step module (the autouse one included).
__all__ = ["_state", "session", "stub_embedding_service"]

_PATHS = pytest.mark.parametrize("path", ["wait", "console"])
#: The stored hosts that ``_host_step_waits`` gives box-a and box-b.
_A_STORED, _B_STORED = "a-stored.invalid", "b-stored.invalid"
#: A profile that sees none of the hostbox connectors.
_HIDE = "sees-nothing-here"


@pytest.fixture(autouse=True)
def _profiles(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv(
        "MCP_CONNECTOR_PROFILES",
        json.dumps({_HIDE: {"tools": "operate", "connectors": ["other-rest"], "read_only": False}}),
    )
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def _waiting(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub: AsyncMock,
    *,
    step_on: str | None,
    call_host: str | None = _H,
) -> tuple[Operator, dict[str, Any], Any, ApprovalRequest]:
    return await _host_step_waits(monkeypatch, session, stub, step_on=step_on, call_host=call_host)


async def _go(
    path: str, service: Operator, call: dict[str, Any], waiting: Any, own: ApprovalRequest
) -> Any:
    if path == "wait":
        return await _resume_approved_or_already_resumed(
            operator=service,
            call_arguments=call,
            awaiting_envelope=waiting,
            approval_request_id=own.id,
        )
    return await _go_on(await h.request(own.id), TenantRole.TENANT_ADMIN)


def _ran_on(parent: Any, step: Any) -> None:
    """Every parent run had the host *parent*, every step run the host *step*."""
    for kind, host in hosts:
        assert host == (parent if kind == "parent" else step), hosts


# --- Controls: with nothing changed, each path runs the parent and the step on their card hosts ---


@_PATHS
@pytest.mark.parametrize("step_on", [None, "box-b"])
async def test_each_path_runs_the_parent_and_the_step_on_their_card_hosts(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    step_on: str | None,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on=step_on
    )
    await _go(path, service, call, waiting, own)
    assert ("step", _H if step_on is None else _B_STORED) in hosts, hosts
    _ran_on(_H, _H if step_on is None else _B_STORED)


# --- The step built again with the same target, op and params, but another host ---


@_PATHS
@pytest.mark.parametrize(
    "host",
    [
        "other.invalid",
        _H.upper(),
        _H + ".",
        _H + ":8443",
        "[fe80::1%eth0]",
        "[2001:db8::1]",
        _A_STORED,
        _B_STORED,
    ],
)
async def test_a_step_built_again_with_another_host_never_runs_there(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    host: str,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on=None
    )
    monkeypatch.setitem(resume_as, "again", True)
    monkeypatch.setitem(resume_as, "step_fqdn", host)
    await _go(path, service, call, waiting, own)
    assert [entry for entry in hosts if entry[0] == "step"] == [], hosts


# --- A parent on box-a with a step on box-b ---


@_PATHS
@pytest.mark.parametrize("host", [_H, _A_STORED, "other.invalid", _B_STORED.upper()])
async def test_a_step_on_box_b_never_runs_with_another_host(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    host: str,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    monkeypatch.setitem(resume_as, "again", True)
    monkeypatch.setitem(resume_as, "step_fqdn", host)
    await _go(path, service, call, waiting, own)
    assert [entry for entry in hosts if entry[0] == "step"] == [], hosts


@pytest.mark.parametrize(
    "target",
    [
        {"name": "box-b"},
        {"name": "box-b", "fqdn": _H},
        {"name": "box-a", "fqdn": _B_STORED},
        {"name": "box-a"},
        "box-a",
    ],
)
async def test_the_agents_wait_never_moves_the_parent_to_another_host(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    target: Any,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    await _go("wait", service, {**call, "target": target}, waiting, own)
    _ran_on(_H, _B_STORED)


# --- A stored host that changes after the approval ---


@_PATHS
@pytest.mark.parametrize(
    ("name", "change"),
    [
        ("box-b", {"fqdn": "moved.invalid"}),
        ("box-b", {"host": "moved.invalid"}),
        ("box-b", {"port": 9443}),
        ("box-b", {"fqdn": _B_STORED.upper()}),
        ("box-b", {"fqdn": _B_STORED + "."}),
        ("box-a", {"host": "moved.invalid"}),
    ],
)
async def test_a_changed_stored_host_of_the_step_or_its_parent_stops_the_run(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    name: str,
    change: dict[str, Any],
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    async with get_sessionmaker()() as s:
        await s.execute(update(TargetORM).where(TargetORM.name == name).values(**change))
        await s.commit()
    await _go(path, service, call, waiting, own)
    assert [entry for entry in hosts if entry[0] == "step"] == [], hosts


@_PATHS
async def test_a_changed_stored_host_of_a_parent_that_named_its_host_keeps_the_named_one(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    async with get_sessionmaker()() as s:
        await s.execute(
            update(TargetORM).where(TargetORM.name == "box-a").values(fqdn="moved.invalid")
        )
        await s.commit()
    await _go(path, service, call, waiting, own)
    _ran_on(_H, _B_STORED)


# --- A changed record of the step or of its parent ---


async def _set_step_record(request_id: uuid.UUID, value: Any) -> None:
    async with get_sessionmaker()() as s, s.begin():
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        effect = dict(row.proposed_effect or {})
        if value == "missing":
            effect.pop("call_target", None)
        else:
            effect["call_target"] = value
        row.proposed_effect = effect
        flag_modified(row, "proposed_effect")


async def _set_parent_record(request_id: uuid.UUID, change: Any) -> None:
    async with get_sessionmaker()() as s, s.begin():
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None and isinstance(row.resume_parent, dict), row.resume_parent
        parent = dict(row.resume_parent)
        record = parent.get("target")
        if change == "missing":
            parent.pop("target", None)
        elif change == "none":
            parent["target"] = None
        elif isinstance(change, dict) and isinstance(record, dict):
            parent["target"] = {**record, **change}
        else:
            parent["target"] = change
        row.resume_parent = parent
        flag_modified(row, "resume_parent")


@_PATHS
@pytest.mark.parametrize(
    "value",
    [
        "missing",
        {},
        {"fqdn": ""},
        {"fqdn": 5},
        {"fqdn": _H},
        {"fqdn": "other.invalid"},
        {"fqdn": None, "x": 1},
        [],
    ],
)
async def test_a_changed_record_of_the_step_never_runs_elsewhere(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    value: Any,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    await _set_step_record(own.id, value)
    await _go(path, service, call, waiting, own)
    _ran_on(_H, _B_STORED)


@_PATHS
@pytest.mark.parametrize(
    "change",
    [
        "missing",
        "none",
        {},
        [],
        {"fqdn": "other.invalid"},
        {"fqdn": _B_STORED},
        {"fqdn": None},
        {"hash": "0" * 64},
        {"id": str(uuid.uuid4())},
        {"extra": 1},
    ],
)
async def test_a_changed_record_of_the_parent_never_runs_elsewhere(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    change: Any,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    await _set_parent_record(own.id, change)
    await _go(path, service, call, waiting, own)
    _ran_on(_H, _B_STORED)


@_PATHS
async def test_a_parent_record_that_points_at_the_step_target_never_runs(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
) -> None:
    """The parent's record names box-b, with box-b's hash: the parent must not run on box-b."""
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b", call_host=None
    )
    from meho_backplane.operations.approval_resume_checks import target_hash_of

    async with get_sessionmaker()() as s:
        box_b = (
            await s.execute(TargetORM.__table__.select().where(TargetORM.name == "box-b"))
        ).first()
        row_b = await s.get(TargetORM, box_b.id) if box_b is not None else None
    assert row_b is not None
    await _set_parent_record(
        own.id, {"id": str(row_b.id), "fqdn": None, "hash": target_hash_of(row_b)}
    )
    await _go(path, service, call, waiting, own)
    assert [entry for entry in hosts if entry[0] == "parent" and entry[1] == _B_STORED] == [], hosts


# --- The checks of a step read the step's own params ---


def _preview_of(params: dict[str, Any]) -> dict[str, Any]:
    """A preview of the step that names its params, so it depends on them."""
    import meho_backplane.operations._request_preview as preview_module

    envelope: dict[str, Any] = {
        "status": "ok",
        "method": "POST",
        "resolved_path": "/things/" + json.dumps(params, sort_keys=True),
        "query": {},
        "redacted_body": None,
    }
    envelope["preview_hash"] = preview_module.compute_preview_hash(
        envelope, tenant_id=None, target=None
    )
    return envelope


@_PATHS
@pytest.mark.parametrize("recorded", ["step", "agent-call"])
async def test_the_preview_check_of_a_step_reads_its_own_params_not_the_agents(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    recorded: str,
) -> None:
    """The step's params differ from the params of the agent's call. The real check runs.

    The request records the preview of the step's own params (it runs) or of
    the agent's call params (the check refuses it). The step's preview names
    its params: that is the input of the test, not a change of the check.
    """
    import meho_backplane.operations._request_preview as preview_module

    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    step_params = dict(own.params or {})
    assert _preview_of(step_params)["preview_hash"] != _preview_of(call["params"])["preview_hash"]

    async def _preview(**kwargs: Any) -> dict[str, Any]:
        return _preview_of(kwargs.get("params") or {})

    monkeypatch.setattr(preview_module, "preview_dispatch", _preview)
    params = step_params if recorded == "step" else call["params"]
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == own.id)
            .values(preview_hash=_preview_of(params)["preview_hash"])
        )
    await _go(path, service, call, waiting, own)
    if recorded == "step":
        assert ("step", _B_STORED) in hosts, hosts
        _ran_on(_H, _B_STORED)
    else:
        assert [entry for entry in hosts if entry[0] == "step"] == [], hosts


# --- A parent id that is empty or not the text of a UUID ---


@_PATHS
@pytest.mark.parametrize(
    "bad_id", ["", " ", "not-a-uuid", 5, None, "00000000-0000-0000-0000-00000000000g"]
)
async def test_a_parent_id_that_is_not_a_uuid_is_refused_and_audited(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    bad_id: Any,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    await _set_parent_record(own.id, {"id": bad_id})
    answer = await _go(path, service, call, waiting, own)
    if isinstance(answer, dict):
        code, audit_id = answer["extras"]["error_code"], answer["audit_id"]
    else:
        code, audit_id = (answer.extras or {})["error_code"], answer.audit_id
    assert code == "target_not_recorded", answer
    row = await h.row(uuid.UUID(str(audit_id)))
    assert row is not None and row.payload["result_status"] == "target_not_recorded"
    assert hosts == [], hosts


@_PATHS
@pytest.mark.parametrize("form", ["upper", "braces", "urn", "hex"])
async def test_another_spelling_of_the_parent_id_never_runs_elsewhere(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    form: str,
) -> None:
    """uuid.UUID reads these spellings: the run is refused or runs on the card hosts, no error."""
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    assert isinstance(own.resume_parent, dict)
    real = uuid.UUID(own.resume_parent["target"]["id"])
    spelled = {
        "upper": str(real).upper(),
        "braces": "{" + str(real) + "}",
        "urn": real.urn,
        "hex": real.hex,
    }[form]
    await _set_parent_record(own.id, {"id": spelled})
    await _go(path, service, call, waiting, own)
    _ran_on(_H, _B_STORED)


# --- A target that the profile of the one who asked hides ---


@_PATHS
async def test_a_hidden_target_answers_like_a_gone_target(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
) -> None:
    """The record of who asked names a profile that sees no hostbox connector."""
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    await _store_profile(own.id, _HIDE)
    await _go(path, service, call, waiting, own)
    assert hosts == [], hosts


async def _set_own_record(request_id: uuid.UUID, field: str, value: Any) -> None:
    """Change one field of the step's own record: its target id, its hash or its call record."""
    async with get_sessionmaker()() as s, s.begin():
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        if field == "call_target":
            effect = dict(row.proposed_effect or {})
            effect["call_target"] = value
            row.proposed_effect = effect
            flag_modified(row, "proposed_effect")
        else:
            setattr(row, field, value)


def _code(answer: Any) -> Any:
    if isinstance(answer, dict):
        return (answer.get("extras") or {}).get("error_code")
    return (getattr(answer, "extras", None) or {}).get("error_code")


# --- A step of an approved run: the step's own record and its parent's ---


_STEP_PATHS = pytest.mark.parametrize("path", ["wait", "console"])


@_STEP_PATHS
@pytest.mark.parametrize(
    "change",
    [
        "no-hash",
        {"hash": None},
        {"hash": 5},
        {"hash": ""},
        {"id": None},
        {"id": 5},
        {"fqdn": 5},
        {"fqdn": ""},
    ],
)
async def test_a_broken_parent_record_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    change: Any,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    if change == "no-hash":
        async with get_sessionmaker()() as s, s.begin():
            row = await s.get(ApprovalRequest, own.id)
            assert row is not None and isinstance(row.resume_parent, dict)
            parent = dict(row.resume_parent)
            target = dict(parent["target"])
            target.pop("hash")
            parent["target"] = target
            row.resume_parent = parent
            flag_modified(row, "resume_parent")
    else:
        await _set_parent_record(own.id, change)
    answer = await _go(path, service, call, waiting, own)
    assert hosts == [], hosts
    assert _code(answer) == "target_not_recorded", answer


@_STEP_PATHS
@pytest.mark.parametrize(
    ("field", "value"),
    [("target_hash", None), ("target_id", None), ("target_hash", ""), ("call_target", {})],
    ids=["id-without-hash", "hash-without-id", "empty-hash", "call-target-empty"],
)
async def test_a_broken_record_of_the_step_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
    field: str,
    value: Any,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    await _set_own_record(own.id, field, value)
    answer = await _go(path, service, call, waiting, own)
    assert hosts == [], hosts
    assert _code(answer) == "target_not_recorded", answer


@_STEP_PATHS
async def test_a_complete_step_record_still_runs(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    stub_embedding_service: AsyncMock,
    path: str,
) -> None:
    service, call, waiting, own = await _waiting(
        monkeypatch, session, stub_embedding_service, step_on="box-b"
    )
    await _go(path, service, call, waiting, own)
    assert ("step", _B_STORED) in hosts, hosts
    assert ("parent", _H) in hosts, hosts
