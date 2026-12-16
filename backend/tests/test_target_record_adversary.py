# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A broken target record never sends a call (adversary pass of the target-record rule).

A request's target record has two allowed shapes: no target (no id, no hash,
a call record of exactly ``{"fqdn": None}``), or a target (an id, a hash that
is not empty, and a call record of exactly ``{"fqdn": host or None}``). A
step's record of its parent is ``None`` or exactly ``{"id", "fqdn", "hash"}``.

Each test makes the real call wait, has a person approve it with the real
approve, then changes ONE field of the stored record straight in the
database, and runs the request through one real path: the operator resume,
the agent's wait, the re-run after a failure, the final check of the
approved call (``bind_approved_run`` and ``may_go_ahead``), the connector
limit of the stored request, or a step of an approved run. The operation's
handler writes down each send. The expected answer: no send for a broken
record, and the complete records run as before.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import update
from sqlalchemy.orm.attributes import flag_modified

from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed
from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, Target
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations._target_connector_limit import (
    allowed_connectors_var,
    stored_request_outside_limit,
)
from meho_backplane.operations.approval_queue import approve_request, resume_dispatch_after_approval
from meho_backplane.operations.approval_rerun import rerun_failed_request
from meho_backplane.operations.approval_resume_checks import (
    apply_recorded_host,
    target_hash_of,
)
from meho_backplane.operations.approved_run_rights import (
    CallUnderApproval,
    bind_approved_run,
    may_go_ahead,
)
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.targets.caller_view import caller_view
from tests._people_behind_helpers import give_known_person
from tests._targets_helpers import _empty_connector_registry, _isolated_jwks_cache, _settings_env
from tests.test_agent_grant_required import _reset_state, stub_embedding_service
from tests.test_call_host_adversary import _agent, _person, _target
from tests.test_operations_dispatcher import _NoOpVaultConnector

# The fixtures this module takes from other modules (autouse ones included).
__all__ = [
    "_empty_connector_registry",
    "_isolated_jwks_cache",
    "_reset_state",
    "_settings_env",
    "stub_embedding_service",
]

_OP = "vault.kv.recordcheck"
_CONNECTOR = "vault-1.x"
_CARD = "card.invalid"
_PATHS = ["console", "agent", "rerun", "final-check", "connector-limit"]

#: Each send of the operation: the host, the per-call host and the target id it got.
_SENT: list[tuple[Any, Any, Any]] = []
#: When true, the next send fails once (for the re-run path).
_FAIL_NEXT: list[bool] = []


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del operator, params
    if _FAIL_NEXT:
        _FAIL_NEXT.clear()
        raise RuntimeError("the vendor failed")
    _SENT.append(
        (getattr(target, "host", None), getattr(target, "fqdn", None), getattr(target, "id", None))
    )
    return {"done": True}


@pytest.fixture
async def world(stub_embedding_service: AsyncMock) -> dict[str, uuid.UUID]:
    """The operation, which always waits for approval, and two targets."""
    _SENT.clear()
    _FAIL_NEXT.clear()
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=_OP,
        handler=_handler,
        summary="Write to a box.",
        description="Writes to one box.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        changes_rights=False,
    )
    return {
        "one": await _target("box-one", aliases=["one-alias"]),
        "two": await _target("box-two", aliases=["two-alias"], host="other.invalid"),
    }


def _args(target: Any, **extra: Any) -> dict[str, Any]:
    args: dict[str, Any] = {"connector_id": _CONNECTOR, "op_id": _OP, "params": {}, **extra}
    if target is not None:
        args["target"] = target
    return args


#: The call of shape B (a target with the host the call named) and of shape A (no target).
_ON_TARGET: dict[str, Any] = {"name": "box-one", "fqdn": _CARD}
_NO_TARGET = None


async def _park(target: Any, *, approve: bool = True) -> uuid.UUID:
    """The agent calls; the call waits; a person approves it (the real approve)."""
    await give_known_person(_agent())
    answer = await call_operation(_agent(), _args(target))
    assert answer["status"] == "awaiting_approval", answer
    request_id = uuid.UUID(answer["extras"]["approval_request_id"])
    if approve:
        async with get_sessionmaker()() as s:
            await approve_request(s, request_id, operator=_person())
            await s.commit()
    return request_id


async def _row(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        return row


_MISSING = object()


async def _set(request_id: uuid.UUID, field: str, value: Any) -> None:
    """Change one field of the stored record: ``target_id``, ``target_hash`` or ``call_target``."""
    async with get_sessionmaker()() as s, s.begin():
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        if field == "call_target":
            effect = dict(row.proposed_effect or {})
            if value is _MISSING:
                effect.pop("call_target", None)
            else:
                effect["call_target"] = value
            row.proposed_effect = effect
            flag_modified(row, "proposed_effect")
        else:
            setattr(row, field, value)


async def _hash_of(target_id: uuid.UUID, host: str | None) -> str:
    async with get_sessionmaker()() as s:
        target = await s.get(Target, target_id)
        assert target is not None
        apply_recorded_host(target, host)
        return target_hash_of(target)


def _code(answer: Any) -> Any:
    if isinstance(answer, dict):
        return (answer.get("extras") or {}).get("error_code")
    return (getattr(answer, "extras", None) or {}).get("error_code")


async def _final_check(request_id: uuid.UUID, call_target: Any) -> Any:
    """The final check of the approved call itself, as the dispatcher asks it."""
    row = await _row(request_id)
    target = None
    if call_target is not None:
        async with get_sessionmaker()() as s:
            target = await s.get(Target, row.target_id or call_target)
        apply_recorded_host(target, _CARD)
    with bind_approved_run(row):
        return await may_go_ahead(
            CallUnderApproval(
                connector_id=_CONNECTOR,
                op_id=_OP,
                target=target,
                params={},
                row_level="caution",
                level="caution",
                approved_call=True,
            )
        )


async def _run(path: str, request_id: uuid.UUID, call: Any, target_id: uuid.UUID | None) -> Any:
    """Run the approved request on *path*; the answer, or the refusal it gives."""
    if path == "console":
        return await resume_dispatch_after_approval(
            operator=_person(), request=await _row(request_id)
        )
    if path == "agent":
        return await _resume_approved_or_already_resumed(
            operator=_agent(),
            call_arguments=_args(call),
            awaiting_envelope={"op_id": _OP, "extras": {}},
            approval_request_id=request_id,
        )
    if path == "rerun":
        try:
            return await rerun_failed_request(operator=_agent(), request_id=request_id, params={})
        except Exception as error:  # the refusal of the re-run is its answer
            return error
    if path == "final-check":
        return await _final_check(request_id, target_id)
    allowed_reset = allowed_connectors_var.set(frozenset({_CONNECTOR}))
    try:
        with caller_view(_agent()):
            return await stored_request_outside_limit(_agent(), await _row(request_id))
    finally:
        allowed_connectors_var.reset(allowed_reset)


async def _prepared(path: str, call: Any) -> uuid.UUID:
    """A waiting, approved request; for the re-run its first run failed."""
    request_id = await _park(call)
    if path == "rerun":
        _FAIL_NEXT.append(True)
        await resume_dispatch_after_approval(operator=_person(), request=await _row(request_id))
        assert _SENT == []
    return request_id


def _refused(path: str, answer: Any) -> None:
    """The path did not let the request go ahead, and nothing was sent."""
    assert _SENT == [], _SENT
    if path == "final-check":
        assert answer is not None, answer
    elif path == "connector-limit":
        assert answer is True, answer
    elif path == "rerun":
        assert isinstance(answer, Exception), answer


# --- The controls: a complete record of each shape runs on each path ---


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize("shape", ["target", "no-target"])
async def test_a_complete_record_runs_as_before(
    world: dict[str, uuid.UUID], path: str, shape: str
) -> None:
    call = _ON_TARGET if shape == "target" else _NO_TARGET
    request_id = await _prepared(path, call)
    answer = await _run(path, request_id, call, world["one"] if call else None)
    if path == "final-check":
        assert answer is None, answer
    elif path == "connector-limit":
        assert answer is False, answer
    else:
        assert len(_SENT) == 1, (_SENT, answer)
        host, fqdn, target_id = _SENT[0]
        if shape == "target":
            assert (host, fqdn, target_id) == ("box.invalid", _CARD, world["one"])
        else:
            assert target_id is None


# --- Shape B with one field changed ---


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("target_hash", None),
        ("target_id", None),
        ("target_hash", ""),
        ("call_target", _MISSING),
        ("call_target", {}),
        ("call_target", {"fqdn": ""}),
        ("call_target", {"fqdn": _CARD, "extra": 1}),
        ("call_target", {"fqdn": 5}),
        ("call_target", [_CARD]),
        ("call_target", _CARD),
        ("call_target", None),
    ],
    ids=[
        "id-without-hash",
        "hash-without-id",
        "empty-hash",
        "call-target-missing",
        "call-target-empty",
        "call-target-empty-host",
        "call-target-extra-key",
        "call-target-host-not-text",
        "call-target-list",
        "call-target-text",
        "call-target-none",
    ],
)
async def test_a_broken_record_of_a_target_sends_nothing(
    world: dict[str, uuid.UUID], path: str, field: str, value: Any
) -> None:
    request_id = await _prepared(path, _ON_TARGET)
    await _set(request_id, field, value)
    answer = await _run(path, request_id, _ON_TARGET, world["one"])
    _refused(path, answer)
    if path in ("console", "agent"):
        assert _code(answer) == "target_not_recorded", answer


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize("hash_kind", ["whitespace", "other-target", "upper-case"])
async def test_a_record_with_a_hash_that_is_not_the_targets_sends_nothing(
    world: dict[str, uuid.UUID], path: str, hash_kind: str
) -> None:
    request_id = await _prepared(path, _ON_TARGET)
    if hash_kind == "whitespace":
        value = "   "
    elif hash_kind == "other-target":
        value = await _hash_of(world["two"], _CARD)
    else:
        value = (await _row(request_id)).target_hash.upper()
    await _set(request_id, "target_hash", value)
    answer = await _run(path, request_id, _ON_TARGET, world["one"])
    if path == "connector-limit":
        # The limit reads the connector, not the hash: the run itself refuses it.
        assert _SENT == []
        return
    _refused(path, answer)


@pytest.mark.parametrize("path", ["console", "agent", "rerun", "connector-limit"])
async def test_a_record_whose_target_is_gone_answers_gone(
    world: dict[str, uuid.UUID], path: str
) -> None:
    """A deleted target keeps its id and hash: the answer is target_gone_since_approval.

    The final check is not asked: it gets the target the run loaded, and a
    deleted target is not loaded.
    """
    from datetime import UTC, datetime

    request_id = await _prepared(path, _ON_TARGET)
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(Target).where(Target.id == world["one"]).values(deleted_at=datetime.now(UTC))
        )
    answer = await _run(path, request_id, _ON_TARGET, world["one"])
    _refused(path, answer)
    if path in ("console", "agent"):
        assert _code(answer) == "target_gone_since_approval", answer


# --- Shape A with one field changed ---


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("call_target", {"fqdn": _CARD}),
        ("target_hash", "a" * 64),
        ("target_id", "box-one"),
        ("call_target", _MISSING),
        ("call_target", {}),
        ("call_target", {"fqdn": None, "extra": 1}),
    ],
    ids=[
        "host-with-no-id",
        "hash-with-no-id",
        "id-with-no-hash",
        "call-target-missing",
        "call-target-empty",
        "call-target-extra-key",
    ],
)
async def test_a_broken_record_of_no_target_sends_nothing(
    world: dict[str, uuid.UUID], path: str, field: str, value: Any
) -> None:
    request_id = await _prepared(path, _NO_TARGET)
    if value == "box-one":
        value = world["one"]
    await _set(request_id, field, value)
    answer = await _run(path, request_id, _NO_TARGET, None)
    _refused(path, answer)
    if path in ("console", "agent"):
        assert _code(answer) == "target_not_recorded", answer


# --- A call that does not match the shape of its record ---


async def test_the_final_check_refuses_a_call_with_a_target_on_a_record_with_none(
    world: dict[str, uuid.UUID],
) -> None:
    request_id = await _park(_NO_TARGET)
    assert await _final_check(request_id, world["one"]) is not None


async def test_the_final_check_refuses_a_call_with_no_target_on_a_record_with_one(
    world: dict[str, uuid.UUID],
) -> None:
    request_id = await _park(_ON_TARGET)
    row = await _row(request_id)
    with bind_approved_run(row):
        stop = await may_go_ahead(
            CallUnderApproval(
                connector_id=_CONNECTOR,
                op_id=_OP,
                target=None,
                params={},
                row_level="caution",
                level="caution",
                approved_call=True,
            )
        )
    assert stop is not None


@pytest.mark.parametrize("call", [_ON_TARGET, {"name": "box-one"}])
async def test_the_agents_wait_on_a_record_with_no_target_never_sends_to_a_target(
    world: dict[str, uuid.UUID], call: dict[str, Any]
) -> None:
    request_id = await _park(_NO_TARGET)
    await _run("agent", request_id, call, None)
    assert [sent for sent in _SENT if sent[2] is not None] == [], _SENT


async def test_the_agents_wait_on_a_record_with_a_target_never_sends_without_it(
    world: dict[str, uuid.UUID],
) -> None:
    request_id = await _park(_ON_TARGET)
    await _run("agent", request_id, _NO_TARGET, None)
    for host, fqdn, target_id in _SENT:
        assert (host, fqdn, target_id) == ("box.invalid", _CARD, world["one"]), _SENT


# --- A new call and a broken waiting request: the same-call reuse and the retry key ---

#: What a second, identical call got back, per broken field and key (written for the report).
REUSE_SEEN: dict[str, Any] = {}


@pytest.mark.parametrize("key", [None, "same-key"])
@pytest.mark.parametrize(
    ("field", "value"),
    [("target_hash", None), ("target_id", None), ("call_target", _MISSING)],
    ids=["id-without-hash", "hash-without-id", "call-target-missing"],
)
async def test_a_new_call_is_not_handed_a_broken_waiting_request(
    world: dict[str, uuid.UUID], field: str, value: Any, key: str | None
) -> None:
    """The first call waits; its record breaks; the same call comes again."""
    extra = {} if key is None else {"idempotency_key": key}
    await give_known_person(_agent())
    first = await call_operation(_agent(), _args(_ON_TARGET, **extra))
    assert first["status"] == "awaiting_approval", first
    first_id = uuid.UUID(first["extras"]["approval_request_id"])
    await _set(first_id, field, value)
    second = await call_operation(_agent(), _args(_ON_TARGET, **extra))
    # Handed back: the caller is told to wait for the broken request, which can never run.
    given_back = second.get("status") == "awaiting_approval" and (
        (second.get("extras") or {}).get("approval_request_id") == str(first_id)
    )
    REUSE_SEEN[f"{field}-{key}"] = (second.get("status"), given_back)
    assert _SENT == []
    assert not given_back, second
