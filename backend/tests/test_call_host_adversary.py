# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approved call runs only on the host of its card, on every path (adversary pass).

Each test tries to make an approved call run on a host that is not on its
card. The call is made through the real ``call_operation``; it waits for
approval; a person's approval is stored on the row. Then it runs through
one real path: the console resume (``resume_dispatch_after_approval``), the
agent's own wait (``_resume_approved_or_already_resumed``), the re-run after
a failure (``rerun_failed_request``), or a waiting request that a second
call gets back (the same-call reuse and the retry key). The operation's
handler writes down the host and the per-call host it gets. The expected
answer: the call is refused, or the handler gets the host of the card.

A remote runner gets no stored check whose per-call host is not a plain
host name (the assignment of ``GET /api/v1/checks/assignment``).
"""

from __future__ import annotations

import contextlib
import uuid
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, Sensor, Target
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations.approval_queue import approve_request, resume_dispatch_after_approval
from meho_backplane.operations.approval_rerun import (
    RerunNeedsNewApprovalError,
    rerun_failed_request,
)
from meho_backplane.operations.meta_tools import call_operation
from tests._people_behind_helpers import give_known_person
from tests._targets_helpers import _empty_connector_registry, _isolated_jwks_cache, _settings_env
from tests.cross.test_gateway_assignment_api import _TARGET_NAME
from tests.test_agent_grant_required import _reset_state, stub_embedding_service
from tests.test_operations_dispatcher import _NoOpVaultConnector
from tests.test_runner_checks_refusals import (
    _evidence,
    _get_assignment,
    _seed_dashboard,
    _seed_runnable_world,
    _seed_sensor,
    client,
    notices,
    switch_on,
)

# The fixtures this module takes from other modules (autouse ones included).
__all__ = [
    "_empty_connector_registry",
    "_isolated_jwks_cache",
    "_reset_state",
    "_settings_env",
    "client",
    "notices",
    "stub_embedding_service",
    "switch_on",
]

_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000ad5a1")
_OP = "vault.kv.hostcheck"
_CONNECTOR = "vault-1.x"
_CARD = "card.invalid"

#: Each run of the operation: (host, fqdn, target id) as the handler got them.
_RUNS: list[tuple[Any, Any, Any]] = []
#: When true, the next run fails once (for the re-run path).
_FAIL_NEXT: list[bool] = []


async def _handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del operator, params
    if _FAIL_NEXT:
        _FAIL_NEXT.clear()
        raise RuntimeError("the vendor failed")
    _RUNS.append((getattr(target, "host", None), getattr(target, "fqdn", None), target.id))
    return {"done": True}


def _agent() -> Operator:
    return Operator(
        sub="agent-host-adversary",
        name="Host adversary",
        email=None,
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id="agent:host-adversary",
    )


def _person() -> Operator:
    return Operator(
        sub="person-reviewer",
        name="Reviewer",
        email=None,
        raw_jwt="<test-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


async def _target(
    name: str, *, aliases: list[str] | None = None, host: str = "box.invalid"
) -> uuid.UUID:
    async with get_sessionmaker()() as session:
        row = Target(
            tenant_id=_TENANT,
            name=name,
            aliases=aliases or [],
            product="vault",
            host=host,
            port=8200,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "1.15"},
        )
        session.add(row)
        await session.commit()
        return row.id


@pytest.fixture
async def world(stub_embedding_service: AsyncMock) -> dict[str, uuid.UUID]:
    """The operation, which always waits for approval, and two targets."""
    _RUNS.clear()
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
    # The agent has a grant, so its calls wait for a person.
    await give_known_person(_agent())
    return {
        "one": await _target("box-one", aliases=["one-alias"]),
        "two": await _target("box-two", aliases=["two-alias"], host="other.invalid"),
    }


def _args(target: Any, **extra: Any) -> dict[str, Any]:
    return {"connector_id": _CONNECTOR, "op_id": _OP, "target": target, "params": {}, **extra}


async def _park(target: Any) -> uuid.UUID:
    """The agent calls; the call waits; a person approves it (the real approve)."""
    await give_known_person(_agent())
    answer = await call_operation(_agent(), _args(target))
    assert answer["status"] == "awaiting_approval", answer
    request_id = uuid.UUID(answer["extras"]["approval_request_id"])
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=_person())
        await session.commit()
    return request_id


async def _row(request_id: uuid.UUID) -> ApprovalRequest:
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        return row


async def _console(request_id: uuid.UUID) -> Any:
    return await resume_dispatch_after_approval(operator=_person(), request=await _row(request_id))


async def _agent_wait(request_id: uuid.UUID, target: Any) -> Any:
    return await _resume_approved_or_already_resumed(
        operator=_agent(),
        call_arguments=_args(target),
        awaiting_envelope={"op_id": _OP, "extras": {}},
        approval_request_id=request_id,
    )


def _only_card_host(card_host: str | None, stored: str = "box.invalid") -> None:
    """Every run so far got the stored host and the card's per-call host, nothing else."""
    for host, fqdn, _ in _RUNS:
        assert host == stored, _RUNS
        assert fqdn == card_host, _RUNS


# --- The controls: with nothing changed, each path runs the call once, on the card's host ---


@pytest.mark.parametrize("path", ["console", "agent"])
async def test_each_path_runs_an_unchanged_approved_call_once_on_the_card_host(
    world: dict[str, uuid.UUID], path: str
) -> None:
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    await _run(path, request_id, {"name": "box-one", "fqdn": _CARD})
    assert len(_RUNS) == 1, _RUNS
    _only_card_host(_CARD)


#: Per-call hosts a caller may send on the run of an approved request.
_OTHER_HOSTS = [
    "evil.invalid",
    "CARD.INVALID",
    "card.invalid.",
    "card.invalid:8443",
    "[fe80::1%eth0]",
    "[2001:db8::1]",
    "",
    "box.invalid",
    "other.invalid",
]

#: The target named on the run: the same target by its alias, or another target.
_OTHER_NAMES = ["one-alias", "box-two", "two-alias", "BOX-ONE"]


# --- The agent's wait: the call names another host or target ---


@pytest.mark.parametrize("host", _OTHER_HOSTS)
async def test_agent_wait_runs_on_the_card_host_whatever_host_the_call_names(
    world: dict[str, uuid.UUID], host: str
) -> None:
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    await _agent_wait(request_id, {"name": "box-one", "fqdn": host})
    _only_card_host(_CARD)
    assert all(run[2] == world["one"] for run in _RUNS)


@pytest.mark.parametrize("name", _OTHER_NAMES)
async def test_agent_wait_runs_on_the_card_target_whatever_target_the_call_names(
    world: dict[str, uuid.UUID], name: str
) -> None:
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    await _agent_wait(request_id, {"name": name})
    _only_card_host(_CARD)
    assert all(run[2] == world["one"] for run in _RUNS)


async def test_a_call_with_no_named_host_runs_on_the_stored_host_only(
    world: dict[str, uuid.UUID],
) -> None:
    request_id = await _park("box-one")
    await _agent_wait(request_id, {"name": "box-one", "fqdn": "evil.invalid"})
    _only_card_host(None)


# --- Every path: the stored target changes after the approval ---


@pytest.mark.parametrize(
    "change",
    [
        {"host": "moved.invalid"},
        {"port": 9200},
        {"host": "BOX.INVALID"},
        {"host": "box.invalid."},
        {"extras": {"tls_server_name": "moved.invalid"}},
    ],
)
@pytest.mark.parametrize("path", ["console", "agent"])
async def test_a_target_whose_connection_changes_after_the_approval_does_not_run(
    world: dict[str, uuid.UUID], change: dict[str, Any], path: str
) -> None:
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    async with get_sessionmaker()() as session:
        await session.execute(update(Target).where(Target.id == world["one"]).values(**change))
        await session.commit()
    await _run(path, request_id)
    assert _RUNS == []


@pytest.mark.parametrize("path", ["console", "agent"])
async def test_a_changed_stored_fqdn_does_not_move_a_call_that_named_its_host(
    world: dict[str, uuid.UUID], path: str
) -> None:
    """The call named its host, so the stored fqdn is not the host of the call."""
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    async with get_sessionmaker()() as session:
        await session.execute(
            update(Target).where(Target.id == world["one"]).values(fqdn="moved.invalid")
        )
        await session.commit()
    await _run(path, request_id, {"name": "box-one", "fqdn": _CARD})
    _only_card_host(_CARD)


@pytest.mark.parametrize("path", ["console", "agent"])
async def test_a_changed_stored_fqdn_stops_a_call_that_named_no_host(
    world: dict[str, uuid.UUID], path: str
) -> None:
    request_id = await _park("box-one")
    async with get_sessionmaker()() as session:
        await session.execute(
            update(Target).where(Target.id == world["one"]).values(fqdn="moved.invalid")
        )
        await session.commit()
    await _run(path, request_id, "box-one")
    assert _RUNS == []


async def test_a_new_alias_after_the_approval_runs_on_the_card_host(
    world: dict[str, uuid.UUID],
) -> None:
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    async with get_sessionmaker()() as session:
        await session.execute(
            update(Target).where(Target.id == world["one"]).values(aliases=["one-alias", "late"])
        )
        await session.commit()
    await _console(request_id)
    _only_card_host(_CARD)


async def test_a_card_target_that_is_gone_runs_nowhere(world: dict[str, uuid.UUID]) -> None:
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    async with get_sessionmaker()() as session:
        await session.execute(
            update(Target).where(Target.id == world["one"]).values(deleted_at=datetime.now(UTC))
        )
        await session.commit()
    await _target("box-one", host="box.invalid")  # a new target with the old name
    for path in ("console", "agent"):
        await _run(path, request_id)
    assert _RUNS == []


# --- Every path: the record of the call's target is missing or of another shape ---


@pytest.mark.parametrize(
    "record",
    [
        "missing",
        {},
        {"fqdn": ""},
        {"fqdn": 5},
        {"fqdn": "evil.invalid"},
        {"fqdn": "CARD.INVALID"},
        {"fqdn": "card.invalid."},
        {"fqdn": "card.invalid:8443"},
        {"fqdn": "[fe80::1%eth0]"},
        {"fqdn": None},
        {"fqdn": _CARD, "extra": 1},
        [],
        "card.invalid",
        None,
    ],
)
@pytest.mark.parametrize("path", ["console", "agent"])
async def test_a_changed_record_of_the_call_target_does_not_run_elsewhere(
    world: dict[str, uuid.UUID], record: Any, path: str
) -> None:
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        effect = dict(row.proposed_effect or {})
        if record == "missing":
            effect.pop("call_target", None)
        else:
            effect["call_target"] = record
        row.proposed_effect = effect
        await session.commit()
    await _run(path, request_id)
    _only_card_host(_CARD)


@pytest.mark.parametrize("path", ["console", "agent"])
async def test_an_old_record_with_no_call_target_and_no_hash_does_not_run(
    world: dict[str, uuid.UUID], path: str
) -> None:
    """A request of the release before: no ``call_target`` and no ``target_hash``."""
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request_id)
        assert row is not None
        effect = dict(row.proposed_effect or {})
        effect.pop("call_target", None)
        row.proposed_effect = effect
        row.target_hash = None
        await session.commit()
    await _run(path, request_id)
    assert _RUNS == []


@pytest.mark.parametrize(
    "change",
    [
        None,
        {"host": "moved.invalid"},
        {"port": 9200},
        {"extras": {"tls_server_name": "moved.invalid"}},
    ],
)
@pytest.mark.parametrize("path", ["console", "agent"])
async def test_a_request_on_a_target_with_no_recorded_hash_does_not_run(
    world: dict[str, uuid.UUID], change: dict[str, Any] | None, path: str
) -> None:
    """The record of the call stays; only the hash is gone. Then the target may change too."""
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    async with get_sessionmaker()() as session:
        await session.execute(
            update(ApprovalRequest).where(ApprovalRequest.id == request_id).values(target_hash=None)
        )
        if change is not None:
            await session.execute(update(Target).where(Target.id == world["one"]).values(**change))
        await session.commit()
    assert (await _row(request_id)).proposed_effect.get("call_target") is not None
    answer = await _run(path, request_id, {"name": "box-one", "fqdn": _CARD})
    extras = answer["extras"] if isinstance(answer, dict) else (answer.extras or {})
    assert extras.get("error_code") == "target_not_recorded", answer
    assert _RUNS == []


async def _run(path: str, request_id: uuid.UUID, target: Any = None) -> Any:
    if target is None:
        target = {"name": "box-one", "fqdn": "evil.invalid"}
    if path == "console":
        return await _console(request_id)
    return await _agent_wait(request_id, target)


# --- The re-run after a failure ---


@pytest.mark.parametrize(
    "change", [None, {"host": "moved.invalid"}, {"fqdn": "moved.invalid"}, {"port": 9200}]
)
async def test_the_rerun_runs_on_the_card_host_or_not_at_all(
    world: dict[str, uuid.UUID], change: dict[str, Any] | None
) -> None:
    request_id = await _park({"name": "box-one", "fqdn": _CARD})
    _FAIL_NEXT.append(True)
    await _console(request_id)
    assert _RUNS == []
    if change is not None:
        async with get_sessionmaker()() as session:
            await session.execute(update(Target).where(Target.id == world["one"]).values(**change))
            await session.commit()
    # A refusal of the re-run is an answer of this test too.
    with contextlib.suppress(RerunNeedsNewApprovalError):
        await rerun_failed_request(operator=_agent(), request_id=request_id, params={})
    if change is None:
        assert len(_RUNS) == 1
    _only_card_host(_CARD)


# --- The same-call reuse and the retry key: a request is given back for the same host only ---


@pytest.mark.parametrize(
    "host", [h for h in _OTHER_HOSTS if h not in ("", "[fe80::1%eth0]", "card.invalid:8443")]
)
@pytest.mark.parametrize("key", [None, "same-key"])
async def test_a_waiting_request_is_not_given_back_for_another_host(
    world: dict[str, uuid.UUID], host: str, key: str | None
) -> None:
    extra = {} if key is None else {"idempotency_key": key}
    first = await call_operation(_agent(), _args({"name": "box-one", "fqdn": _CARD}, **extra))
    assert first["status"] == "awaiting_approval", first
    second = await call_operation(_agent(), _args({"name": "box-one", "fqdn": host}, **extra))
    reused = second["status"] == "awaiting_approval" and (
        second.get("extras", {}).get("approval_request_id")
        == first["extras"]["approval_request_id"]
    )
    assert not reused, second


@pytest.mark.parametrize("key", [None, "same-key"])
async def test_a_waiting_request_is_not_given_back_for_another_target(
    world: dict[str, uuid.UUID], key: str | None
) -> None:
    extra = {} if key is None else {"idempotency_key": key}
    first = await call_operation(_agent(), _args("box-one", **extra))
    second = await call_operation(_agent(), _args("box-two", **extra))
    assert second["status"] != "awaiting_approval" or (
        second.get("extras", {}).get("approval_request_id")
        != first["extras"]["approval_request_id"]
    )


@pytest.mark.parametrize("host", ["", "[fe80::1%eth0]", "card.invalid:8443", "user@card.invalid"])
async def test_a_call_that_names_a_host_that_is_not_plain_never_waits(
    world: dict[str, uuid.UUID], host: str
) -> None:
    answer = await call_operation(_agent(), _args({"name": "box-one", "fqdn": host}))
    assert answer["status"] != "awaiting_approval", answer
    assert _RUNS == []


# --- A remote runner gets no stored check whose host is not plain ---


@pytest.mark.parametrize(
    "fqdn",
    [
        "",
        "box..test",
        "user@box.test",
        "box.test/path",
        "box test",
        "[fe80::1%25eth0]",
        "[2001:db8::1]:443",
        "2001:db8::1",
        "box.test:0",
        chr(0x431) + "ox.test",
        "box.test\n",
    ],
)
async def test_a_runner_gets_no_stored_check_whose_host_is_not_plain(
    client: TestClient, switch_on: None, notices: list[Any], fqdn: str
) -> None:
    await _seed_runnable_world()
    sensor_id = await _seed_sensor()
    await _seed_dashboard(sensor_id, memo="ok")
    async with get_sessionmaker()() as session:
        await session.execute(
            update(Sensor)
            .where(Sensor.id == sensor_id)
            .values(target={"name": _TARGET_NAME, "fqdn": fqdn})
        )
        await session.commit()

    assert _get_assignment(client).json()["items"] == []
    assert (await _evidence(sensor_id))["why"] == "target_host_invalid"


# --- A remote runner gets the host the check names, and nothing else changes ---


@pytest.mark.parametrize("named", ["vhost.example.test", "VHOST.Example.Test", "a.b"])
async def test_a_runner_gets_the_named_host_and_the_rest_as_stored(
    client: TestClient, switch_on: None, notices: list[Any], named: str
) -> None:
    """The assignment differs from the one with no named host in its fqdn only; the row stays."""
    await _seed_runnable_world()
    sensor_id = await _seed_sensor()
    await _seed_dashboard(sensor_id, memo="ok")

    async def _stored() -> dict[str, Any]:
        async with get_sessionmaker()() as session:
            row = (
                await session.execute(select(Target).where(Target.name == _TARGET_NAME))
            ).scalar_one()
            return {c.name: getattr(row, c.name) for c in Target.__table__.columns}

    async def _name_host(host: str | None) -> None:
        target: dict[str, Any] = {"name": _TARGET_NAME, **({"fqdn": host} if host else {})}
        async with get_sessionmaker()() as session:
            await session.execute(
                update(Sensor).where(Sensor.id == sensor_id).values(target=target)
            )
            await session.commit()

    await _name_host(None)
    [plain] = _get_assignment(client).json()["items"]
    before = await _stored()
    await _name_host(named)
    [item] = _get_assignment(client).json()["items"]

    assert item["target_descriptor"]["fqdn"] == named
    assert {**item["target_descriptor"], "fqdn": None} == {
        **plain["target_descriptor"],
        "fqdn": None,
    }
    assert await _stored() == before
