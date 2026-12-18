# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``targets.probe`` finds its target as the caller may see it.

The op names its target in its params. It finds that target with the view
of the caller: the connector list of a hosted agent, and the MCP profile of
the session. In the run of an approved request the profile is the one of
the session that asked, whoever runs the request, also the same person in
the web console.

These tests go through the real wait, approve and run, with real target
rows and two connectors of one made-up product:

* the target's preferred connector changes, while the request waits, to
  one outside the profile of the one who asked: the run answers like a
  name with no target, no probe is sent and no result is stored;
* the control: with no change of the target the probe runs;
* a hosted agent that may use only the target registry gets the answer of
  a name with no target for a target of another connector;
* the target leaves the profile while MEHO waits for the system: MEHO reads
  it a second time under a row lock and only then stores, so nothing is
  stored and the answer is the one of a name with no target;
* the audit of such a probe goes through a real approved run, by name and
  by alias: the test reads the stored audit rows of the run, and a row of
  the MCP audit writer written after it in the same context;
* a change between two connectors of the view during the probe stores
  nothing and answers 409.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
import structlog
from sqlalchemy import select

from meho_backplane.api.v1.targets import PROBE_SETTINGS_CHANGED
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors._shared.vault_creds import TargetSecretNotFoundError
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import deregister_connector_v2, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.connectors.targets.probe import (
    TARGETS_PROBE_OP_ID,
    register_targets_probe_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditEventClass, AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.mcp.audit import write_mcp_audit_row
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._target_connector_limit import connector_limit
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings
from tests._people_behind_helpers import give_known_person

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._probe_waits import make_the_probe_wait
from ._targets_helpers import _insert_target

pytestmark = pytest.mark.asyncio

_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)
_PROFILE = "registry-and-fence-rest"
#: The connector of the profile, and one of the same product outside it.
_INSIDE, _OUTSIDE = "fence-rest", "fence-soap"
#: A hosted agent with this list may use the target registry and no fence target.
_REGISTRY_ONLY = frozenset({TARGETS_REGISTRY_CONNECTOR_ID})

#: The name of every target a connector was asked to detect.
_PROBED: list[str] = []
#: What happens while a connector detects a target, as another login would do it.
_WHILE_PROBING: list[Callable[[], Awaitable[None]]] = []


class _FenceConnector(Connector):
    """A connector of the made-up product ``fence``; a detection is written to ``_PROBED``."""

    product = "fence"
    version = "1.0"

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        _PROBED.append(str(target.name))
        for change in _WHILE_PROBING:
            await change()
        return FingerprintResult(
            vendor="example-vendor",
            product="fence",
            version="2.4.1",
            build="b77",
            reachable=True,
            probed_at=datetime(2026, 12, 11, 12, 0, tzinfo=UTC),
            probe_method="version-endpoint",
        )

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


class _FenceRest(_FenceConnector):
    impl_id = _INSIDE


class _FenceSoap(_FenceConnector):
    impl_id = _OUTSIDE


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The probe's settings, two connectors of one product, and a profile with only the first."""
    profile = {"tools": "operate", "connectors": ["targets-registry", _INSIDE], "read_only": False}
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps({_PROFILE: profile}))
    monkeypatch.delenv("TARGETS_PROBE_REASON", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    _PROBED.clear()
    _WHILE_PROBING.clear()
    for cls in (_FenceRest, _FenceSoap):
        register_connector_v2(product="fence", version="1.0", impl_id=cls.impl_id, cls=cls)
    yield
    for cls in (_FenceRest, _FenceSoap):
        deregister_connector_v2(product="fence", version="1.0", impl_id=cls.impl_id)
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest_asyncio.fixture(autouse=True)
async def _registered_op(_env: None) -> AsyncIterator[None]:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_probe_operation(embedding_service=service)
    # These tests run the approved run: the probe waits, as an admin can make it.
    await make_the_probe_wait()
    yield


def _login(sub: str, kind: PrincipalKind = PrincipalKind.USER, **fields: Any) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        **fields,
    )


def _asker() -> Operator:
    """A tenant Admin in an MCP session of the profile."""
    return _login("p-asker", mcp_tool_profile=_PROFILE)


def _in_the_web_console(person: Operator) -> Operator:
    """The same person in the web console: no MCP profile, so every target is in view."""
    return person.model_copy(update={"web_session": True, "mcp_tool_profile": None})


_APPROVERS = pytest.mark.parametrize("approver", ["the same person", "another person"])


def _approver(who: str) -> Operator:
    if who == "the same person":
        return _in_the_web_console(_asker())
    return _login("p-approver", web_session=True)


async def _seed(name: str) -> TargetORM:
    """A fence target that prefers the connector of the profile."""
    return await _insert_target(
        tenant_id=_TENANT_ID,
        name=name,
        product="fence",
        host=f"{name}.example.test",
        preferred_impl_id=_INSIDE,
    )


async def _set(target_id: uuid.UUID, field: str, value: Any) -> None:
    async with get_sessionmaker()() as session, session.begin():
        stored = await session.get(TargetORM, target_id)
        assert stored is not None
        setattr(stored, field, value)


async def _stored_result(target_id: uuid.UUID) -> dict[str, Any] | None:
    async with get_sessionmaker()() as session:
        row = await session.get(TargetORM, target_id)
    assert row is not None
    return row.fingerprint


def _args(name: str) -> dict[str, Any]:
    return {
        "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
        "op_id": TARGETS_PROBE_OP_ID,
        "params": {"name": name},
    }


async def _wait(asker: Operator, name: str) -> uuid.UUID:
    """The asker's probe waits for a person; give the id of the request."""
    if asker.principal_kind is not PrincipalKind.USER:
        await give_known_person(asker)
    call = await call_operation(asker, _args(name))
    assert call["status"] == "awaiting_approval", call
    return uuid.UUID(str(call["extras"]["approval_request_id"]))


async def _approve_and_run(request_id: uuid.UUID, approver: Operator) -> Any:
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=approver)
        await session.commit()
    return await resume_dispatch_after_approval(operator=approver, request=request)


async def _approved_probe(
    name: str, change: str, approver: Operator
) -> tuple[Any, TargetORM, uuid.UUID]:
    """A probe that a session of the profile asked for; *change* happens while it waits."""
    row = await _seed(name)
    request_id = await _wait(_asker(), name)
    if change == "outside the profile":
        await _set(row.id, "preferred_impl_id", _OUTSIDE)
    elif change == "deleted":
        await _set(row.id, "deleted_at", datetime.now(UTC))
    return await _approve_and_run(request_id, approver), row, request_id


def _cut(answer: Any, **names: Any) -> dict[str, Any]:
    """The answer of a run, with each value of *names* replaced by its key."""
    shown = answer.model_dump(mode="json")
    for key in ("audit_id", "duration_ms"):
        shown.pop(key, None)
    text = json.dumps(shown, sort_keys=True)
    for key, value in names.items():
        text = text.replace(str(value), f"<{key}>")
    cut: dict[str, Any] = json.loads(text)
    return cut


def _error_text(answer: Any) -> str:
    return str(answer.extras.get("exception_message") or answer.error)


# ---------------------------------------------------------------------------
# The run of an approved probe
# ---------------------------------------------------------------------------


@_APPROVERS
async def test_an_approved_probe_sends_nothing_to_a_target_outside_the_askers_profile(
    approver: str,
) -> None:
    """The target moves outside the profile while the request waits; a person approves.

    Also when the person who asked approves the own request in the web
    console, where every target is in view. The answer is the one of a
    deleted target. No probe is sent and no result is stored.
    """
    hidden, hidden_row, hidden_request = await _approved_probe(
        "probe-moved", "outside the profile", _approver(approver)
    )
    gone, gone_row, gone_request = await _approved_probe(
        "probe-gone", "deleted", _approver(approver)
    )

    assert hidden.status != "ok", hidden
    assert _cut(hidden, request=hidden_request, target=hidden_row.id, name=hidden_row.name) == _cut(
        gone, request=gone_request, target=gone_row.id, name=gone_row.name
    )
    assert hidden_row.host not in json.dumps(hidden.model_dump(mode="json"))
    assert _PROBED == []
    assert await _stored_result(hidden_row.id) is None


@_APPROVERS
async def test_an_approved_probe_runs_on_a_target_inside_the_askers_profile(approver: str) -> None:
    """The control: with no change of the target, the approved probe runs and stores its result."""
    ran, row, _ = await _approved_probe("probe-kept", "none", _approver(approver))

    assert ran.status == "ok", ran
    assert [row.name] == _PROBED
    stored = await _stored_result(row.id)
    assert stored is not None
    assert stored["version"] == "2.4.1"


async def test_the_agents_own_approved_probe_uses_the_recorded_profile() -> None:
    """An agent's request runs with the profile it recorded, not the one of the run's caller."""
    row = await _seed("probe-agent")
    agent = _login("agent:prober", PrincipalKind.AGENT, mcp_tool_profile=_PROFILE)
    request_id = await _wait(agent, row.name)
    await _set(row.id, "preferred_impl_id", _OUTSIDE)

    ran = await _approve_and_run(request_id, _login("p-approver", web_session=True))

    # The request records the target: the run answers it is no longer there.
    assert ran.status != "ok", ran
    assert ran.extras["error_code"] == "target_gone_since_approval", ran
    assert _PROBED == []
    assert await _stored_result(row.id) is None


# ---------------------------------------------------------------------------
# A direct call
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("by", ["name", "id"])
async def test_a_session_with_a_profile_probes_no_target_outside_it(by: str) -> None:
    """The call of a session of the profile: the answer of a name or id with no target."""
    row = await _seed(f"outside-{by}")
    await _set(row.id, "preferred_impl_id", _OUTSIDE)
    asker = _asker()
    value = row.name if by == "name" else str(row.id)
    missing = "no-such-target" if by == "name" else str(uuid.uuid4())

    async def run(name: str) -> Any:
        return await dispatch(
            operator=asker,
            connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
            op_id=TARGETS_PROBE_OP_ID,
            target=None,
            params={"name": name},
            _approved=True,
        )

    hidden, no_target = await run(value), await run(missing)

    assert hidden.status == "error", hidden
    assert "no_target" in _error_text(hidden)
    assert _cut(hidden, value=value) == _cut(no_target, value=missing)
    assert _PROBED == []
    assert await _stored_result(row.id) is None


# ---------------------------------------------------------------------------
# The connector list of a hosted agent
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("by", ["name", "id"])
async def test_a_hosted_agent_probes_no_target_outside_its_connector_list(by: str) -> None:
    """A hosted agent that may use only the target registry, in a session with no MCP profile.

    The call gets the answer of a name or id with no target and does not
    wait, and so does the run.
    """
    row = await _seed(f"listed-out-{by}")
    agent = _login("agent:hosted", PrincipalKind.AGENT)
    assert agent.mcp_tool_profile is None
    value = row.name if by == "name" else str(row.id)
    missing = "no-such-target" if by == "name" else str(uuid.uuid4())

    async def run(name: str) -> Any:
        return await dispatch(
            operator=agent,
            connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
            op_id=TARGETS_PROBE_OP_ID,
            target=None,
            params={"name": name},
            _approved=True,
        )

    await give_known_person(agent)
    with connector_limit(_REGISTRY_ONLY):
        call = await call_operation(agent, _args(value))
        hidden, no_target = await run(value), await run(missing)
    async with get_sessionmaker()() as session:
        assert (await session.execute(select(ApprovalRequest))).first() is None

    assert call["extras"]["error_code"] == "no_target", call
    assert row.host not in json.dumps(call)
    assert hidden.status == "error", hidden
    assert _cut(hidden, value=value) == _cut(no_target, value=missing)
    assert row.host not in json.dumps(hidden.model_dump(mode="json"))
    assert _PROBED == []
    assert await _stored_result(row.id) is None


# ---------------------------------------------------------------------------
# A change while MEHO waits for the system
# ---------------------------------------------------------------------------


async def test_a_target_that_leaves_the_profile_during_the_probe_stores_nothing() -> None:
    """The target moves outside the profile while MEHO waits for the system's answer.

    MEHO reads the target a second time under a row lock, checks the view of
    the caller on the locked values, and only then stores the result. The
    target is outside the view then, so nothing is stored, and the answer
    is the one of a name with no target.
    """
    row = await _seed("probe-leaves")
    twin = await _seed("probe-leaves-twin")
    asker = _asker()

    async def leave() -> None:
        await _set(row.id, "preferred_impl_id", _OUTSIDE)

    async def run(name: str) -> Any:
        return await dispatch(
            operator=asker,
            connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
            op_id=TARGETS_PROBE_OP_ID,
            target=None,
            params={"name": name},
            _approved=True,
        )

    _WHILE_PROBING.append(leave)
    hidden = await run(row.name)
    _WHILE_PROBING.clear()
    no_target = await run("no-such-target")
    # The same name, asked again now that the target is outside the view.
    asked_again = await run(row.name)

    assert [row.name] == _PROBED
    assert hidden.status == "error", hidden
    assert "no_target" in _error_text(hidden)
    assert _cut(hidden, value=row.name) == _cut(asked_again, value=row.name)
    assert twin.name in str(hidden.extras["matches"])
    assert "no_target" in _error_text(no_target)
    assert row.host not in json.dumps(hidden.model_dump(mode="json"))
    assert await _stored_result(row.id) is None


@pytest.mark.parametrize("by", ["name", "alias"])
async def test_a_probe_target_that_leaves_the_view_is_not_in_the_audit_row(by: str) -> None:
    """A session of the profile asks; the target leaves the profile while MEHO probes it.

    The answer is the one of a name with no target. No audit row of the run
    holds the target's id or host, or a ``target_name``; the name shows only
    as the ``query`` the caller sent. An MCP audit row written after the run
    in the same context names no target.
    """
    row = await _insert_target(
        tenant_id=_TENANT_ID,
        name="probe-leaves-audit",
        aliases=["probe-leaves-alias"],
        product="fence",
        host="probe-leaves-audit.example.test",
        preferred_impl_id=_INSIDE,
    )
    request_id = await _wait(_asker(), row.name if by == "name" else "probe-leaves-alias")

    async def leave() -> None:
        await _set(row.id, "preferred_impl_id", _OUTSIDE)

    approver = _login("p-approver", web_session=True)
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=approver)
        await session.commit()
        before = set((await session.execute(select(AuditLog.id))).scalars().all())
    _WHILE_PROBING.append(leave)
    structlog.contextvars.clear_contextvars()
    ran = await resume_dispatch_after_approval(operator=approver, request=request)
    audit_id = await write_mcp_audit_row(
        event_class=AuditEventClass.OPERATION_EXECUTION,
        operator=_asker(),
        method="tools/call",
        path="/mcp",
        status_code=200,
        duration_ms=1.0,
        payload={"op_id": TARGETS_PROBE_OP_ID},
        audit_query=False,
    )
    async with get_sessionmaker()() as session:
        audit = await session.get_one(AuditLog, audit_id)
        written = [
            r for r in (await session.execute(select(AuditLog))).scalars() if r.id not in before
        ]

    shown = json.dumps([r.payload for r in written])
    assert [row.name] == _PROBED
    assert written
    assert all(r.target_id is None for r in written)
    # The name shows only as the ``query`` the caller sent, as for a name with no target.
    assert all("target_name" not in (r.payload or {}) for r in written)
    assert str(row.id) not in shown
    assert row.host not in shown
    assert ran.status != "ok", ran
    assert "no_target" in _error_text(ran)
    assert audit.target_id is None
    assert row.name not in json.dumps(audit.payload)
    assert await _stored_result(row.id) is None


_FAILURES: dict[str, Callable[[TargetORM], BaseException]] = {
    "time-out": lambda row: TimeoutError("the system did not answer"),
    "target error": lambda row: ConnectionRefusedError("the system refused the connection"),
    "credential error": lambda row: TargetSecretNotFoundError(
        target_name=row.name, secret_ref=f"targets/{row.name}"
    ),
}


@pytest.mark.parametrize("by", ["alias", "id"])
@pytest.mark.parametrize("failure", sorted(_FAILURES))
async def test_a_failed_probe_of_a_target_that_left_the_view_answers_like_a_new_lookup(
    by: str, failure: str
) -> None:
    """Asked and approved; the target leaves the profile, then the probe fails.

    The view is checked first on every way out of a probe: the answer is the
    one of a new lookup of the typed value, and no audit row of the run
    holds the target's name, id, host or secret path.
    """
    way = failure.replace(" ", "-")
    name = f"probe-fails-{way}-{by}"
    row = await _insert_target(
        tenant_id=_TENANT_ID,
        name=name,
        aliases=[f"typed-{way}"],
        product="fence",
        host=f"{name}.example.test",
        preferred_impl_id=_INSIDE,
    )
    typed = f"typed-{way}" if by == "alias" else str(row.id)
    request_id = await _wait(_asker(), typed)
    approver = _login("p-approver", web_session=True)
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=approver)
        await session.commit()
        before = set((await session.execute(select(AuditLog.id))).scalars().all())

    async def leave_then_fail() -> None:
        await _set(row.id, "preferred_impl_id", _OUTSIDE)
        raise _FAILURES[failure](row)

    _WHILE_PROBING.append(leave_then_fail)
    structlog.contextvars.clear_contextvars()
    ran = await resume_dispatch_after_approval(operator=approver, request=request)
    _WHILE_PROBING.clear()
    fresh = await dispatch(
        operator=_asker(),
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_PROBE_OP_ID,
        target=None,
        params={"name": typed},
        _approved=True,
    )
    async with get_sessionmaker()() as session:
        written = [
            r for r in (await session.execute(select(AuditLog))).scalars() if r.id not in before
        ]
    shown = json.dumps([r.payload for r in written], default=str)
    answer = json.dumps(ran.model_dump(mode="json"), default=str)

    assert ran.status != "ok", ran
    assert _error_text(ran) == _error_text(fresh)
    assert all(r.target_id != row.id for r in written)
    assert all("target_name" not in (r.payload or {}) for r in written)
    for fact in (row.name, row.host, f"targets/{row.name}"):
        assert fact not in shown
        assert fact not in answer


async def test_a_change_between_two_visible_connectors_during_the_probe_stores_nothing() -> None:
    """With no profile, both connectors are in view; the preferred one changes while MEHO probes.

    The result came from the connector that was preferred before, so MEHO
    stores nothing and asks to probe the target again.
    """
    row = await _seed("probe-switches-connector")

    async def switch() -> None:
        await _set(row.id, "preferred_impl_id", _OUTSIDE)

    _WHILE_PROBING.append(switch)
    ran = await dispatch(
        operator=_login("p-no-profile"),
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_PROBE_OP_ID,
        target=None,
        params={"name": row.name},
        _approved=True,
    )

    assert [row.name] == _PROBED
    assert ran.status != "ok", ran
    assert PROBE_SETTINGS_CHANGED in _error_text(ran)
    assert await _stored_result(row.id) is None


async def test_a_target_that_stays_in_the_profile_during_the_probe_stores_the_result() -> None:
    """The control: a change that keeps the target inside the profile, and the result is stored."""
    row = await _seed("probe-stays")

    async def touch() -> None:
        await _set(row.id, "notes", "changed while probing")

    _WHILE_PROBING.append(touch)
    ran = await dispatch(
        operator=_asker(),
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_PROBE_OP_ID,
        target=None,
        params={"name": row.name},
        _approved=True,
    )

    assert ran.status == "ok", ran
    stored = await _stored_result(row.id)
    assert stored is not None
    assert stored["version"] == "2.4.1"


async def test_a_host_change_during_the_probe_stores_nothing_and_asks_to_probe_again() -> None:
    """The target's host changes while MEHO waits for the system: the answer is for the old host.

    MEHO compares the connection settings it probed with the locked row and
    stores nothing; the answer says to probe the target again.
    """
    row = await _seed("probe-moves-host")

    async def move() -> None:
        await _set(row.id, "host", "other-host.example.test")

    _WHILE_PROBING.append(move)
    ran = await dispatch(
        operator=_asker(),
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_PROBE_OP_ID,
        target=None,
        params={"name": row.name},
        _approved=True,
    )

    assert [row.name] == _PROBED
    assert ran.status == "error", ran
    assert "Probe the target again" in _error_text(ran)
    assert await _stored_result(row.id) is None
