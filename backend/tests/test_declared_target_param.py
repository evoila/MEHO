# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An operation names the param that holds its target, and the one policy check sees it (#8039).

``targets.probe`` declares ``name`` as its target param. These tests call
it through ``call_operation`` and ``preview_operation`` (the code the REST
and MCP doors share) and through the real wait, approve and run:

* the dispatcher finds the target in the caller's tenant only, as the
  caller may see it; a name of another tenant's target, a name with no
  target and a param that is not a text get the answers of a missing
  target or of bad params, with near-miss names of the own tenant only,
  and nothing is sent;
* a call that also carries another target is refused;
* an agent grant that names exactly that one target matches: the call
  waits for a person, and the request and the audit rows name the target;
* an agent grant that refuses that one target refuses the call before it
  waits, and the approved run when it was made while the call waited;
* the approved run looks at the target with the MCP profile of the one
  who asked, not with the profile of the one who approved;
* the approved run checks who asked again, of every kind (a person, a
  service login, an agent): a profile made read-only while the request
  waited, or a request with no record of who asked, refuses it, and
  nothing is probed or stored.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
import structlog
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.connectors.targets.probe import (
    TARGETS_PROBE_OP_ID,
    register_targets_probe_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, ApprovalRequest, AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._preview import REQUESTER_RECORD_KEY
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.operations.target_param import declared_target, declared_target_param
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import caller_view

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._people_behind_helpers import GRANT_GIVER, give_service_a_known_person
from ._probe_waits import make_the_probe_wait
from ._targets_helpers import _insert_target

_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)
_OTHER_TENANT_ID = uuid.UUID("00000000-0000-4000-8000-0000000080b9")
_PRODUCT = "declbox"
_IMPL = f"{_PRODUCT}-rest"
#: A profile that sees the targets of the made-up product, and one that sees none.
_ASKER_PROFILE = "registry-and-box"
_APPROVER_PROFILE = "registry-only"
_PROFILES = {
    _ASKER_PROFILE: {
        "tools": "operate",
        "connectors": ["targets-registry", _IMPL],
        "read_only": False,
    },
    _APPROVER_PROFILE: {"tools": "operate", "connectors": ["targets-registry"], "read_only": False},
}

#: The names of the targets the made-up connector was asked about.
_ASKED: list[str] = []


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("MCP_PROFILE_CONNECTOR_LISTS", "true")
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(_PROFILES))
    monkeypatch.delenv("TARGETS_PROBE_REASON", raising=False)
    get_settings.cache_clear()
    reset_dispatcher_caches()
    _ASKED.clear()
    yield
    get_settings.cache_clear()
    reset_dispatcher_caches()


class _BoxConnector(Connector):
    product = _PRODUCT
    version = "3.0"
    impl_id = _IMPL

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        _ASKED.append(str(target.name))
        return FingerprintResult(
            vendor="example-vendor",
            product=_PRODUCT,
            version="3.1",
            reachable=True,
            probed_at=datetime(2026, 12, 16, 12, 0, tzinfo=UTC),
            probe_method="version-endpoint",
        )

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


@pytest_asyncio.fixture(autouse=True)
async def _registered(_settings_env: None) -> AsyncIterator[None]:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_probe_operation(embedding_service=service)
    register_connector_v2(product=_PRODUCT, version="3.0", impl_id=_IMPL, cls=_BoxConnector)
    # These tests run the approved run: the probe waits, as an admin can make it.
    await make_the_probe_wait()
    yield


def _login(
    sub: str,
    *,
    kind: PrincipalKind = PrincipalKind.AGENT,
    tenant_id: uuid.UUID = _TENANT_ID,
    role: TenantRole = TenantRole.OPERATOR,
    profile: str | None = None,
    web_session: bool = False,
) -> Operator:
    return Operator(
        sub=sub,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=tenant_id,
        tenant_role=role,
        principal_kind=kind,
        mcp_tool_profile=profile,
        web_session=web_session,
    )


def _agent(profile: str | None = None) -> Operator:
    return _login("agent:declared", profile=profile)


def _approver(profile: str | None = None) -> Operator:
    """An Admin who approves; with *profile* in an MCP session of it, else in the web console."""
    return _login(
        "person-approver",
        kind=PrincipalKind.USER,
        role=TenantRole.TENANT_ADMIN,
        profile=profile,
        web_session=profile is None,
    )


def _person(tenant_id: uuid.UUID = _TENANT_ID) -> Operator:
    """A person in the web console: a probe runs at once."""
    return _login("person-1", kind=PrincipalKind.USER, tenant_id=tenant_id, web_session=True)


async def _seed(name: str, *, tenant_id: uuid.UUID = _TENANT_ID) -> TargetORM:
    return await _insert_target(
        tenant_id=tenant_id, name=name, product=_PRODUCT, host="203.0.113.9"
    )


async def _grant(agent: Operator, verdict: str, target: TargetORM | None = None) -> None:
    """An agent grant for ``targets.probe``; with *target*, for that one target only."""
    async with get_sessionmaker()() as session:
        session.add(
            AgentPermission(
                tenant_id=agent.tenant_id,
                principal_sub=agent.sub,
                op_pattern=TARGETS_PROBE_OP_ID,
                verdict=verdict,
                target_scope=None if target is None else str(target.id),
                created_by_sub=GRANT_GIVER,
            )
        )
        await session.commit()


def _args(name: Any, **extra: Any) -> dict[str, Any]:
    return {
        "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
        "op_id": TARGETS_PROBE_OP_ID,
        "params": {"name": name},
        **extra,
    }


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalRequest))).scalars().all())


async def _dispatch_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    return [
        r
        for r in rows
        if r.method == "DISPATCH" and (r.payload or {}).get("op_id") == TARGETS_PROBE_OP_ID
    ]


async def _fingerprint_of(target_id: uuid.UUID) -> Any:
    async with get_sessionmaker()() as session:
        row = await session.get(TargetORM, target_id)
    assert row is not None
    return row.fingerprint


async def _approve_and_run(request_id: Any, approver: Operator) -> Any:
    async with get_sessionmaker()() as session:
        request = await approve_request(session, uuid.UUID(str(request_id)), operator=approver)
        await session.commit()
    return await resume_dispatch_after_approval(operator=approver, request=request)


def _code(answer: dict[str, Any]) -> Any:
    return (answer.get("extras") or {}).get("error_code")


# ---------------------------------------------------------------------------
# The declaration
# ---------------------------------------------------------------------------


def test_the_probe_declares_name_as_its_target_param() -> None:
    declared = declared_target_param(TARGETS_PROBE_OP_ID)

    assert declared is not None
    assert (declared.param, declared.ids_only) == ("name", False)
    assert declared_target_param("no.such.op") is None


async def test_the_dispatcher_finds_the_named_target_and_the_audit_row_names_it() -> None:
    row = await _seed("box-by-name")

    by_name = await call_operation(_person(), _args("box-by-name"))
    by_id = await call_operation(_person(), _args(str(row.id)))

    assert by_name["status"] == by_id["status"] == "ok", (by_name, by_id)
    assert _ASKED == ["box-by-name", "box-by-name"]
    assert [r.target_id for r in await _dispatch_rows()] == [row.id, row.id]


# ---------------------------------------------------------------------------
# A target the caller may not see, and bad input
# ---------------------------------------------------------------------------


async def test_a_target_of_another_tenant_gets_the_answer_of_a_missing_target() -> None:
    other = await _seed("box-of-tenant-b", tenant_id=_OTHER_TENANT_ID)

    for name in ("box-of-tenant-b", str(other.id)):
        preview = await preview_operation(_person(), _args(name))
        call = await call_operation(_person(), _args(name))

        assert _code(preview) == _code(call) == "no_target", (preview, call)
        assert call["extras"]["matches"] == []
    assert _ASKED == []
    assert await _fingerprint_of(other.id) is None
    assert await _dispatch_rows() == []


async def test_a_name_both_tenants_use_finds_the_callers_own_target() -> None:
    own = await _seed("box-in-both")
    other = await _seed("box-in-both", tenant_id=_OTHER_TENANT_ID)

    call = await call_operation(_person(), _args("box-in-both"))

    assert call["status"] == "ok", call
    assert call["result"]["target_id"] == str(own.id)
    assert await _fingerprint_of(other.id) is None
    (audit,) = await _dispatch_rows()
    assert (audit.target_id, audit.tenant_id) == (own.id, _TENANT_ID)


async def test_a_name_with_no_target_names_close_targets_of_the_own_tenant_only() -> None:
    await _seed("box-close-name")
    await _seed("box-close-name-b", tenant_id=_OTHER_TENANT_ID)

    call = await call_operation(_person(), _args("box-close-nam"))

    assert _code(call) == "no_target", call
    shown = str(call["extras"]["matches"])
    assert "'box-close-name'" in shown
    assert "box-close-name-b" not in shown
    assert _ASKED == []


async def test_a_target_outside_the_callers_mcp_profile_is_a_missing_target() -> None:
    row = await _seed("box-outside-profile")
    limited = _login("person-limited", kind=PrincipalKind.USER, profile=_APPROVER_PROFILE)

    preview = await preview_operation(limited, _args("box-outside-profile"))
    call = await call_operation(limited, _args("box-outside-profile"))

    assert _code(preview) == _code(call) == "no_target", (preview, call)
    assert _ASKED == []
    assert await _fingerprint_of(row.id) is None


@pytest.mark.parametrize("name", [None, 7, ["box"], {"name": "box"}, ""])
async def test_a_name_that_is_not_a_text_is_refused_before_the_policy_check(name: Any) -> None:
    await _seed("box")

    preview = await preview_operation(_person(), _args(name))
    call = await call_operation(_person(), _args(name))

    assert _code(preview) == _code(call) == "invalid_params", (preview, call)
    assert "name" in str(call["extras"]["validation_errors"])
    assert _ASKED == []
    assert await _dispatch_rows() == []


async def test_a_call_that_carries_another_target_is_refused() -> None:
    named = await _seed("box-named")
    await _seed("box-carried")

    preview = await preview_operation(_person(), _args("box-named", target="box-carried"))
    call = await call_operation(_person(), _args("box-named", target="box-carried"))
    same = await call_operation(_person(), _args("box-named", target="box-named"))

    assert _code(preview) == _code(call) == "invalid_params", (preview, call)
    assert "Name the target only in `name`" in str(call)
    assert same["status"] == "ok", same
    assert _ASKED == ["box-named"]
    assert [r.target_id for r in await _dispatch_rows()] == [named.id]


@pytest.mark.parametrize("refused", ["missing name", "another target", "not a text"])
async def test_a_refused_target_leaves_no_target_in_the_log_context(refused: str) -> None:
    named = await _seed("box-log-named")
    carried = await _seed("box-log-carried")
    name, target = {
        "missing name": ("box-nowhere", None),
        "another target": (named.name, carried),
        "not a text": (7, None),
    }[refused]
    structlog.contextvars.bind_contextvars(target_id="earlier-id", target_name="earlier-name")
    try:
        with caller_view(_person()):
            found, refusal = await declared_target(
                _person(), TARGETS_PROBE_OP_ID, target, {"name": name}
            )

        assert found is None
        assert refusal is not None
        context = structlog.contextvars.get_contextvars()
        assert "target_id" not in context
        assert "target_name" not in context
    finally:
        structlog.contextvars.unbind_contextvars("target_id", "target_name")


# ---------------------------------------------------------------------------
# A rule for that one target
# ---------------------------------------------------------------------------


async def test_an_agent_grant_for_that_one_target_lets_the_call_wait() -> None:
    row = await _seed("box-granted")
    await _seed("box-not-granted")
    agent = _agent()
    await _grant(agent, "needs-approval", row)

    preview = await preview_operation(agent, _args("box-granted"))
    call = await call_operation(agent, _args("box-granted"))
    other = await call_operation(agent, _args("box-not-granted"))

    assert preview["policy_verdict"] == "needs-approval", preview
    assert call["status"] == "awaiting_approval", call
    assert other["status"] == "denied", other
    (request,) = await _requests()
    assert request.target_id == row.id
    assert _ASKED == []


async def test_an_agent_grant_that_refuses_that_one_target_refuses_the_call_before_it_waits() -> (
    None
):
    refused = await _seed("box-refused")
    allowed = await _seed("box-allowed")
    agent = _agent()
    await _grant(agent, "needs-approval")
    await _grant(agent, "deny", refused)

    preview = await preview_operation(agent, _args("box-refused"))
    call = await call_operation(agent, _args("box-refused"))
    waits = await call_operation(agent, _args("box-allowed"))

    assert preview["policy_verdict"] == "deny", preview
    assert call["status"] == "denied", call
    assert waits["status"] == "awaiting_approval", waits
    (request,) = await _requests()
    assert request.target_id == allowed.id
    (denied,) = [r for r in await _dispatch_rows() if r.payload["result_status"] == "denied"]
    assert denied.target_id == refused.id
    assert _ASKED == []


async def test_an_agent_grant_made_while_the_call_waited_refuses_the_approved_run() -> None:
    row = await _seed("box-late-deny")
    agent = _agent()
    await _grant(agent, "needs-approval")
    call = await call_operation(agent, _args("box-late-deny"))
    assert call["status"] == "awaiting_approval", call
    await _grant(agent, "deny", row)

    result = await _approve_and_run(call["extras"]["approval_request_id"], _approver())

    assert result.status == "denied", result
    assert _ASKED == []
    assert await _fingerprint_of(row.id) is None
    (run,) = await _dispatch_rows()
    assert run.target_id == row.id


async def test_the_approved_run_probes_the_target_and_its_audit_row_names_it() -> None:
    row = await _seed("box-approved")
    agent = _agent()
    await _grant(agent, "needs-approval", row)
    call = await call_operation(agent, _args("box-approved"))
    assert call["status"] == "awaiting_approval", call

    result = await _approve_and_run(call["extras"]["approval_request_id"], _approver())

    assert result.status == "ok", result
    assert _ASKED == ["box-approved"]
    assert {r.target_id for r in await _dispatch_rows()} == {row.id}


# ---------------------------------------------------------------------------
# The MCP profile in the approved run
# ---------------------------------------------------------------------------


async def test_the_approved_run_uses_the_profile_of_the_one_who_asked_not_the_approvers() -> None:
    row = await _seed("box-two-profiles")
    agent = _agent(profile=_ASKER_PROFILE)
    await _grant(agent, "needs-approval", row)
    call = await call_operation(agent, _args("box-two-profiles"))
    assert call["status"] == "awaiting_approval", call

    # The approver's own profile does not see the target; the asker's does.
    result = await _approve_and_run(
        call["extras"]["approval_request_id"], _approver(profile=_APPROVER_PROFILE)
    )

    assert result.status == "ok", result
    assert _ASKED == ["box-two-profiles"]


# ---------------------------------------------------------------------------
# Who asked is checked again, of every kind
# ---------------------------------------------------------------------------


async def _asker(kind: PrincipalKind) -> Operator:
    """A person or a service login in an MCP session; a probe of either waits for a person."""
    sub = f"{kind.value}-asks"
    if kind is PrincipalKind.SERVICE:
        await give_service_a_known_person(_TENANT_ID, sub)
    return _login(sub, kind=kind, profile=_ASKER_PROFILE)


def _make_asker_profile_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    profiles = {**_PROFILES, _ASKER_PROFILE: {**_PROFILES[_ASKER_PROFILE], "read_only": True}}
    monkeypatch.setenv("MCP_CONNECTOR_PROFILES", json.dumps(profiles))
    get_settings.cache_clear()
    reset_dispatcher_caches()


@pytest.mark.parametrize("kind", [PrincipalKind.USER, PrincipalKind.SERVICE])
async def test_a_profile_made_read_only_while_the_call_waited_refuses_the_approved_run(
    kind: PrincipalKind, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = await _seed(f"box-read-only-{kind.value}")
    asker = await _asker(kind)
    call = await call_operation(asker, _args(row.name))
    assert call["status"] == "awaiting_approval", call
    _make_asker_profile_read_only(monkeypatch)

    # Another person approves and runs it, in the web console with no profile.
    result = await _approve_and_run(call["extras"]["approval_request_id"], _approver())

    assert result.status == "denied", result
    assert "did not run" in str(result.error)
    # Another login does not read the name of the profile of the session that asked.
    assert _ASKER_PROFILE not in str(result.error)
    assert _ASKED == []
    assert await _fingerprint_of(row.id) is None


async def test_a_person_who_asked_over_mcp_and_runs_it_in_the_console_keeps_that_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = await _seed("box-same-person")
    asker = _login(
        "person-asks-and-runs",
        kind=PrincipalKind.USER,
        role=TenantRole.TENANT_ADMIN,
        profile=_ASKER_PROFILE,
    )
    call = await call_operation(asker, _args(row.name))
    assert call["status"] == "awaiting_approval", call
    _make_asker_profile_read_only(monkeypatch)

    # The same person, in the web console with no profile, approves and runs it.
    console = asker.model_copy(update={"mcp_tool_profile": None, "web_session": True})
    result = await _approve_and_run(call["extras"]["approval_request_id"], console)

    assert result.status == "denied", result
    assert "did not run" in str(result.error)
    assert _ASKED == []
    assert await _fingerprint_of(row.id) is None


@pytest.mark.parametrize("kind", [PrincipalKind.USER, PrincipalKind.SERVICE])
async def test_the_approved_run_of_a_person_or_a_service_probes_when_nothing_changed(
    kind: PrincipalKind,
) -> None:
    row = await _seed(f"box-unchanged-{kind.value}")
    asker = await _asker(kind)
    call = await call_operation(asker, _args(row.name))
    assert call["status"] == "awaiting_approval", call

    result = await _approve_and_run(call["extras"]["approval_request_id"], _approver())

    assert result.status == "ok", result
    assert row.name in _ASKED
    assert len(_ASKED) == 1
    assert await _fingerprint_of(row.id) is not None


@pytest.mark.parametrize("record", [None, {"sub": "someone-else"}, "not a record"])
async def test_a_persons_request_with_no_readable_record_of_who_asked_is_refused(
    record: Any,
) -> None:
    row = await _seed("box-no-record")
    asker = await _asker(PrincipalKind.USER)
    call = await call_operation(asker, _args(row.name))
    assert call["status"] == "awaiting_approval", call

    async with get_sessionmaker()() as session:
        request = await session.get_one(
            ApprovalRequest, uuid.UUID(call["extras"]["approval_request_id"])
        )
        assert REQUESTER_RECORD_KEY in request.proposed_effect
        request.proposed_effect = {**request.proposed_effect, REQUESTER_RECORD_KEY: record}
        await session.commit()

    result = await _approve_and_run(call["extras"]["approval_request_id"], _approver())

    assert result.status == "denied", result
    assert "no readable record of who asked" in str(result.error)
    assert _ASKED == []
    assert await _fingerprint_of(row.id) is None
