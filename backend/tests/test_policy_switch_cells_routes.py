# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The cells of the policy model over the real routes, with a stored policy file.

``test_policy_switch_cells.py`` asks the gate itself with the default policy.
This module stores a policy file first and then asks through every way in:

* the REST routes ``POST /api/v1/operations/call`` and ``/preview`` (what the
  command line uses), with a person's token and a service login's token;
* MCP ``call_operation`` and ``preview_operation`` over ``POST /mcp``;
* ``POST /api/v1/policy/explain``;
* a person's click in the web console (the in-process call with a web session).

The stored policy: the install's file sets the outer limits (personal agents
``dangerous``, service agents ``caution``) and one ``approvals.operations``
entry; the tenant's file has one agent rule for each kind of agent, up to
``dangerous``. So the cells are:

* an agent rule at ``caution`` and at ``dangerous`` (``model:agent_cell_runs``);
* an agent rule above the outer limit of the install, and above the limit of
  the caller's role (``model:above_limit_waits``);
* an operation with an ``approvals.operations`` entry (``model:operation_waits``);
* a standing grant and a run approval (``model:standing_grant_runs``,
  ``model:run_approval_runs``);
* a ``destructive`` call with each cover: a standing grant, a run approval and
  an agent rule. It waits with all three.

Each answer is checked with its audit row: the rule that decided and the kind
of caller.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, RunApproval, TenantPolicy
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.settings import get_settings
from tests._grant_rows import seed_grant_on_each_target
from tests._hard_to_undo_helpers import (
    TENANT,
    add_connector,
    finish,
    seed_target,
    service_client,
    start,
)
from tests._oidc_jwt_helpers import mint_token
from tests.test_policy_switch_cells import (
    _CONNECTOR,
    _FACTS,
    _NONE,
    _PRODUCT,
    _SERVICE,
    _caller,
    _op_id,
    _register,
)

_TARGET = "cell-box-01"
#: The audience of a token for the MCP route.
_MCP_RESOURCE = "https://testserver/mcp"
_RUN = "run-cells"
#: The login of an agent.
_AGENT = "agent:cell-agent"
#: A ``caution`` operation that the install's file names under ``approvals.operations``.
_RULED = "cellbox.ruled.caution"

_INSTALL = (
    "policy: v1\n"
    "limits: {personal_agent: dangerous, service_agent: caution}\n"
    "approvals:\n"
    f"  operations:\n    - {{op_id: {_RULED}, approver: Admin}}\n"
)
_TENANT_FILE = (
    "policy: v1\nagents:\n"
    "  - {name: tools, caller: personal_agent, roles: [Admin, Operator], up_to: dangerous}\n"
    "  - {name: bots, caller: service_agent, roles: [Admin, Operator], up_to: dangerous}\n"
)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    monkeypatch.setenv("MCP_RESOURCE_URI", _MCP_RESOURCE)
    get_settings.cache_clear()
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    yield
    finish()


def _stored(text: str) -> dict[str, Any]:
    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None, parsed.mistakes
    return document_of(parsed.model)


@pytest.fixture
async def stored_policy() -> AsyncIterator[uuid.UUID]:
    """The made-up operations, a target, and the stored policy files. Gives the target id."""
    for level, facts in _FACTS.items():
        await _register(_op_id(level), level, **facts)
    await _register(_RULED, "caution", **{**_NONE, "effect": "change"})
    target_id = await seed_target(_TARGET, product="cellbox", version="1.x")
    async with get_sessionmaker()() as session, session.begin():
        session.add(TenantPolicy(tenant_id=None, document=_stored(_INSTALL), set_by_sub="admin"))
        session.add(
            TenantPolicy(tenant_id=TENANT, document=_stored(_TENANT_FILE), set_by_sub="admin")
        )
    yield target_id


#: The token claims of each role of the plan's table.
_ROLE_CLAIMS: dict[str, dict[str, Any]] = {
    "Reader": {"tenant_role": TenantRole.READ_ONLY.value},
    "Operator": {"tenant_role": TenantRole.OPERATOR.value},
    "Admin": {"tenant_role": TenantRole.TENANT_ADMIN.value},
    "Platform Admin": {"tenant_role": TenantRole.TENANT_ADMIN.value, "platform_admin": True},
}


def _token(key: Any, column: str, role: str, *, mcp: bool = False, agent: bool = False) -> str:
    """A token of the caller for the REST routes, or for the MCP route (*mcp*).

    *role* is one of the four roles of the plan's table. *column* is the
    caller column: ``service_agent`` gives a service login, or an agent
    login with *agent*; every other column gives a person's token.
    """
    claims: dict[str, Any] = {**_ROLE_CLAIMS[role], "tenant_id": str(TENANT)}
    if mcp:
        claims["audience"] = _MCP_RESOURCE
    if column == "service_agent" and agent:
        return mint_token(
            key,
            sub=_AGENT,
            principal_kind="agent",
            extra_claims={"client_id": _AGENT},
            **claims,
        )
    if column == "service_agent":
        return mint_token(
            key,
            sub=_SERVICE,
            principal_kind="service",
            extra_claims={"client_id": f"{_SERVICE}-client"},
            **claims,
        )
    return mint_token(key, sub=f"person-{role.lower().replace(' ', '-')}", **claims)


def _body(op_id: str, **extra: Any) -> dict[str, Any]:
    return {"connector_id": _CONNECTOR, "op_id": op_id, "target": _TARGET, "params": {}, **extra}


async def _post(client: tuple[Any, Any], path: str, token: str, body: dict[str, Any]) -> Any:
    ac, _ = client
    response = await ac.post(path, json=body, headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200, response.text
    return response.json()


async def _mcp(client: tuple[Any, Any], token: str, tool: str, arguments: dict[str, Any]) -> Any:
    answer = await _post(
        client,
        "/mcp",
        token,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        },
    )
    assert "error" not in answer, answer
    return answer["result"]["structuredContent"]


_VERDICT = {"run": "auto-execute", "wait": "needs-approval"}


def _status(name: str, answer: str) -> str:
    """The status of the real call of a cell.

    A call that waits is stored as an approval request. The ``destructive``
    operation here has no preview with the "what else is affected" block,
    so its waiting call is refused instead: it needs the hash of a preview.
    """
    if answer == "run":
        return "ok"
    return "denied" if name == "destructive" else "awaiting_approval"


async def _rows(op_id: str) -> list[AuditLog]:
    """The audit rows of the calls of *op_id*, oldest first: a request row or the row of a run."""
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog).order_by(AuditLog.occurred_at))).all()
    return [r for r in rows if r.path == op_id or (r.payload or {}).get("op_id") == op_id]


async def _preview_rows() -> list[tuple[str | None, str | None]]:
    """The rule and the kind of caller on the audit row of each preview request."""
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog).order_by(AuditLog.occurred_at))).all()
    return [(r.policy_rule, r.caller_kind) for r in rows if "preview" in r.path]


#: (operation, caller column, role, answer, rule) with the stored policy and no cover.
_CELLS = [
    ("safe", "personal_agent", "Operator", "run", "model:safe_runs"),
    ("safe", "service_agent", "Operator", "run", "model:safe_runs"),
    ("caution", "personal_agent", "Operator", "run", "model:agent_cell_runs"),
    ("caution", "service_agent", "Operator", "run", "model:agent_cell_runs"),
    ("dangerous", "personal_agent", "Admin", "run", "model:agent_cell_runs"),
    # Above the limit of the role: an Operator's agent reaches caution at most.
    ("dangerous", "personal_agent", "Operator", "wait", "model:above_limit_waits"),
    # Above the outer limit of the install for service agents.
    ("dangerous", "service_agent", "Admin", "wait", "model:above_limit_waits"),
    ("destructive", "personal_agent", "Admin", "wait", "model:destructive_waits"),
    ("destructive", "service_agent", "Admin", "wait", "model:destructive_waits"),
    ("ruled", "personal_agent", "Admin", "wait", "model:operation_waits"),
    ("ruled", "service_agent", "Admin", "wait", "model:operation_waits"),
]


def _cell_op(name: str) -> str:
    return _RULED if name == "ruled" else _op_id(name)


@pytest.mark.asyncio
@pytest.mark.parametrize(("name", "column", "role", "answer", "rule"), _CELLS)
async def test_each_cell_over_rest_mcp_and_explain(
    stored_policy: uuid.UUID, name: str, column: str, role: str, answer: str, rule: str
) -> None:
    op_id = _cell_op(name)
    kind = "service_agent" if column == "service_agent" else "personal_agent"
    async with service_client() as client:
        token = _token(client[1], column, role)

        # The previews and explain first: they change nothing.
        preview = await _post(client, "/api/v1/operations/preview", token, _body(op_id))
        assert preview["policy_verdict"] == _VERDICT[answer], preview
        mcp_token = _token(client[1], column, role, mcp=True)
        mcp_preview = await _mcp(client, mcp_token, "preview_operation", _body(op_id))
        assert mcp_preview["policy_verdict"] == _VERDICT[answer], mcp_preview
        explained = await _post(
            client,
            "/api/v1/policy/explain",
            token,
            {"connector_id": _CONNECTOR, "op_id": op_id, "target": _TARGET, "me": True},
        )
        assert explained["answer"] == answer, explained
        assert await _rows(op_id) == []
        # The audit row of each preview names the rule and the kind of caller.
        assert await _preview_rows() == [(rule, kind), (rule, kind)]

        # The REST call, then the MCP call: the same answer, and each audit row names the rule.
        called = await _post(client, "/api/v1/operations/call", token, _body(op_id))
        assert called["status"] == _status(name, answer), called
        mcp_called = await _mcp(client, mcp_token, "call_operation", _body(op_id))
        assert mcp_called["status"] == _status(name, answer), mcp_called
    rows = await _rows(op_id)
    assert len(rows) == 2, [(r.method, r.path) for r in rows]
    assert {(r.policy_rule, r.caller_kind) for r in rows} == {(rule, kind)}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "role", "answer", "rule"),
    [
        ("safe", "Operator", "run", "model:safe_runs"),
        ("caution", "Operator", "run", "model:person_runs_caution"),
        ("dangerous", "Admin", "wait", "model:waits_for_person"),
        ("destructive", "Admin", "wait", "model:destructive_waits"),
        ("ruled", "Admin", "wait", "model:operation_waits"),
    ],
)
async def test_each_cell_of_a_click_in_the_web_console(
    stored_policy: uuid.UUID, name: str, role: str, answer: str, rule: str
) -> None:
    """A person in the web console: the agent rules do not count for a person."""
    op_id = _cell_op(name)
    person: Operator = _caller("person", role)

    preview = await preview_operation(person, _body(op_id))
    assert preview["policy_verdict"] == _VERDICT[answer], preview
    called = await call_operation(person, _body(op_id))
    assert called["status"] == _status(name, answer), called
    (row,) = await _rows(op_id)
    assert (row.policy_rule, row.caller_kind) == (rule, "person")


async def _grant(op_id: str) -> None:
    """A standing grant of the service login on each cellbox target, named by id."""
    await seed_grant_on_each_target(
        tenant_id=TENANT,
        product="cellbox",
        principal_sub=_SERVICE,
        op_id=op_id,
        connector_id=_CONNECTOR,
    )


async def _run_approval(target_id: uuid.UUID, op_id: str) -> None:
    now = datetime.now(UTC)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            RunApproval(
                id=uuid.uuid4(),
                tenant_id=TENANT,
                principal_sub=_SERVICE,
                work_ref=_RUN,
                entries=[{"connector_id": _CONNECTOR, "op_id": op_id, "target_id": str(target_id)}],
                reason="test: the cells of a run approval",
                requested_at=now,
                expires_at=now + timedelta(hours=1),
                approved_at=now,
                approved_by_sub="person-approver",
                approver_role="Platform Admin",
                approver_relation="any_agent",
            )
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("cover", ["standing_grant", "run_approval"])
async def test_a_cover_runs_a_dangerous_call_of_a_service_login(
    stored_policy: uuid.UUID, cover: str
) -> None:
    """Without the cover the call waits (above the outer limit); with it the call runs."""
    op_id = _op_id("dangerous")
    extra: dict[str, Any] = {}
    if cover == "standing_grant":
        await _grant(op_id)
    else:
        await _run_approval(stored_policy, op_id)
        extra["work_ref"] = _RUN
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Admin")
        if cover == "standing_grant":
            # The preview route takes no run reference, so it shows only the grant.
            preview = await _post(client, "/api/v1/operations/preview", token, _body(op_id))
            assert preview["policy_verdict"] == "auto-execute", preview
        called = await _post(client, "/api/v1/operations/call", token, _body(op_id, **extra))
        assert called["status"] == "ok", called
    (row,) = [r for r in await _rows(op_id) if r.path == op_id]
    assert (row.policy_rule, row.caller_kind) == (f"model:{cover}_runs", "service_agent")


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["destructive", "ruled"])
async def test_no_cover_runs_a_destructive_call_or_one_with_an_operation_rule(
    stored_policy: uuid.UUID, name: str
) -> None:
    """A standing grant, a run approval and an agent rule together: the call still waits."""
    op_id = _cell_op(name)
    await _grant(op_id)
    await _run_approval(stored_policy, op_id)
    rule = "model:destructive_waits" if name == "destructive" else "model:operation_waits"
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Admin")
        preview = await _post(client, "/api/v1/operations/preview", token, _body(op_id))
        assert preview["policy_verdict"] == "needs-approval", preview
        called = await _post(client, "/api/v1/operations/call", token, _body(op_id, work_ref=_RUN))
        assert called["status"] == _status(name, "wait"), called
    (row,) = await _rows(op_id)
    assert (row.policy_rule, row.caller_kind) == (rule, "service_agent")
