# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Rules of the policy gate, each asked through the way in that a caller uses.

Each test stores a true input first (a policy file, a grant, a run approval,
a target) and then asks over a real route:

* a login below the operation's role waits for a person, also with an agent
  rule, a standing grant or a run approval, and also for a ``safe`` read;
* a Reader's declared read above ``safe`` gets the answer of its level;
* a Reader's agent runs a ``safe`` read at once;
* a step of a multi-step operation gets the answer of the same call made
  directly;
* the approval card stores the level in force, and the level of the
  operation's own row in a second key;
* a standing grant that names a target is checked with that target;
* a run approval can be asked for a ``dangerous`` credential read;
* ``meho policy explain`` with a file decides with that file, also for the
  steps;
* the audit row and the fields of a preview name the rule of the final
  answer;
* the import card of a policy file lists what the gate would let run.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import delete, select

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.spaces.common import SPACES_CONNECTOR_ID
from meho_backplane.connectors.spaces.registry import register_spaces_operations
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    ApprovalRequest,
    AuditLog,
    PermissionVerdict,
    ServicePrincipalGrant,
    Target,
    TenantPolicy,
)
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.decide_call import ROLE_WAIT_NOTE
from meho_backplane.operations.governed_subops import (
    register_governed_subops,
    registered_governed_subop_surfaces,
    reset_governed_subop_registry,
)
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.typed_register import (
    clear_typed_op_snapshot,
    register_composite_operation,
)
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests._grant_rows import seed_grant_row
from tests._hard_to_undo_helpers import (
    TENANT,
    add_connector,
    finish,
    seed_target,
    service_client,
    start,
)
from tests._oidc_jwt_helpers import mint_token
from tests.approval_table import register_all_descriptors
from tests.test_policy_switch_cells import (
    _CONNECTOR,
    _CREDENTIAL_READ,
    _NONE,
    _PRODUCT,
    _SERVICE,
    _caller,
    _op_id,
    _register,
)
from tests.test_policy_switch_cells_routes import (
    _AGENT,
    _MCP_RESOURCE,
    _ROLE_CLAIMS,
    _TARGET,
    _body,
    _mcp,
    _post,
    _preview_rows,
    _rows,
    _stored,
    _token,
    stored_policy,  # noqa: F401
)

_ASSIGN = "spaces.assign"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    monkeypatch.setenv("MCP_RESOURCE_URI", _MCP_RESOURCE)
    get_settings.cache_clear()
    add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
    yield
    finish()


@pytest.fixture(autouse=True)
async def _agents_have_a_grant(_env: None) -> None:
    """The agents of these tests have a grant: an agent with no grant is refused."""
    await give_read_everything(TENANT, _AGENT, "agent:hosted")


@pytest.fixture(autouse=True)
def _step_lists_as_before() -> Iterator[None]:
    """Put the register of step lists back after each test.

    The register is kept for the whole test process. A step list that a test
    here declares would otherwise show up in the tests that run after it.
    """
    before = registered_governed_subop_surfaces()
    yield
    reset_governed_subop_registry()
    for composite_op_id, surfaces in before.items():
        for surface in surfaces:
            register_governed_subops(
                composite_op_id=composite_op_id,
                connector_id=surface.connector_id,
                sub_op_ids=surface.sub_op_ids,
            )


def _embedding() -> AsyncMock:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    return embedding


def _assign_body() -> dict[str, Any]:
    """A call of ``spaces.assign``: a ``caution`` change that needs the Admin role."""
    return {
        "connector_id": SPACES_CONNECTOR_ID,
        "op_id": _ASSIGN,
        "params": {
            "space_id": str(uuid.uuid4()),
            "kind": "service",
            "name": "billing",
            "reason": "test: who owns billing",
        },
    }


async def _ask(client: Any, door: str, token: str, body: dict[str, Any]) -> Any:
    if door == "mcp":
        return await _mcp(client, token, "call_operation", body)
    return await _post(client, "/api/v1/operations/call", token, body)


# ---------------------------------------------------------------------------
# A login below the operation's role
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("door", ["rest", "mcp"])
@pytest.mark.parametrize("login", ["agent", "service"])
async def test_a_login_below_the_role_waits_also_with_an_agent_rule_and_a_grant(
    stored_policy: uuid.UUID,  # noqa: F811
    door: str,
    login: str,
) -> None:
    """The stored rule lets a service agent of an Operator run ``caution``.

    ``spaces.assign`` is ``caution`` and needs the Admin role. An Operator's
    agent login and an Operator's service login wait for a person, also with
    a standing grant for the operation. The grant is not used.
    """
    await register_spaces_operations(embedding_service=_embedding())
    await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=TENANT,
        principal_sub=_SERVICE,
        op_id=_ASSIGN,
        connector_id=SPACES_CONNECTOR_ID,
    )
    async with service_client() as client:
        token = _token(
            client[1], "service_agent", "Operator", mcp=door == "mcp", agent=login == "agent"
        )
        called = await _ask(client, door, token, _assign_body())
    assert called["status"] == "awaiting_approval", called
    (row,) = await _rows(_ASSIGN)
    assert (row.policy_rule, row.caller_kind) == ("model:waits_for_person", "service_agent")
    assert ROLE_WAIT_NOTE in (row.payload or {}).get("wait_reason", "")
    async with get_sessionmaker()() as session:
        used = (
            await session.scalars(select(AuditLog).where(AuditLog.path == "approval.decision"))
        ).all()
    assert used == []


@pytest.mark.asyncio
async def test_the_same_rule_runs_the_call_for_a_login_with_the_role(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """The control: an Admin's service login is at the role, so the agent rule counts."""
    await register_spaces_operations(embedding_service=_embedding())
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Admin")
        called = await _ask(client, "rest", token, _assign_body())
    assert called["status"] != "awaiting_approval", called
    (row,) = await _rows(_ASSIGN)
    assert (row.policy_rule, row.caller_kind) == ("model:agent_cell_runs", "service_agent")


@pytest.mark.asyncio
async def test_a_hosted_run_of_a_person_below_the_role_waits_with_an_agent_rule(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    await register_spaces_operations(embedding_service=_embedding())
    with actor_delegation("agent:hosted"):
        called = await call_operation(_caller("personal_agent", "Operator"), _assign_body())
    assert called["status"] == "awaiting_approval", called
    (row,) = await _rows(_ASSIGN)
    assert (row.policy_rule, row.caller_kind) == ("model:waits_for_person", "service_agent")


# ---------------------------------------------------------------------------
# A Reader's agent and a safe read
# ---------------------------------------------------------------------------


def _readers_agent() -> Operator:
    """The agent login of a Reader."""
    return Operator(
        sub=_AGENT,
        raw_jwt="header.payload.signature",
        tenant_id=TENANT,
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=PrincipalKind.AGENT,
        client_id=_AGENT,
        token_checked=True,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("door", ["rest", "mcp"])
async def test_the_call_routes_let_a_readers_agent_run_a_safe_read(
    stored_policy: uuid.UUID,  # noqa: F811
    door: str,
) -> None:
    """REST and MCP ``call_operation`` take every role; the gate runs a Reader's ``safe`` read."""
    op_id = _op_id("safe")
    async with service_client() as client:
        ac, key = client
        token = _token(key, "service_agent", "Reader", mcp=door == "mcp", agent=True)
        headers = {"Authorization": f"Bearer {token}"}
        if door == "rest":
            response = await ac.post("/api/v1/operations/call", json=_body(op_id), headers=headers)
            assert response.status_code == 200, response.text
            assert response.json()["status"] == "ok", response.text
        else:
            call = {"name": "call_operation", "arguments": _body(op_id)}
            response = await ac.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call},
                headers=headers,
            )
            content = response.json()["result"]["structuredContent"]
            assert content["status"] == "ok", content
    assert len(await _rows(op_id)) == 1


@pytest.mark.asyncio
async def test_a_readers_agent_login_runs_a_safe_read_at_once(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    op_id = _op_id("safe")
    called = await call_operation(_readers_agent(), _body(op_id))
    assert called["status"] == "ok", called
    (row,) = await _rows(op_id)
    assert (row.policy_rule, row.caller_kind) == ("model:safe_runs", "service_agent")


@pytest.mark.asyncio
async def test_a_hosted_run_of_a_reader_runs_a_safe_read_at_once(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    op_id = _op_id("safe")
    with actor_delegation("agent:hosted"):
        called = await call_operation(_caller("personal_agent", "Reader"), _body(op_id))
    assert called["status"] == "ok", called
    (row,) = await _rows(op_id)
    assert (row.policy_rule, row.caller_kind) == ("model:safe_runs", "service_agent")


@pytest.mark.asyncio
async def test_an_agent_grant_row_that_says_needs_approval_makes_a_safe_read_wait(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """The control: only a matching grant row with that answer makes a safe read wait."""
    op_id = _op_id("safe")
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            AgentPermission(
                id=uuid.uuid4(),
                tenant_id=TENANT,
                principal_sub=_AGENT,
                op_pattern=op_id,
                target_scope="*",
                verdict=PermissionVerdict.NEEDS_APPROVAL,
                created_by_sub="admin",
            )
        )
    called = await call_operation(_readers_agent(), _body(op_id))
    assert called["status"] == "awaiting_approval", called
    (row,) = await _rows(op_id)
    assert row.policy_rule == "model:agent_grant_waits"


# ---------------------------------------------------------------------------
# `meho policy explain` with a file
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_explain_with_a_file_decides_with_the_file_and_stores_nothing(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """The file names a safe read under ``approvals.operations``: the answer is "wait"."""
    op_id = _op_id("safe")
    file = (
        "policy: v1\n"
        "agents:\n"
        "  - {name: tools, caller: personal_agent, roles: [Admin, Operator], up_to: dangerous}\n"
        "  - {name: bots, caller: service_agent, roles: [Admin, Operator], up_to: caution}\n"
        f"approvals:\n  operations:\n    - {{op_id: {op_id}, approver: Admin}}\n"
    )
    question = {"connector_id": _CONNECTOR, "op_id": op_id, "target": _TARGET, "me": True}
    async with get_sessionmaker()() as session:
        before = [
            (row.tenant_id, row.document)
            for row in (await session.scalars(select(TenantPolicy))).all()
        ]
    async with service_client() as client:
        token = _token(client[1], "personal_agent", "Admin")
        stored = await _post(client, "/api/v1/policy/explain", token, question)
        with_file = await _post(
            client, "/api/v1/policy/explain", token, {**question, "file": file, "scope": "tenant"}
        )
    assert stored["answer"] == "run", stored
    assert with_file["answer"] == "wait", with_file
    assert "model:operation_waits" in with_file["today"]["reason"]
    async with get_sessionmaker()() as session:
        after = [
            (row.tenant_id, row.document)
            for row in (await session.scalars(select(TenantPolicy))).all()
        ]
    assert after == before
    assert await _rows(op_id) == []


# ---------------------------------------------------------------------------
# The approval card, a grant for one target, a run approval request
# ---------------------------------------------------------------------------

_RIGHTS = "cellbox.member.add"


async def _rights_change_on_a_high_risk_target(target_id: uuid.UUID) -> None:
    """A ``dangerous`` change of rights, and the high-risk mark on the target."""
    await _register(_RIGHTS, "dangerous", **{**_NONE, "effect": "change", "changes_rights": True})
    async with get_sessionmaker()() as session, session.begin():
        target = await session.get(Target, target_id)
        assert target is not None
        target.high_risk = True
        target.high_risk_source = "admin"


async def _approve(client: Any, request_id: str, role: str) -> Any:
    ac, key = client
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, uuid.UUID(request_id))
        assert request is not None
        params = request.params
    token = mint_token(
        key,
        sub=f"approver-{role.lower()}",
        tenant_id=str(TENANT),
        fresh_sign_in=True,
        approver=True,
        **_ROLE_CLAIMS[role],
    )
    return await ac.post(
        f"/api/v1/approvals/{request_id}/approve",
        json={"params": params},
        headers={"Authorization": f"Bearer {token}"},
    )


@pytest.mark.asyncio
async def test_the_card_of_a_call_that_its_target_raises_says_destructive(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """A service login's change of rights on a high-risk target waits as ``destructive``.

    The stored request holds the level in force, so only an Admin approves
    it. The level of the operation's own row is in ``registered_level``.
    """
    await _rights_change_on_a_high_risk_target(stored_policy)
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Admin")
        called = await _post(client, "/api/v1/operations/call", token, _body(_RIGHTS))
        assert called["status"] == "awaiting_approval", called
        request_id = called["extras"]["approval_request_id"]
        async with get_sessionmaker()() as session:
            request = await session.get(ApprovalRequest, uuid.UUID(request_id))
            assert request is not None
            effect = dict(request.proposed_effect or {})
        assert effect["safety_level"] == "destructive"
        assert effect["registered_level"] == "dangerous"
        (row,) = await _rows(_RIGHTS)
        assert row.policy_rule == "model:destructive_waits"

        refused = await _approve(client, request_id, "Operator")
        assert refused.status_code == 403, refused.text
        approved = await _approve(client, request_id, "Admin")
        assert approved.status_code == 200, approved.text
        # The approved call runs: the binding checks read the level of the operation's row.
        assert approved.json()["dispatch_status"] == "ok", approved.text
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, uuid.UUID(request_id))
        assert request is not None
        assert request.status == "approved"


@pytest.mark.asyncio
async def test_a_destructive_operation_with_no_preview_is_refused_in_plain_words(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    op_id = _op_id("destructive")
    async with service_client() as client:
        token = _token(client[1], "personal_agent", "Admin")
        called = await _post(client, "/api/v1/operations/call", token, _body(op_id))
    assert called["status"] == "denied", called
    assert "has no preview that shows what else is affected" in called["error"]
    assert "cannot run at the level 'destructive' on this target" in called["error"]
    async with get_sessionmaker()() as session:
        assert (await session.scalars(select(ApprovalRequest))).all() == []


def _grant_body(**extra: Any) -> dict[str, Any]:
    return {
        "principal_sub": _SERVICE,
        "op_id": _RIGHTS,
        "connector_id": _CONNECTOR,
        "reason": "test: a grant for one target",
        **extra,
    }


@pytest.mark.asyncio
async def test_a_grant_that_names_a_high_risk_target_is_refused(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """The grant is checked with the target it names; a target of no tenant is refused."""
    await _rights_change_on_a_high_risk_target(stored_policy)
    other = await seed_target("cell-box-02", product="cellbox", version="1.x")
    path = "/api/v1/service-principals/grants"
    async with service_client() as client:
        ac, key = client
        headers = {"Authorization": f"Bearer {_token(key, 'personal_agent', 'Admin')}"}
        # Each target of the list is checked by itself: the high-risk one refuses the list.
        refused = await ac.post(
            path, json=_grant_body(target_ids=[str(other), str(stored_policy)]), headers=headers
        )
        assert refused.status_code == 422, refused.text
        assert "destructive on this target" in refused.json()["detail"]
        unknown = await ac.post(
            path, json=_grant_body(target_ids=[str(uuid.uuid4())]), headers=headers
        )
        assert unknown.status_code == 422, unknown.text
        assert "was not found in this tenant" in unknown.json()["detail"]
        # The control: the same grant for a target without the mark is made.
        made = await ac.post(path, json=_grant_body(target_ids=[str(other)]), headers=headers)
        assert made.status_code == 201, made.text
    async with get_sessionmaker()() as session:
        grants = (await session.scalars(select(ServicePrincipalGrant))).all()
    assert [grant.target_id for grant in grants] == [other]


_RUN_PATH = "/api/v1/service-principals/run-approvals"
_RUN_REF = "run-doors"


@pytest.mark.asyncio
async def test_a_run_approval_for_a_credential_read_is_asked_approved_and_used(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """A service login asks for ``dangerous`` credential reads; a person approves; a call runs.

    The list names the built-in ``vault.kv.read`` and a made-up credential
    read on the test connector. The made-up one is called, so no real vault
    is needed.
    """
    clear_typed_op_snapshot()
    try:
        built_in = await register_all_descriptors()
    finally:
        clear_typed_op_snapshot()
    vault_read = next(row for row in built_in if row.op_id == "vault.kv.read")
    await _register(
        _CREDENTIAL_READ, "dangerous", **{**_NONE, "effect": "read", "credential": "read"}
    )
    entries = [
        {"connector_id": connector_id_of(vault_read), "op_id": "vault.kv.read"},
        {"connector_id": _CONNECTOR, "op_id": _CREDENTIAL_READ, "target_id": str(stored_policy)},
    ]
    async with service_client() as client:
        ac, key = client
        token = _token(key, "service_agent", "Admin")
        asked = await ac.post(
            _RUN_PATH,
            json={"work_ref": _RUN_REF, "entries": entries, "reason": "test: read one secret"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert asked.status_code == 201, asked.text
        # Only a call with ``reveal_secret`` of the vault read keeps its own approval.
        notes = asked.json().get("entries_that_wait") or []
        assert [(note["op_id"], "reveal_secret" in note["reason"]) for note in notes] == [
            ("vault.kv.read", True)
        ]
        approver = mint_token(
            key,
            sub="approver-admin",
            tenant_id=str(TENANT),
            fresh_sign_in=True,
            **_ROLE_CLAIMS["Admin"],
        )
        approved = await ac.post(
            f"{_RUN_PATH}/{asked.json()['id']}/approve",
            headers={"Authorization": f"Bearer {approver}"},
        )
        assert approved.status_code == 200, approved.text
        called = await _post(
            client,
            "/api/v1/operations/call",
            token,
            _body(_CREDENTIAL_READ, work_ref=_RUN_REF),
        )
    assert called["status"] == "ok", called
    (row,) = [r for r in await _rows(_CREDENTIAL_READ) if r.path == _CREDENTIAL_READ]
    assert (row.policy_rule, row.caller_kind) == ("model:run_approval_runs", "service_agent")


@pytest.mark.asyncio
async def test_a_run_approval_is_refused_for_a_destructive_operation(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """The control: the level rule of grant create refuses the request."""
    entry = {
        "connector_id": _CONNECTOR,
        "op_id": _op_id("destructive"),
        "target_id": str(stored_policy),
    }
    async with service_client() as client:
        ac, key = client
        asked = await ac.post(
            _RUN_PATH,
            json={"work_ref": _RUN_REF, "entries": [entry], "reason": "test: a delete"},
            headers={"Authorization": f"Bearer {_token(key, 'service_agent', 'Admin')}"},
        )
    assert asked.status_code == 422, asked.text
    assert "destructive" in str(asked.json()["detail"])


# ---------------------------------------------------------------------------
# A step of a multi-step operation, the preview's audit row, the import card
# ---------------------------------------------------------------------------

#: A multi-step operation with one declared write step.
_PACK = "cellbox.pack.run"
#: A second one, for an agent login that has a grant for it.
_GRANTED_PACK = "cellbox.pack.sweep"
#: A multi-step operation that declares no step.
_PLAIN_PACK = "cellbox.pack.tidy"


async def _pack_handler(
    operator: Any, target: Any, params: dict[str, Any], dispatch_child: Any
) -> dict[str, Any]:
    del operator, target, params, dispatch_child
    return {"done": True}


async def _register_pack(op_id: str, level: str, step: str | None) -> None:
    """A multi-step operation at *level* that declares all its facts, and one write step or none."""
    facts = {**_NONE, "effect": "read" if level == "safe" else "change"}
    await register_composite_operation(
        **_PRODUCT,
        op_id=op_id,
        handler=_pack_handler,
        summary="Work on a pack of boxes.",
        description="Works on several boxes of a made-up product, one step for each.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level=level,
        requires_approval=False,
        embedding_service=_embedding(),
        **facts,
    )
    if step is not None:
        register_governed_subops(composite_op_id=op_id, connector_id=_CONNECTOR, sub_op_ids=(step,))


@pytest.mark.asyncio
async def test_a_step_gets_the_answer_of_the_same_call_made_directly(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """The stored rule lets a personal agent of an Operator run ``caution``.

    The direct call runs. The step of a multi-step operation, asked with
    the level its operation declares, goes ahead too: it reads the facts of
    the same stored row.
    """
    op_id = _op_id("caution")
    person = _caller("personal_agent", "Operator")
    direct = await call_operation(person, _body(op_id))
    assert direct["status"] == "ok", direct
    (row,) = await _rows(op_id)
    assert row.policy_rule == "model:agent_cell_runs"

    async with get_sessionmaker()() as session:
        target = await session.get(Target, stored_policy)
        session.expunge_all()
    step = await enforce_subop_policy(
        operator=person,
        connector_id=_CONNECTOR,
        op_id=op_id,
        safety_level="caution",
        requires_approval=False,
        target=target,
        params={},
    )
    assert step is None, step
    async with get_sessionmaker()() as session:
        assert (await session.scalars(select(ApprovalRequest))).all() == []


@pytest.mark.asyncio
async def test_the_preview_of_an_operation_with_a_write_step_waits_at_the_level_of_the_step(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """The operation is registered ``safe``; its write step is checked at ``dangerous``.

    So the operation counts as ``dangerous``, above what the Operator's
    agent may run. The preview answers "needs approval" with that level, and
    the audit row of the preview request names the rule of that answer.
    """
    await _register_pack(_PACK, "safe", _op_id("caution"))
    async with service_client() as client:
        token = _token(client[1], "personal_agent", "Operator")
        preview = await _post(client, "/api/v1/operations/preview", token, _body(_PACK))
    assert preview["policy_verdict"] == "needs-approval", preview
    assert "(level in force: dangerous; " in preview["policy_reason"]
    assert "declared_write_step" in preview["policy_reason"]
    assert await _preview_rows() == [("model:above_limit_waits", "personal_agent")]


@pytest.mark.asyncio
async def test_the_audit_row_of_a_preview_names_the_rule_of_the_step_that_refuses(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """The agent has a grant for the operation, and none for its step."""
    get_settings.cache_clear()
    await _register_pack(_GRANTED_PACK, "safe", _op_id("dangerous"))
    async with get_sessionmaker()() as session, session.begin():
        # The "read everything" grant would cover the step too. This test
        # needs an agent with a grant for the operation only.
        await session.execute(
            delete(AgentPermission).where(
                AgentPermission.tenant_id == TENANT, AgentPermission.principal_sub == _AGENT
            )
        )
        session.add(
            AgentPermission(
                id=uuid.uuid4(),
                tenant_id=TENANT,
                principal_sub=_AGENT,
                op_pattern=_GRANTED_PACK,
                target_scope="*",
                verdict=PermissionVerdict.AUTO_EXECUTE,
                created_by_sub="admin",
            )
        )
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Operator", agent=True)
        preview = await _post(client, "/api/v1/operations/preview", token, _body(_GRANTED_PACK))
    assert preview["policy_verdict"] == "deny", preview
    assert await _preview_rows() == [("model:agent_grant_refused", "service_agent")]


_RULE_FILE = (
    "policy: v1\nagents:\n"
    "  - {name: tools, caller: personal_agent, roles: [Admin, Operator], up_to: caution}\n"
)


@pytest.mark.asyncio
async def test_the_import_card_lists_what_the_gate_lets_a_personal_agent_run(
    stored_policy: uuid.UUID,  # noqa: F811
) -> None:
    """A file with a personal-agent rule at ``caution`` for Admin and Operator.

    The card lists the ``caution`` operations, also the multi-step one, for
    these two roles. It lists no operation with an ``approvals.operations``
    entry, none above ``caution``, and none for a Reader. Each listed
    operation runs for that caller once the file is stored.
    """
    await _register_pack(_PLAIN_PACK, "caution", None)
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(delete(TenantPolicy).where(TenantPolicy.tenant_id == TENANT))
    async with service_client() as client:
        ac, key = client
        token = _token(key, "personal_agent", "Admin")
        planned = await ac.post(
            "/api/v1/policy/import",
            params={"preview": "true"},
            content=_RULE_FILE.encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/yaml"},
        )
        assert planned.status_code == 200, planned.text
        lists = planned.json()["diff"]["runs_at_once"]
        ops = {
            role: [item["op_id"] for item in items if item["connector_id"] == _CONNECTOR]
            for role, items in lists.items()
        }
        assert ops == {
            "Reader": [],
            "Operator": [_op_id("caution"), _PLAIN_PACK],
            "Admin": [_op_id("caution"), _PLAIN_PACK],
        }
        # Before the file is stored the multi-step operation waits; after it, it runs.
        operator = _token(key, "personal_agent", "Operator")
        before = await _post(client, "/api/v1/operations/preview", operator, _body(_PLAIN_PACK))
        assert before["policy_verdict"] == "needs-approval", before
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TenantPolicy(tenant_id=TENANT, document=_stored(_RULE_FILE), set_by_sub="admin")
            )
        after = await _post(client, "/api/v1/operations/preview", operator, _body(_PLAIN_PACK))
        assert after["policy_verdict"] == "auto-execute", after


# ---------------------------------------------------------------------------
# A machine login below the operation's role, also for a safe read
# ---------------------------------------------------------------------------


async def _register_policy_ops() -> None:
    from meho_backplane.connectors.policy.op_edit import register_policy_op_edit_operations
    from meho_backplane.connectors.policy.preview import (
        register_policy_classify_preview_operation,
    )

    await register_policy_classify_preview_operation(embedding_service=_embedding())
    await register_policy_op_edit_operations(embedding_service=_embedding())


_PREVIEW_BODY = {
    "connector_id": "policy-registry-1.x",
    "op_id": "policy.classify_preview",
    "params": {"match": {"op": "vault.kv.list"}, "category": "storage"},
}
_EDIT_BODY = {
    "connector_id": "policy-registry-1.x",
    "op_id": "policy.op_edit",
    "params": {
        "connector_id": "vault-1.x",
        "op_id": "vault.kv.list",
        "safety_level": "caution",
        "reason": "test: raise a read",
    },
}


@pytest.mark.asyncio
@pytest.mark.parametrize("login", ["agent", "service"])
async def test_a_login_below_the_role_waits_also_for_a_safe_read(login: str) -> None:
    """``policy.classify_preview`` is ``safe`` and needs the Admin role.

    An Operator's agent login and service login wait for a person who has
    the role. ``meho policy explain`` gives the same answer and names the
    role.
    """
    await _register_policy_ops()
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Operator", agent=login == "agent")
        called = await _post(client, "/api/v1/operations/call", token, _PREVIEW_BODY)
        explained = await _post(
            client,
            "/api/v1/policy/explain",
            token,
            {"connector_id": "policy-registry-1.x", "op_id": "policy.classify_preview", "me": True},
        )
    assert called["status"] == "awaiting_approval", called
    (row,) = await _rows("policy.classify_preview")
    assert row.policy_rule == "model:waits_for_person"
    assert ROLE_WAIT_NOTE in str((row.payload or {}).get("wait_reason", ""))
    assert explained["answer"] == "wait", explained
    assert ROLE_WAIT_NOTE in explained["today"]["reason"]


@pytest.mark.asyncio
async def test_a_hosted_run_of_a_person_below_the_role_is_refused_a_safe_read() -> None:
    await _register_policy_ops()
    with actor_delegation("agent:hosted"):
        called = await call_operation(_caller("personal_agent", "Operator"), _PREVIEW_BODY)
    assert called["status"] == "denied", called
    assert "needs the Admin role" in str(called["error"])


@pytest.mark.asyncio
@pytest.mark.parametrize("login", ["agent", "service"])
async def test_a_policy_edit_of_a_login_below_the_role_is_refused_as_before(login: str) -> None:
    """Only a person can ask for an edit of an operation's policy values."""
    await _register_policy_ops()
    async with service_client() as client:
        token = _token(client[1], "service_agent", "Operator", agent=login == "agent")
        called = await _post(client, "/api/v1/operations/call", token, _EDIT_BODY)
    assert called["status"] == "denied", called
    assert "Only a person can ask" in str(called["error"])


# ---------------------------------------------------------------------------
# A Reader and a declared read above safe
# ---------------------------------------------------------------------------

_READ_CAUTION = "cellbox.box.look"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "column", "expected"),
    [
        (_CREDENTIAL_READ, "person", "awaiting_approval"),
        (_CREDENTIAL_READ, "personal_agent", "awaiting_approval"),
        (_CREDENTIAL_READ, "hosted_run", "awaiting_approval"),
        (_READ_CAUTION, "person", "ok"),
        (_READ_CAUTION, "personal_agent", "awaiting_approval"),
        (_op_id("caution"), "person", "denied"),
        (_op_id("caution"), "personal_agent", "denied"),
    ],
)
@pytest.mark.usefixtures("stored_policy")
async def test_a_reader_gets_the_answer_of_the_level_for_a_declared_read(
    op_id: str,
    column: str,
    expected: str,
) -> None:
    """A declared read is no change at any level: a Reader's call gets the answer of its level.

    A ``dangerous`` credential read waits for a person. A ``caution`` read
    runs in the web console and waits with a token. A declared change stays
    refused.
    """
    await _register(
        _CREDENTIAL_READ, "dangerous", **{**_NONE, "effect": "read", "credential": "read"}
    )
    await _register(_READ_CAUTION, "caution", **{**_NONE, "effect": "read"})
    if column == "hosted_run":
        with actor_delegation("agent:hosted"):
            called = await call_operation(_caller("personal_agent", "Reader"), _body(op_id))
    else:
        called = await call_operation(_caller(column, "Reader"), _body(op_id))
    assert called["status"] == expected, called
    if expected == "denied":
        assert "A Reader cannot ask for changes" in str(called["error"])


# ---------------------------------------------------------------------------
# meho policy explain --file decides the steps with the file too
# ---------------------------------------------------------------------------

_FILE_PACK = "cellbox.pack.sort"


@pytest.mark.asyncio
@pytest.mark.usefixtures("stored_policy")
async def test_explain_with_a_file_decides_the_steps_with_the_file() -> None:
    """The stored rules let an Admin's tool run the write step; the file holds that step.

    The file names only the step under ``approvals.operations``: the answer
    with the file is "wait", without it "run". Nothing is stored.
    """
    step = _op_id("caution")
    await _register_pack(_FILE_PACK, "safe", step)
    file = (
        "policy: v1\nagents:\n"
        "  - {name: tools, caller: personal_agent, roles: [Admin, Operator], up_to: dangerous}\n"
        "  - {name: bots, caller: service_agent, roles: [Admin, Operator], up_to: caution}\n"
        f"approvals:\n  operations:\n    - {{op_id: {step}, approver: Admin}}\n"
    )
    question = {"connector_id": _CONNECTOR, "op_id": _FILE_PACK, "target": _TARGET, "me": True}
    async with service_client() as client:
        token = _token(client[1], "personal_agent", "Admin")
        stored = await _post(client, "/api/v1/policy/explain", token, question)
        with_file = await _post(
            client, "/api/v1/policy/explain", token, {**question, "file": file, "scope": "tenant"}
        )
    assert stored["answer"] == "run", stored
    assert with_file["answer"] == "wait", with_file
    assert step in with_file["today"]["reason"]
    assert await _rows(_FILE_PACK) == []


# ---------------------------------------------------------------------------
# One rule for a preview: its audit row names it, the answer has no rule field
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("stored_policy")
async def test_the_audit_row_of_a_preview_names_the_rule_and_the_answer_has_no_rule_field() -> None:
    """The operation's own gate runs it; its write step waits: the row names the step's rule."""
    await _register_pack(_PACK, "safe", _op_id("caution"))
    async with service_client() as client:
        token = _token(client[1], "personal_agent", "Operator")
        preview = await _post(client, "/api/v1/operations/preview", token, _body(_PACK))
    assert preview["policy_verdict"] == "needs-approval", preview
    assert "policy_rule" not in preview
    assert "approvers" not in preview
    assert await _preview_rows() == [("model:above_limit_waits", "personal_agent")]
